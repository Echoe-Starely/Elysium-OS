use crate::home_network::{AddressAssignment, HomeDnsSettings, HomeIpv6Mode, HomeNetworkSettings};
use crate::openwrt_home_network_transaction::OpenWrtHomeNetworkConfigBundle;
use crate::openwrt_uci::IsolatedUciConfig;
use std::fmt;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::process::Stdio;

const OWNERSHIP_MARKER: &str = "elysium_managed_dns";

#[derive(Debug)]
pub enum OpenWrtHomeNetworkCandidateError {
    Io(io::Error),
    InvalidSettings(String),
    MissingSection(&'static str),
    AmbiguousSection(&'static str),
    DhcpOptionOwnershipConflict,
    UciFailed(String),
}

impl fmt::Display for OpenWrtHomeNetworkCandidateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "home network candidate I/O failed: {error}"),
            Self::InvalidSettings(message) => {
                write!(formatter, "home network settings are invalid: {message}")
            }
            Self::MissingSection(label) => {
                write!(formatter, "required OpenWrt {label} section was not found")
            }
            Self::AmbiguousSection(label) => {
                write!(formatter, "multiple OpenWrt {label} sections were found")
            }
            Self::DhcpOptionOwnershipConflict => {
                formatter.write_str("existing advanced DHCP options are not owned by Elysium")
            }
            Self::UciFailed(message) => {
                write!(formatter, "isolated UCI rendering failed: {message}")
            }
        }
    }
}

impl std::error::Error for OpenWrtHomeNetworkCandidateError {}

impl From<io::Error> for OpenWrtHomeNetworkCandidateError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Debug, Clone)]
pub struct OpenWrtHomeNetworkCandidateRenderer {
    config_directory: PathBuf,
    uci_program: PathBuf,
}

impl OpenWrtHomeNetworkCandidateRenderer {
    pub fn production() -> Self {
        Self {
            config_directory: PathBuf::from("/etc/config"),
            uci_program: PathBuf::from("/sbin/uci"),
        }
    }

    pub fn render(
        &self,
        settings: &HomeNetworkSettings,
    ) -> Result<OpenWrtHomeNetworkConfigBundle, OpenWrtHomeNetworkCandidateError> {
        settings.validate().map_err(|error| {
            OpenWrtHomeNetworkCandidateError::InvalidSettings(error.to_string())
        })?;
        let original = OpenWrtHomeNetworkConfigBundle::read_from_directory(&self.config_directory)?;
        let network = utf8("network", &original.network)?;
        let dhcp = utf8("dhcp", &original.dhcp)?;
        require_unique_named_section(network, "interface", "lan", "LAN interface")?;
        require_unique_named_section(dhcp, "dhcp", "lan", "LAN address assignment")?;
        validate_dhcp_option_ownership(dhcp)?;

        let temporary =
            IsolatedUciConfig::new(&[("network", &original.network), ("dhcp", &original.dhcp)])?;
        let batch = temporary.batch(&render_batch(settings))?;
        let mut child = temporary
            .command(&self.uci_program)
            .arg("batch")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("UCI stdin unavailable"))?
            .write_all(batch.as_bytes())?;
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(OpenWrtHomeNetworkCandidateError::UciFailed(
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            ));
        }
        Ok(OpenWrtHomeNetworkConfigBundle::new(
            temporary.read("network")?,
            temporary.read("dhcp")?,
        )?)
    }

    pub fn read_current(&self) -> Result<HomeNetworkSettings, OpenWrtHomeNetworkCandidateError> {
        let original = OpenWrtHomeNetworkConfigBundle::read_from_directory(&self.config_directory)?;
        parse_current_settings(
            utf8("network", &original.network)?,
            utf8("dhcp", &original.dhcp)?,
        )
    }
}

pub fn parse_current_settings(
    network: &str,
    dhcp: &str,
) -> Result<HomeNetworkSettings, OpenWrtHomeNetworkCandidateError> {
    require_unique_named_section(network, "interface", "lan", "LAN interface")?;
    require_unique_named_section(dhcp, "dhcp", "lan", "LAN address assignment")?;
    validate_dhcp_option_ownership(dhcp)?;
    let network_lines = named_section_lines(network, "interface", "lan");
    let dhcp_lines = named_section_lines(dhcp, "dhcp", "lan");
    let (router_address, prefix_length) = parse_lan_ipv4(&network_lines)?;
    if !(16..=30).contains(&prefix_length) {
        return Err(OpenWrtHomeNetworkCandidateError::InvalidSettings(
            "LAN IPv4 prefix must be within 16..=30".to_owned(),
        ));
    }
    let address_assignment = if section_option(&dhcp_lines, "ignore") == Some("1") {
        AddressAssignment::Manual
    } else {
        let start_offset = parse_u32(
            section_option(&dhcp_lines, "start").unwrap_or("100"),
            "DHCP start",
        )?;
        let limit = parse_u32(
            section_option(&dhcp_lines, "limit").unwrap_or("150"),
            "DHCP limit",
        )?;
        if limit == 0 {
            return Err(OpenWrtHomeNetworkCandidateError::InvalidSettings(
                "DHCP limit must not be zero".to_owned(),
            ));
        }
        let netmask = u32::MAX << (32 - prefix_length);
        let network_address = u32::from(router_address) & netmask;
        let start = network_address.checked_add(start_offset).ok_or_else(|| {
            OpenWrtHomeNetworkCandidateError::InvalidSettings("DHCP start overflow".to_owned())
        })?;
        let end = start.checked_add(limit - 1).ok_or_else(|| {
            OpenWrtHomeNetworkCandidateError::InvalidSettings("DHCP range overflow".to_owned())
        })?;
        AddressAssignment::Automatic {
            start: Ipv4Addr::from(start),
            end: Ipv4Addr::from(end),
            lease_hours: parse_lease_hours(
                section_option(&dhcp_lines, "leasetime").unwrap_or("12h"),
            )?,
        }
    };
    let mut servers = Vec::new();
    for value in dhcp_lines
        .iter()
        .filter_map(|line| list_value(line, "dhcp_option"))
    {
        if let Some(addresses) = value.strip_prefix("6,") {
            for address in addresses.split(',') {
                servers.push(
                    address
                        .trim()
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .parse::<IpAddr>()
                        .map_err(|error| {
                            OpenWrtHomeNetworkCandidateError::InvalidSettings(error.to_string())
                        })?,
                );
            }
        }
    }
    for address in dhcp_lines.iter().filter_map(|line| list_value(line, "dns")) {
        servers.push(address.parse::<IpAddr>().map_err(|error| {
            OpenWrtHomeNetworkCandidateError::InvalidSettings(error.to_string())
        })?);
    }
    let dns = if servers.is_empty() {
        HomeDnsSettings::Router
    } else {
        HomeDnsSettings::Custom { servers }
    };
    let ipv6 = if section_option(&network_lines, "ip6assign").is_some()
        && section_option(&dhcp_lines, "ra") != Some("disabled")
        && section_option(&dhcp_lines, "dhcpv6") != Some("disabled")
    {
        HomeIpv6Mode::Automatic
    } else {
        HomeIpv6Mode::Disabled
    };
    let settings = HomeNetworkSettings {
        router_address,
        prefix_length,
        address_assignment,
        dns,
        ipv6,
    };
    settings
        .validate()
        .map_err(|error| OpenWrtHomeNetworkCandidateError::InvalidSettings(error.to_string()))?;
    Ok(settings)
}

fn parse_u32(value: &str, label: &str) -> Result<u32, OpenWrtHomeNetworkCandidateError> {
    value.parse::<u32>().map_err(|error| {
        OpenWrtHomeNetworkCandidateError::InvalidSettings(format!("{label} is invalid: {error}"))
    })
}

fn section_option<'a>(lines: &[&'a str], key: &str) -> Option<&'a str> {
    lines.iter().find_map(|line| option_value(line, key))
}

fn parse_lan_ipv4(
    network_lines: &[&str],
) -> Result<(Ipv4Addr, u8), OpenWrtHomeNetworkCandidateError> {
    let addresses = network_lines
        .iter()
        .filter_map(|line| option_value(line, "ipaddr").or_else(|| list_value(line, "ipaddr")))
        .collect::<Vec<_>>();
    let value = match addresses.as_slice() {
        [] => {
            return Err(OpenWrtHomeNetworkCandidateError::MissingSection(
                "LAN IPv4 address",
            ));
        }
        [value] => *value,
        _ => {
            return Err(OpenWrtHomeNetworkCandidateError::InvalidSettings(
                "exactly one LAN IPv4 address is required".to_owned(),
            ));
        }
    };
    if let Some((address, prefix)) = value.split_once('/') {
        let address = address.parse::<Ipv4Addr>().map_err(|error| {
            OpenWrtHomeNetworkCandidateError::InvalidSettings(error.to_string())
        })?;
        let prefix = prefix.parse::<u8>().map_err(|error| {
            OpenWrtHomeNetworkCandidateError::InvalidSettings(format!(
                "LAN IPv4 prefix is invalid: {error}"
            ))
        })?;
        return Ok((address, prefix));
    }

    let address = value
        .parse::<Ipv4Addr>()
        .map_err(|error| OpenWrtHomeNetworkCandidateError::InvalidSettings(error.to_string()))?;
    let netmask = section_option(network_lines, "netmask")
        .ok_or(OpenWrtHomeNetworkCandidateError::MissingSection(
            "LAN IPv4 netmask",
        ))?
        .parse::<Ipv4Addr>()
        .map_err(|error| OpenWrtHomeNetworkCandidateError::InvalidSettings(error.to_string()))?;
    let prefix = netmask_to_prefix(netmask).ok_or_else(|| {
        OpenWrtHomeNetworkCandidateError::InvalidSettings(
            "LAN netmask is not contiguous".to_owned(),
        )
    })?;
    Ok((address, prefix))
}

fn parse_lease_hours(value: &str) -> Result<u16, OpenWrtHomeNetworkCandidateError> {
    value
        .strip_suffix('h')
        .ok_or_else(|| {
            OpenWrtHomeNetworkCandidateError::InvalidSettings(
                "only hour-based DHCP leases are supported".to_owned(),
            )
        })?
        .parse::<u16>()
        .map_err(|error| {
            OpenWrtHomeNetworkCandidateError::InvalidSettings(format!(
                "DHCP lease is invalid: {error}"
            ))
        })
}

fn netmask_to_prefix(netmask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(netmask);
    let prefix = bits.leading_ones() as u8;
    (bits == u32::MAX.checked_shl((32 - prefix) as u32).unwrap_or(0)).then_some(prefix)
}

pub fn render_batch(settings: &HomeNetworkSettings) -> String {
    let mut lines = vec![
        "delete network.lan.ipaddr".to_owned(),
        "delete network.lan.netmask".to_owned(),
        format!(
            "add_list network.lan.ipaddr='{}/{}'",
            settings.router_address, settings.prefix_length
        ),
    ];
    match settings.ipv6 {
        HomeIpv6Mode::Automatic => {
            lines.extend(
                [
                    "set network.lan.ip6assign='64'",
                    "set dhcp.lan.ra='server'",
                    "set dhcp.lan.dhcpv6='server'",
                    "set dhcp.lan.ndp='disabled'",
                ]
                .map(str::to_owned),
            );
        }
        HomeIpv6Mode::Disabled => {
            lines.extend(
                [
                    "delete network.lan.ip6assign",
                    "set dhcp.lan.ra='disabled'",
                    "set dhcp.lan.dhcpv6='disabled'",
                    "set dhcp.lan.ndp='disabled'",
                ]
                .map(str::to_owned),
            );
        }
    }
    match settings.address_assignment {
        AddressAssignment::Automatic { lease_hours, .. } => {
            lines.push("set dhcp.lan.ignore='0'".to_owned());
            lines.push(format!(
                "set dhcp.lan.start='{}'",
                settings.dhcp_start_offset().unwrap()
            ));
            lines.push(format!(
                "set dhcp.lan.limit='{}'",
                settings.dhcp_limit().unwrap()
            ));
            lines.push(format!("set dhcp.lan.leasetime='{lease_hours}h'"));
        }
        AddressAssignment::Manual => lines.push("set dhcp.lan.ignore='1'".to_owned()),
    }
    lines.push("delete dhcp.lan.dhcp_option".to_owned());
    lines.push("delete dhcp.lan.dns".to_owned());
    lines.push(format!("set dhcp.lan.{OWNERSHIP_MARKER}='1'"));
    match &settings.dns {
        HomeDnsSettings::Router => {
            lines.push("set dhcp.lan.dns_service='1'".to_owned());
            lines.push("set dhcp.lan.ra_dns='1'".to_owned());
        }
        HomeDnsSettings::Custom { servers } => {
            let ipv4 = servers
                .iter()
                .filter(|value| value.is_ipv4())
                .map(ToString::to_string)
                .collect::<Vec<_>>();
            let ipv6 = servers
                .iter()
                .filter(|value| value.is_ipv6())
                .map(ToString::to_string)
                .collect::<Vec<_>>();
            if !ipv4.is_empty() {
                lines.push(format!(
                    "add_list dhcp.lan.dhcp_option='6,{}'",
                    ipv4.join(",")
                ));
            }
            lines.push("set dhcp.lan.dns_service='0'".to_owned());
            lines.push(format!(
                "set dhcp.lan.ra_dns='{}'",
                u8::from(!ipv6.is_empty())
            ));
            for address in ipv6 {
                lines.push(format!("add_list dhcp.lan.dns='{address}'"));
            }
        }
    }
    lines.extend(["commit network", "commit dhcp"].map(str::to_owned));
    lines.push(String::new());
    lines.join("\n")
}

fn validate_dhcp_option_ownership(config: &str) -> Result<(), OpenWrtHomeNetworkCandidateError> {
    let section = named_section_lines(config, "dhcp", "lan");
    let has_marker = section
        .iter()
        .any(|line| option_value(line, OWNERSHIP_MARKER) == Some("1"));
    let options = section
        .iter()
        .filter_map(|line| list_value(line, "dhcp_option"))
        .collect::<Vec<_>>();
    let ipv6_servers = section
        .iter()
        .filter_map(|line| list_value(line, "dns"))
        .collect::<Vec<_>>();
    let managed_flags = section.iter().any(|line| {
        option_value(line, "dns_service").is_some() || option_value(line, "ra_dns").is_some()
    });
    if (options.is_empty() && ipv6_servers.is_empty() && !managed_flags)
        || (has_marker && options.iter().all(|value| value.starts_with("6,")))
    {
        Ok(())
    } else {
        Err(OpenWrtHomeNetworkCandidateError::DhcpOptionOwnershipConflict)
    }
}

fn require_unique_named_section(
    config: &str,
    kind: &str,
    name: &str,
    label: &'static str,
) -> Result<(), OpenWrtHomeNetworkCandidateError> {
    match count_named_sections(config, kind, name) {
        0 => Err(OpenWrtHomeNetworkCandidateError::MissingSection(label)),
        1 => Ok(()),
        _ => Err(OpenWrtHomeNetworkCandidateError::AmbiguousSection(label)),
    }
}

fn count_named_sections(config: &str, kind: &str, name: &str) -> usize {
    config
        .lines()
        .filter(|line| {
            let mut fields = line.split_whitespace();
            fields.next() == Some("config")
                && fields.next() == Some(kind)
                && fields.next().map(unquote) == Some(name)
        })
        .count()
}

fn named_section_lines<'a>(config: &'a str, kind: &str, name: &str) -> Vec<&'a str> {
    let mut inside = false;
    let mut result = Vec::new();
    for line in config.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("config ") {
            let mut fields = trimmed.split_whitespace();
            inside = fields.next() == Some("config")
                && fields.next() == Some(kind)
                && fields.next().map(unquote) == Some(name);
        } else if inside {
            result.push(trimmed);
        }
    }
    result
}

fn option_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    directive_value(line, "option", key)
}
fn list_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    directive_value(line, "list", key)
}
fn directive_value<'a>(line: &'a str, directive: &str, key: &str) -> Option<&'a str> {
    let mut fields = line.split_whitespace();
    (fields.next() == Some(directive) && fields.next() == Some(key))
        .then(|| unquote(fields.next().unwrap_or_default()))
}
fn unquote(value: &str) -> &str {
    value
        .strip_prefix('\'')
        .and_then(|v| v.strip_suffix('\''))
        .or_else(|| value.strip_prefix('"').and_then(|v| v.strip_suffix('"')))
        .unwrap_or(value)
}
fn utf8<'a>(name: &str, bytes: &'a [u8]) -> Result<&'a str, OpenWrtHomeNetworkCandidateError> {
    std::str::from_utf8(bytes).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{name} config is not UTF-8: {error}"),
        )
        .into()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn settings() -> HomeNetworkSettings {
        HomeNetworkSettings {
            router_address: Ipv4Addr::new(192, 168, 8, 1),
            prefix_length: 24,
            address_assignment: AddressAssignment::Automatic {
                start: Ipv4Addr::new(192, 168, 8, 20),
                end: Ipv4Addr::new(192, 168, 8, 119),
                lease_hours: 24,
            },
            dns: HomeDnsSettings::Custom {
                servers: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
            },
            ipv6: HomeIpv6Mode::Automatic,
        }
    }

    #[test]
    fn batch_contains_only_fixed_targets_and_derived_values() {
        let batch = render_batch(&settings());
        assert!(batch.contains("add_list network.lan.ipaddr='192.168.8.1/24'"));
        assert!(batch.contains("delete network.lan.netmask"));
        assert!(batch.contains("set dhcp.lan.start='20'"));
        assert!(batch.contains("set dhcp.lan.limit='100'"));
        assert!(batch.contains("add_list dhcp.lan.dhcp_option='6,1.1.1.1'"));
        assert!(batch.contains("set dhcp.lan.ra_dns='0'"));
        assert!(!batch.contains("firewall"));
    }

    #[test]
    fn foreign_advanced_dhcp_options_fail_closed() {
        let foreign = "config dhcp 'lan'\n list dhcp_option '3,192.168.1.2'\n";
        assert!(matches!(
            validate_dhcp_option_ownership(foreign),
            Err(OpenWrtHomeNetworkCandidateError::DhcpOptionOwnershipConflict)
        ));
        let owned =
            "config dhcp 'lan'\n option elysium_managed_dns '1'\n list dhcp_option '6,1.1.1.1'\n";
        validate_dhcp_option_ownership(owned).unwrap();
    }

    #[test]
    fn reads_openwrt_defaults_as_a_product_profile() {
        let network = "config interface 'lan'\n option device 'br-lan'\n option proto 'static'\n option ipaddr '192.168.1.1'\n option netmask '255.255.255.0'\n option ip6assign '60'\n";
        let dhcp = "config dhcp 'lan'\n option interface 'lan'\n option start '100'\n option limit '150'\n option leasetime '12h'\n option dhcpv4 'server'\n option dhcpv6 'server'\n option ra 'server'\n";
        let settings = parse_current_settings(network, dhcp).unwrap();
        assert_eq!(settings.router_address, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(
            settings.address_assignment,
            AddressAssignment::Automatic {
                start: Ipv4Addr::new(192, 168, 1, 100),
                end: Ipv4Addr::new(192, 168, 1, 249),
                lease_hours: 12,
            }
        );
        assert_eq!(settings.dns, HomeDnsSettings::Router);
        assert_eq!(settings.ipv6, HomeIpv6Mode::Automatic);
    }

    #[test]
    fn reads_openwrt_25_cidr_list_address() {
        let network = "config interface 'lan'\n option device 'br-lan'\n option proto 'static'\n list ipaddr '192.168.1.1/24'\n option ip6assign '60'\n";
        let dhcp = "config dhcp 'lan'\n option interface 'lan'\n option start '100'\n option limit '150'\n option leasetime '12h'\n";
        let settings = parse_current_settings(network, dhcp).unwrap();
        assert_eq!(settings.router_address, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(settings.prefix_length, 24);
        assert_eq!(settings.ipv6, HomeIpv6Mode::Automatic);
    }

    #[test]
    fn refuses_multiple_lan_ipv4_addresses() {
        let network = "config interface 'lan'\n list ipaddr '192.168.1.1/24'\n list ipaddr '192.168.2.1/24'\n";
        let dhcp = "config dhcp 'lan'\n";
        assert!(matches!(
            parse_current_settings(network, dhcp),
            Err(OpenWrtHomeNetworkCandidateError::InvalidSettings(_))
        ));
    }
}
