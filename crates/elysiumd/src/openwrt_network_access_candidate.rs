use crate::network_access::{
    DynamicDnsProfile, DynamicDnsSummary, FirewallProtection, ForwardProtocol, HomeRoute,
    NetworkAccessSettings, NetworkAccessSnapshot, NetworkAccessSource, PortForward, SecretChange,
    VpnRouteMode, WireGuardClientProfile, WireGuardClientSummary,
};
use crate::openwrt_network_access_transaction::OpenWrtNetworkAccessConfigBundle;
use crate::openwrt_uci::IsolatedUciConfig;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Stdio;

const MARKER: &str = "elysium_managed";

#[derive(Debug)]
pub enum OpenWrtNetworkAccessCandidateError {
    Io(io::Error),
    InvalidSettings(String),
    OwnershipConflict(String),
    MissingSecret(String),
    UciFailed(String),
}

impl fmt::Display for OpenWrtNetworkAccessCandidateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "network access candidate I/O failed: {error}"),
            Self::InvalidSettings(message) => {
                write!(formatter, "network access settings are invalid: {message}")
            }
            Self::OwnershipConflict(section) => write!(
                formatter,
                "OpenWrt section {section} resembles an Elysium section but is not owned by Elysium"
            ),
            Self::MissingSecret(section) => {
                write!(formatter, "saved credential is unavailable for {section}")
            }
            Self::UciFailed(message) => {
                write!(formatter, "isolated UCI rendering failed: {message}")
            }
        }
    }
}

impl std::error::Error for OpenWrtNetworkAccessCandidateError {}

impl From<io::Error> for OpenWrtNetworkAccessCandidateError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Debug, Clone)]
pub struct OpenWrtNetworkAccessCandidateRenderer {
    config_directory: PathBuf,
    uci_program: PathBuf,
}

impl OpenWrtNetworkAccessCandidateRenderer {
    pub fn production() -> Self {
        Self {
            config_directory: PathBuf::from("/etc/config"),
            uci_program: PathBuf::from("/sbin/uci"),
        }
    }

    pub fn read_current(
        &self,
    ) -> Result<NetworkAccessSnapshot, OpenWrtNetworkAccessCandidateError> {
        let bundle = OpenWrtNetworkAccessConfigBundle::read_from_directory(&self.config_directory)?;
        parse_current(&bundle)
    }

    pub fn render(
        &self,
        settings: &NetworkAccessSettings,
    ) -> Result<OpenWrtNetworkAccessConfigBundle, OpenWrtNetworkAccessCandidateError> {
        let original =
            OpenWrtNetworkAccessConfigBundle::read_from_directory(&self.config_directory)?;
        let current = parse_owned(&original)?;
        settings
            .validate(&current.credential_ids)
            .map_err(|error| Self::invalid(error.to_string()))?;
        let temporary = IsolatedUciConfig::new(&[
            ("network", &original.network),
            ("firewall", &original.firewall),
            ("ddns", &original.ddns),
        ])?;
        let batch = temporary.batch(&render_batch(settings, &current)?)?;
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
            return Err(OpenWrtNetworkAccessCandidateError::UciFailed(
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            ));
        }
        Ok(OpenWrtNetworkAccessConfigBundle::new(
            temporary.read("network")?,
            temporary.read("firewall")?,
            temporary.read("ddns")?,
        )?)
    }

    fn invalid(message: String) -> OpenWrtNetworkAccessCandidateError {
        OpenWrtNetworkAccessCandidateError::InvalidSettings(message)
    }
}

#[derive(Debug, Default)]
struct OwnedState {
    credential_ids: HashSet<String>,
    sections: Vec<(String, String)>,
    options: HashMap<(String, String), HashMap<String, Vec<String>>>,
}

pub fn parse_current(
    bundle: &OpenWrtNetworkAccessConfigBundle,
) -> Result<NetworkAccessSnapshot, OpenWrtNetworkAccessCandidateError> {
    let state = parse_owned(bundle)?;
    let mut routes = Vec::new();
    let mut port_forwards = Vec::new();
    let mut dynamic_dns = Vec::new();
    let mut vpn = Vec::new();
    for ((config, section), options) in &state.options {
        let Some(id) = managed_id(section) else {
            continue;
        };
        let label = one(options, "elysium_label").unwrap_or(id).to_owned();
        let enabled = one(options, "enabled").unwrap_or("1") != "0"
            && one(options, "disabled").unwrap_or("0") != "1";
        match section.split('_').nth(1) {
            Some("route") if config == "network" => {
                if let (Some(destination), Some(gateway)) =
                    (one(options, "target"), one(options, "gateway"))
                {
                    routes.push(HomeRoute {
                        id: id.to_owned(),
                        label,
                        enabled,
                        destination: destination.to_owned(),
                        gateway: gateway.parse().map_err(|error| {
                            OpenWrtNetworkAccessCandidateError::InvalidSettings(format!(
                                "route gateway: {error}"
                            ))
                        })?,
                    });
                }
            }
            Some("forward") if config == "firewall" => {
                let protocol = match one(options, "proto").unwrap_or("tcp") {
                    "tcp" => ForwardProtocol::Tcp,
                    "udp" => ForwardProtocol::Udp,
                    _ => ForwardProtocol::Both,
                };
                if let (Some(external_port), Some(internal_address), Some(internal_port)) = (
                    one(options, "src_dport"),
                    one(options, "dest_ip"),
                    one(options, "dest_port"),
                ) {
                    port_forwards.push(PortForward {
                        id: id.to_owned(),
                        label,
                        enabled,
                        protocol,
                        external_port: parse(external_port)?,
                        internal_address: parse(internal_address)?,
                        internal_port: parse(internal_port)?,
                    });
                }
            }
            Some("ddns") if config == "ddns" => {
                let provider = match one(options, "service_name").unwrap_or("") {
                    "cloudflare.com-v4" => crate::network_access::DynamicDnsProvider::Cloudflare,
                    "duckdns.org" => crate::network_access::DynamicDnsProvider::DuckDns,
                    "no-ip.com" => crate::network_access::DynamicDnsProvider::NoIp,
                    "dynv6.com" => crate::network_access::DynamicDnsProvider::Dynv6,
                    value => {
                        return Err(OpenWrtNetworkAccessCandidateError::InvalidSettings(
                            format!("unsupported saved dynamic DNS provider {value}"),
                        ));
                    }
                };
                dynamic_dns.push(DynamicDnsSummary {
                    id: id.to_owned(),
                    label,
                    enabled,
                    provider,
                    hostname: one(options, "lookup_host")
                        .or_else(|| one(options, "domain"))
                        .unwrap_or_default()
                        .to_owned(),
                    zone_name: one(options, "elysium_zone_name").map(str::to_owned),
                    username: one(options, "username").unwrap_or_default().to_owned(),
                    secret_configured: one(options, "password")
                        .is_some_and(|value| !value.is_empty()),
                });
            }
            Some("vpn") if config == "network" && !section.starts_with("ely_vpn_peer_") => {
                let peer = state
                    .options
                    .get(&("network".to_owned(), format!("ely_vpn_peer_{id}")));
                if let Some(peer) = peer {
                    let allowed_networks = peer.get("allowed_ips").cloned().unwrap_or_default();
                    vpn.push(WireGuardClientSummary {
                        id: id.to_owned(),
                        label,
                        enabled,
                        mode: if allowed_networks
                            .iter()
                            .any(|value| value == "0.0.0.0/0" || value == "::/0")
                        {
                            VpnRouteMode::AllTraffic
                        } else {
                            VpnRouteMode::RemoteNetwork
                        },
                        address: options
                            .get("addresses")
                            .and_then(|values| values.first())
                            .cloned()
                            .unwrap_or_default(),
                        peer_public_key: one(peer, "public_key").unwrap_or_default().to_owned(),
                        preshared_key_configured: one(peer, "preshared_key")
                            .is_some_and(|value| !value.is_empty()),
                        private_key_configured: one(options, "private_key")
                            .is_some_and(|value| !value.is_empty()),
                        endpoint_host: one(peer, "endpoint_host").unwrap_or_default().to_owned(),
                        endpoint_port: one(peer, "endpoint_port")
                            .map(parse)
                            .transpose()?
                            .unwrap_or(0),
                        allowed_networks,
                        dns_servers: options
                            .get("dns")
                            .into_iter()
                            .flatten()
                            .map(|value| parse::<IpAddr>(value))
                            .collect::<Result<Vec<_>, _>>()?,
                    });
                }
            }
            _ => {}
        }
    }
    routes.sort_by(|a, b| a.id.cmp(&b.id));
    port_forwards.sort_by(|a, b| a.id.cmp(&b.id));
    dynamic_dns.sort_by(|a, b| a.id.cmp(&b.id));
    vpn.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(NetworkAccessSnapshot {
        schema_version: 1,
        source: NetworkAccessSource::Openwrt,
        firewall_protection: FirewallProtection::Standard,
        routes,
        port_forwards,
        dynamic_dns,
        vpn,
    })
}

fn parse<T: std::str::FromStr>(value: &str) -> Result<T, OpenWrtNetworkAccessCandidateError>
where
    T::Err: fmt::Display,
{
    value
        .parse::<T>()
        .map_err(|error| OpenWrtNetworkAccessCandidateError::InvalidSettings(error.to_string()))
}

// Both editors use elysium_managed. Only the route and VPN namespaces
// belong to access settings in /etc/config/network.
pub(crate) fn owns_network_name(name: &str) -> bool {
    name.starts_with("ely_route_") || name.starts_with("ely_vpn_")
}

fn parse_owned(
    bundle: &OpenWrtNetworkAccessConfigBundle,
) -> Result<OwnedState, OpenWrtNetworkAccessCandidateError> {
    let mut state = OwnedState::default();
    for (config, bytes) in [
        ("network", &bundle.network),
        ("firewall", &bundle.firewall),
        ("ddns", &bundle.ddns),
    ] {
        let text = std::str::from_utf8(bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        for (section, options) in parse_named_sections(text) {
            if config == "network" && !owns_network_name(&section) {
                continue;
            }
            if section.starts_with("ely_") {
                if one(&options, MARKER) != Some("1") {
                    return Err(OpenWrtNetworkAccessCandidateError::OwnershipConflict(
                        format!("{config}.{section}"),
                    ));
                }
                if let Some(id) = managed_id(&section)
                    && ((config == "ddns" && section.starts_with("ely_ddns_"))
                        || (config == "network"
                            && section.starts_with("ely_vpn_")
                            && !section.starts_with("ely_vpn_peer_")))
                {
                    state.credential_ids.insert(id.to_owned());
                }
                state.sections.push((config.to_owned(), section.clone()));
                state.options.insert((config.to_owned(), section), options);
            }
        }
    }
    Ok(state)
}

#[cfg(target_os = "linux")]
pub(crate) fn has_bootable_native_ddns(bytes: &[u8]) -> io::Result<bool> {
    let text = std::str::from_utf8(bytes).map_err(io::Error::other)?;
    let mut found = false;
    for (section, options) in parse_named_sections(text) {
        if !section.starts_with("ely_ddns_")
            || one(&options, MARKER) != Some("1")
            || one(&options, "enabled") != Some("1")
        {
            continue;
        }
        let host = one(&options, "lookup_host").filter(|value| !value.is_empty());
        let zone = one(&options, "elysium_zone_name");
        let expected_domain =
            host.and_then(|host| crate::network_access::ddns_update_domain(host, zone));
        if host.is_none()
            || expected_domain.is_none()
            || expected_domain.as_deref() != one(&options, "domain")
            || (zone.is_some() && one(&options, "service_name") != Some("cloudflare.com-v4"))
            || !one(&options, "password").is_some_and(|value| !value.is_empty())
            || one(&options, "ip_source") != Some("network")
            || one(&options, "ip_network") != Some("wan")
            || one(&options, "use_https") != Some("1")
            || !matches!(
                one(&options, "service_name"),
                Some("cloudflare.com-v4" | "duckdns.org" | "no-ip.com" | "dynv6.com")
            )
        {
            return Err(io::Error::other(
                "saved native dynamic DNS settings are incomplete",
            ));
        }
        found = true;
    }
    Ok(found)
}

fn parse_named_sections(config: &str) -> Vec<(String, HashMap<String, Vec<String>>)> {
    let mut result = Vec::new();
    let mut current: Option<(String, HashMap<String, Vec<String>>)> = None;
    for line in config.lines().map(str::trim) {
        if line.starts_with("config ") {
            if let Some(value) = current.take() {
                result.push(value);
            }
            let mut parts = line.split_whitespace();
            let _ = parts.next();
            let _ = parts.next();
            current = parts
                .next()
                .map(unquote)
                .map(|name| (name.to_owned(), HashMap::new()));
        } else if let Some((_, options)) = current.as_mut() {
            let mut parts = line.splitn(3, char::is_whitespace);
            let directive = parts.next();
            let key = parts.next();
            let value = parts.next().map(str::trim).map(unquote);
            if matches!(directive, Some("option" | "list"))
                && let (Some(key), Some(value)) = (key, value)
            {
                options
                    .entry(key.to_owned())
                    .or_default()
                    .push(value.to_owned());
            }
        }
    }
    if let Some(value) = current {
        result.push(value);
    }
    result
}

fn render_batch(
    settings: &NetworkAccessSettings,
    current: &OwnedState,
) -> Result<String, OpenWrtNetworkAccessCandidateError> {
    let mut lines = current
        .sections
        .iter()
        .map(|(config, section)| format!("delete {config}.{section}"))
        .collect::<Vec<_>>();
    for route in &settings.routes {
        let section = format!("ely_route_{}", route.id);
        lines.extend([
            format!(
                "set network.{section}='{}'",
                if route.gateway.is_ipv4() {
                    "route"
                } else {
                    "route6"
                }
            ),
            format!("set network.{section}.{MARKER}='1'"),
            format!("set network.{section}.elysium_label='{}'", route.label),
            format!("set network.{section}.interface='lan'"),
            format!("set network.{section}.target='{}'", route.destination),
            format!("set network.{section}.gateway='{}'", route.gateway),
            format!(
                "set network.{section}.disabled='{}'",
                u8::from(!route.enabled)
            ),
        ]);
    }
    for forward in &settings.port_forwards {
        let section = format!("ely_forward_{}", forward.id);
        let protocol = match forward.protocol {
            ForwardProtocol::Tcp => "tcp",
            ForwardProtocol::Udp => "udp",
            ForwardProtocol::Both => "tcp udp",
        };
        lines.extend([
            format!("set firewall.{section}='redirect'"),
            format!("set firewall.{section}.{MARKER}='1'"),
            format!("set firewall.{section}.elysium_label='{}'", forward.label),
            format!("set firewall.{section}.name='Elysium {}'", forward.id),
            format!("set firewall.{section}.src='wan'"),
            format!("set firewall.{section}.dest='lan'"),
            format!("set firewall.{section}.target='DNAT'"),
            format!("set firewall.{section}.family='ipv4'"),
            format!("set firewall.{section}.proto='{protocol}'"),
            format!(
                "set firewall.{section}.src_dport='{}'",
                forward.external_port
            ),
            format!(
                "set firewall.{section}.dest_ip='{}'",
                forward.internal_address
            ),
            format!(
                "set firewall.{section}.dest_port='{}'",
                forward.internal_port
            ),
            format!(
                "set firewall.{section}.enabled='{}'",
                u8::from(forward.enabled)
            ),
        ]);
    }
    for profile in &settings.dynamic_dns {
        let section = format!("ely_ddns_{}", profile.id);
        let saved = current
            .options
            .get(&("ddns".to_owned(), section.clone()))
            .and_then(|options| one(options, "password"));
        let secret = resolve_secret(&profile.secret, saved, &section)?;
        lines.extend(render_ddns(profile, &section, secret));
    }
    for profile in &settings.vpn {
        let section = format!("ely_vpn_{}", profile.id);
        let peer = format!("ely_vpn_peer_{}", profile.id);
        let saved_private = current
            .options
            .get(&("network".to_owned(), section.clone()))
            .and_then(|options| one(options, "private_key"));
        let saved_preshared = current
            .options
            .get(&("network".to_owned(), peer.clone()))
            .and_then(|options| one(options, "preshared_key"));
        let private_key = resolve_secret(&profile.private_key, saved_private, &section)?;
        let preshared_key = profile
            .peer_preshared_key
            .as_ref()
            .map(|value| resolve_secret(value, saved_preshared, &peer))
            .transpose()?;
        lines.extend(render_vpn(
            profile,
            &section,
            &peer,
            private_key,
            preshared_key,
        ));
    }
    lines.extend(["commit network", "commit firewall", "commit ddns"].map(str::to_owned));
    lines.push(String::new());
    Ok(lines.join("\n"))
}

fn render_ddns(profile: &DynamicDnsProfile, section: &str, secret: &str) -> Vec<String> {
    let provider_username = if profile.provider
        == crate::network_access::DynamicDnsProvider::Cloudflare
        && (profile.username.eq_ignore_ascii_case("token")
            || profile.username.eq_ignore_ascii_case("bearer"))
    {
        "Bearer"
    } else {
        &profile.username
    };
    let mut lines = vec![
        format!("set ddns.{section}='service'"),
        format!("set ddns.{section}.{MARKER}='1'"),
        format!("set ddns.{section}.elysium_label='{}'", profile.label),
        format!(
            "set ddns.{section}.service_name='{}'",
            profile.provider.openwrt_service_name()
        ),
        format!("set ddns.{section}.lookup_host='{}'", profile.hostname),
        format!(
            "set ddns.{section}.domain='{}'",
            crate::network_access::ddns_update_domain(
                &profile.hostname,
                profile.zone_name.as_deref()
            )
            .expect("validated DDNS zone")
        ),
        format!("set ddns.{section}.username='{provider_username}'"),
        format!("set ddns.{section}.password='{secret}'"),
        format!("set ddns.{section}.ip_source='network'"),
        format!("set ddns.{section}.ip_network='wan'"),
        format!("set ddns.{section}.use_https='1'"),
        format!("set ddns.{section}.enabled='{}'", u8::from(profile.enabled)),
    ];
    if let Some(zone) = &profile.zone_name {
        lines.push(format!("set ddns.{section}.elysium_zone_name='{zone}'"));
    }
    lines
}

fn render_vpn(
    profile: &WireGuardClientProfile,
    section: &str,
    peer: &str,
    private_key: &str,
    preshared_key: Option<&str>,
) -> Vec<String> {
    let mut lines = vec![
        format!("set network.{section}='interface'"),
        format!("set network.{section}.{MARKER}='1'"),
        format!("set network.{section}.elysium_label='{}'", profile.label),
        format!("set network.{section}.proto='wireguard'"),
        format!("set network.{section}.private_key='{private_key}'"),
        format!("add_list network.{section}.addresses='{}'", profile.address),
        format!(
            "set network.{section}.disabled='{}'",
            u8::from(!profile.enabled)
        ),
        format!("set network.{peer}='wireguard_{section}'"),
        format!("set network.{peer}.{MARKER}='1'"),
        format!(
            "set network.{peer}.public_key='{}'",
            profile.peer_public_key
        ),
        format!(
            "set network.{peer}.endpoint_host='{}'",
            profile.endpoint_host
        ),
        format!(
            "set network.{peer}.endpoint_port='{}'",
            profile.endpoint_port
        ),
        format!("set network.{peer}.route_allowed_ips='1'"),
        format!("set network.{peer}.persistent_keepalive='25'"),
    ];
    if let Some(value) = preshared_key {
        lines.push(format!("set network.{peer}.preshared_key='{value}'"));
    }
    for value in &profile.allowed_networks {
        lines.push(format!("add_list network.{peer}.allowed_ips='{value}'"));
    }
    for value in &profile.dns_servers {
        lines.push(format!("add_list network.{section}.dns='{value}'"));
    }
    let zone = format!("ely_vpn_zone_{}", profile.id);
    let forwarding = format!("ely_vpn_lan_{}", profile.id);
    lines.extend([
        format!("set firewall.{zone}='zone'"),
        format!("set firewall.{zone}.{MARKER}='1'"),
        format!("set firewall.{zone}.name='ely_vpn_{}'", profile.id),
        format!("add_list firewall.{zone}.network='{section}'"),
        format!("set firewall.{zone}.input='REJECT'"),
        format!("set firewall.{zone}.output='ACCEPT'"),
        format!("set firewall.{zone}.forward='REJECT'"),
        format!("set firewall.{zone}.masq='1'"),
        format!(
            "set firewall.{zone}.enabled='{}'",
            u8::from(profile.enabled)
        ),
        format!("set firewall.{forwarding}='forwarding'"),
        format!("set firewall.{forwarding}.{MARKER}='1'"),
        format!("set firewall.{forwarding}.src='lan'"),
        format!("set firewall.{forwarding}.dest='ely_vpn_{}'", profile.id),
        format!(
            "set firewall.{forwarding}.enabled='{}'",
            u8::from(profile.enabled)
        ),
    ]);
    lines
}

fn resolve_secret<'a>(
    change: &'a SecretChange,
    saved: Option<&'a str>,
    section: &str,
) -> Result<&'a str, OpenWrtNetworkAccessCandidateError> {
    match change {
        SecretChange::Replace { value } => Ok(value),
        SecretChange::Keep => saved
            .filter(|value| !value.is_empty())
            .ok_or_else(|| OpenWrtNetworkAccessCandidateError::MissingSecret(section.to_owned())),
    }
}

fn one<'a>(options: &'a HashMap<String, Vec<String>>, key: &str) -> Option<&'a str> {
    options
        .get(key)
        .and_then(|values| values.first())
        .map(String::as_str)
}

fn managed_id(section: &str) -> Option<&str> {
    [
        "ely_route_",
        "ely_forward_",
        "ely_ddns_",
        "ely_vpn_peer_",
        "ely_vpn_zone_",
        "ely_vpn_lan_",
        "ely_vpn_",
    ]
    .iter()
    .find_map(|prefix| section.strip_prefix(prefix))
    .filter(|id| !id.is_empty())
}

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('\'')
        .and_then(|value| value.strip_suffix('\''))
        .or_else(|| {
            value
                .strip_prefix('"')
                .and_then(|value| value.strip_suffix('"'))
        })
        .unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_access::{DynamicDnsProvider, ForwardProtocol};

    fn original() -> OpenWrtNetworkAccessConfigBundle {
        OpenWrtNetworkAccessConfigBundle::new(
            b"config interface 'lan'\n option proto 'static'\n".to_vec(),
            b"config defaults 'defaults'\n option input 'REJECT'\n option forward 'REJECT'\n option output 'ACCEPT'\n".to_vec(),
            b"config ddns 'global'\n".to_vec(),
        ).unwrap()
    }

    #[test]
    fn access_updates_never_delete_wan_sessions_or_world_routing() {
        let mut bundle = original();
        bundle.network.extend_from_slice(b"config interface 'ely_w002'\n option elysium_managed '1'\n option proto 'pppoe'\nconfig rule 'ely_world_v4'\n option elysium_managed '1'\nconfig route 'ely_route_office'\n option elysium_managed '1'\n");
        let state = parse_owned(&bundle).unwrap();
        let batch = render_batch(&NetworkAccessSettings::default(), &state).unwrap();
        assert!(batch.starts_with("delete network.ely_route_office\n"));
        assert!(!batch.contains("ely_w"));
    }

    #[test]
    fn empty_plan_preserves_standard_protection_and_only_commits_fixed_files() {
        let state = parse_owned(&original()).unwrap();
        let batch = render_batch(&NetworkAccessSettings::default(), &state).unwrap();
        assert_eq!(batch, "commit network\ncommit firewall\ncommit ddns\n");
        assert!(!batch.contains("defaults.input"));
    }

    #[test]
    fn candidate_uses_owned_named_sections_and_never_accepts_raw_targets() {
        let settings = NetworkAccessSettings {
            routes: vec![HomeRoute {
                id: "studio".into(),
                label: "工作室".into(),
                enabled: true,
                destination: "192.168.80.0/24".into(),
                gateway: "192.168.1.2".parse().unwrap(),
            }],
            port_forwards: vec![PortForward {
                id: "nas".into(),
                label: "NAS".into(),
                enabled: true,
                protocol: ForwardProtocol::Both,
                external_port: 8443,
                internal_address: "192.168.1.20".parse().unwrap(),
                internal_port: 443,
            }],
            dynamic_dns: vec![DynamicDnsProfile {
                id: "home".into(),
                label: "家庭域名".into(),
                enabled: true,
                provider: DynamicDnsProvider::Cloudflare,
                hostname: "home.example.com".into(),
                zone_name: Some("example.com".into()),
                username: "token".into(),
                secret: SecretChange::Replace {
                    value: "abc_DEF-123".into(),
                },
            }],
            vpn: vec![],
        };
        let state = parse_owned(&original()).unwrap();
        settings.validate(&state.credential_ids).unwrap();
        let batch = render_batch(&settings, &state).unwrap();
        assert!(batch.contains("set network.ely_route_studio.interface='lan'"));
        assert!(batch.contains("set firewall.ely_forward_nas.src='wan'"));
        assert!(batch.contains("set firewall.ely_forward_nas.dest='lan'"));
        assert!(batch.contains("set ddns.ely_ddns_home.use_https='1'"));
        assert!(batch.contains("set ddns.ely_ddns_home.domain='home@example.com'"));
        assert!(batch.contains("set ddns.ely_ddns_home.lookup_host='home.example.com'"));
        assert!(batch.contains("set ddns.ely_ddns_home.username='Bearer'"));
        assert!(!batch.contains("/etc/"));
        assert!(!batch.contains("nft"));
    }

    #[test]
    fn foreign_similarly_named_section_fails_closed() {
        let bundle = OpenWrtNetworkAccessConfigBundle::new(
            b"config route 'ely_route_foreign'\n option target '192.168.2.0/24'\n".to_vec(),
            b"config defaults 'defaults'\n".to_vec(),
            b"config ddns 'global'\n".to_vec(),
        )
        .unwrap();
        assert!(matches!(
            parse_owned(&bundle),
            Err(OpenWrtNetworkAccessCandidateError::OwnershipConflict(_))
        ));
    }
}
