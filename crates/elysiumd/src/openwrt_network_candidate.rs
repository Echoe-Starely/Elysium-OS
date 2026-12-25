use crate::openwrt_network_plan::{OpenWrtNetworkPlanError, OpenWrtNetworkRolePlan};
use crate::openwrt_single_wan_transaction::OpenWrtSingleWanConfigBundle;
use crate::openwrt_uci::IsolatedUciConfig;
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::Stdio;

#[derive(Debug)]
pub enum OpenWrtNetworkCandidateError {
    Io(io::Error),
    Plan(OpenWrtNetworkPlanError),
    MissingLanBridge,
    AmbiguousLanBridge,
    UciFailed(String),
}

impl fmt::Display for OpenWrtNetworkCandidateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "network candidate I/O failed: {error}"),
            Self::Plan(error) => write!(formatter, "network role plan failed: {error}"),
            Self::MissingLanBridge => {
                formatter.write_str("the LAN bridge device section was not found")
            }
            Self::AmbiguousLanBridge => {
                formatter.write_str("multiple LAN bridge device sections were found")
            }
            Self::UciFailed(message) => {
                write!(formatter, "isolated UCI rendering failed: {message}")
            }
        }
    }
}

impl std::error::Error for OpenWrtNetworkCandidateError {}

impl From<io::Error> for OpenWrtNetworkCandidateError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<OpenWrtNetworkPlanError> for OpenWrtNetworkCandidateError {
    fn from(error: OpenWrtNetworkPlanError) -> Self {
        Self::Plan(error)
    }
}

#[derive(Debug, Clone)]
pub struct OpenWrtNetworkCandidateRenderer {
    network_config_path: PathBuf,
    uci_program: PathBuf,
}

impl OpenWrtNetworkCandidateRenderer {
    pub fn production() -> Self {
        Self {
            network_config_path: PathBuf::from("/etc/config/network"),
            uci_program: PathBuf::from("/sbin/uci"),
        }
    }

    pub fn render(
        &self,
        plan: &OpenWrtNetworkRolePlan,
    ) -> Result<Vec<u8>, OpenWrtNetworkCandidateError> {
        self.render_roles(plan, None)
    }

    pub fn render_connection(
        &self,
        device: &str,
        connection: &crate::openwrt_multi_uplink_candidate::UplinkConnection,
    ) -> Result<Vec<u8>, OpenWrtNetworkCandidateError> {
        let original = fs::read(&self.network_config_path)?;
        self.render_connection_from(&original, device, connection)
    }

    pub fn render_roles_and_connection(
        &self,
        plan: &OpenWrtNetworkRolePlan,
        connection: &crate::openwrt_multi_uplink_candidate::UplinkConnection,
    ) -> Result<Vec<u8>, OpenWrtNetworkCandidateError> {
        self.render_roles(plan, Some(connection))
    }

    fn render_roles(
        &self,
        plan: &OpenWrtNetworkRolePlan,
        connection: Option<&crate::openwrt_multi_uplink_candidate::UplinkConnection>,
    ) -> Result<Vec<u8>, OpenWrtNetworkCandidateError> {
        let original = fs::read(&self.network_config_path)?;
        let text = std::str::from_utf8(&original)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let ports = plan.render_port_changes(&find_lan_bridge_section(text)?)?;
        let batch = crate::openwrt_multi_uplink_candidate::single_wan::network_batch(
            text,
            &plan.wan_port,
            connection,
            Some(ports),
        )
        .map_err(io::Error::other)?;
        self.render_batch(&original, &batch, connection.is_some())
    }

    pub fn with_wan_firewall(
        &self,
        network: Vec<u8>,
        connection: &crate::openwrt_multi_uplink_candidate::UplinkConnection,
    ) -> Result<OpenWrtSingleWanConfigBundle, OpenWrtNetworkCandidateError> {
        let path = self.network_config_path.with_file_name("firewall");
        let mut firewall = fs::read(path)?;
        if matches!(
            connection,
            crate::openwrt_multi_uplink_candidate::UplinkConnection::Pppoe { .. }
        ) {
            firewall = self.render_pppoe_firewall(&firewall)?;
        }
        Ok(OpenWrtSingleWanConfigBundle::new(network, firewall)?)
    }

    pub fn existing_pppoe_association(
        &self,
        device: &str,
    ) -> Result<Option<OpenWrtSingleWanConfigBundle>, OpenWrtNetworkCandidateError> {
        let network = fs::read(&self.network_config_path)?;
        let text = std::str::from_utf8(&network)
            .map_err(|_| io::Error::other("network config is not UTF-8"))?;
        if !crate::openwrt_multi_uplink_candidate::single_wan::existing_pppoe_device(text, device) {
            return Ok(None);
        }
        let firewall = fs::read(self.network_config_path.with_file_name("firewall"))?;
        let candidate = self.render_pppoe_firewall(&firewall)?;
        if candidate == firewall {
            return Ok(None);
        }
        Ok(Some(OpenWrtSingleWanConfigBundle::new(network, candidate)?))
    }

    fn render_pppoe_firewall(
        &self,
        firewall: &[u8],
    ) -> Result<Vec<u8>, OpenWrtNetworkCandidateError> {
        let text = std::str::from_utf8(firewall)
            .map_err(|_| io::Error::other("firewall config is not UTF-8"))?;
        let batch = crate::openwrt_multi_uplink_candidate::single_wan::firewall_batch(text)
            .map_err(io::Error::other)?;
        if batch.is_empty() {
            return Ok(firewall.to_vec());
        }
        self.render_config_batch("firewall", firewall, &batch, true)
    }

    fn render_connection_from(
        &self,
        original: &[u8],
        device: &str,
        connection: &crate::openwrt_multi_uplink_candidate::UplinkConnection,
    ) -> Result<Vec<u8>, OpenWrtNetworkCandidateError> {
        let text = std::str::from_utf8(original)
            .map_err(|_| io::Error::other("network config is not UTF-8"))?;
        let batch =
            crate::openwrt_multi_uplink_candidate::single_wan::batch(text, device, connection)
                .map_err(io::Error::other)?;
        self.render_batch(original, &batch, true)
    }

    fn render_batch(
        &self,
        original: &[u8],
        batch: &str,
        redact_errors: bool,
    ) -> Result<Vec<u8>, OpenWrtNetworkCandidateError> {
        self.render_config_batch("network", original, batch, redact_errors)
    }

    fn render_config_batch(
        &self,
        package: &str,
        original: &[u8],
        batch: &str,
        redact_errors: bool,
    ) -> Result<Vec<u8>, OpenWrtNetworkCandidateError> {
        let temporary = IsolatedUciConfig::new(&[(package, original)])?;
        let batch = temporary.batch(batch)?;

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
            return Err(OpenWrtNetworkCandidateError::UciFailed(if redact_errors {
                "connection candidate rendering failed".to_owned()
            } else {
                String::from_utf8_lossy(&output.stderr).trim().to_owned()
            }));
        }
        Ok(temporary.read(package)?)
    }
}

pub fn find_lan_bridge_section(config: &str) -> Result<String, OpenWrtNetworkCandidateError> {
    let mut device_index = 0usize;
    let mut current: Option<(String, bool, bool)> = None;
    let mut matches = Vec::new();
    let finish = |current: &mut Option<(String, bool, bool)>, matches: &mut Vec<String>| {
        if let Some((reference, is_bridge, is_lan)) = current.take()
            && is_bridge
            && is_lan
        {
            matches.push(reference);
        }
    };

    for raw in config.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("config ") {
            finish(&mut current, &mut matches);
            let mut fields = rest.split_whitespace();
            if fields.next() == Some("device") {
                let reference = fields
                    .next()
                    .map(unquote)
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("@device[{device_index}]"));
                current = Some((reference, false, false));
                device_index += 1;
            }
            continue;
        }
        if let Some((_, is_bridge, is_lan)) = current.as_mut() {
            let mut fields = line.split_whitespace();
            if fields.next() != Some("option") {
                continue;
            }
            let key = fields.next().unwrap_or_default();
            let value = unquote(fields.next().unwrap_or_default());
            if key == "type" && value == "bridge" {
                *is_bridge = true;
            }
            if key == "name" && value == "br-lan" {
                *is_lan = true;
            }
        }
    }
    finish(&mut current, &mut matches);
    match matches.len() {
        0 => Err(OpenWrtNetworkCandidateError::MissingLanBridge),
        1 => Ok(matches.pop().expect("one bridge")),
        _ => Err(OpenWrtNetworkCandidateError::AmbiguousLanBridge),
    }
}

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('\'')
        .and_then(|v| v.strip_suffix('\''))
        .or_else(|| value.strip_prefix('"').and_then(|v| v.strip_suffix('"')))
        .unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires the packaged OpenWrt UCI executable"]
    fn explicit_wan6_survives_role_and_protocol_changes_with_packaged_uci() {
        use crate::openwrt_multi_uplink_candidate::UplinkConnection;

        let uci = std::env::var_os("ELYSIUM_TEST_UCI").expect("packaged UCI path");
        let directory = std::env::temp_dir().join(format!("elysium-wan6-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let network = directory.join("network");
        let original = "config device 'br'\n option name 'br-lan'\n option type 'bridge'\n list ports 'eth1'\nconfig interface 'wan'\n option device 'eth0'\n option proto 'dhcp'\n option ipv6 ''\nconfig interface 'wan6'\n option proto 'dhcpv6'\n option device 'eth0'\n option reqprefix '56'\n";
        fs::write(&network, original).unwrap();
        let renderer = OpenWrtNetworkCandidateRenderer {
            network_config_path: network.clone(),
            uci_program: uci.into(),
        };
        let plan = OpenWrtNetworkRolePlan {
            wan_port: "eth1".into(),
            lan_ports: vec!["eth0".into()],
            unassigned_ports: vec![],
        };
        let ppp = UplinkConnection::Pppoe {
            username: "fixture".into(),
            password: "fixture".into(),
        };
        let candidate =
            String::from_utf8(renderer.render_roles_and_connection(&plan, &ppp).unwrap()).unwrap();
        assert!(candidate.contains("option ipv6 '1'"));
        assert!(candidate.contains("option device '@wan'"));
        assert!(candidate.contains("option reqprefix '56'"));
        assert_eq!(fs::read_to_string(&network).unwrap(), original);

        fs::write(&network, candidate).unwrap();
        let moved = String::from_utf8(renderer.render(&plan).unwrap()).unwrap();
        assert!(moved.contains("option device '@wan'"));
        let dhcp = String::from_utf8(
            renderer
                .render_connection("eth1", &UplinkConnection::Dhcp)
                .unwrap(),
        )
        .unwrap();
        let ipv6_section = dhcp.split("config interface 'wan6'").nth(1).unwrap();
        assert!(ipv6_section.contains("option device 'eth1'"));
        assert!(ipv6_section.contains("option reqprefix '56'"));
        assert!(!dhcp.contains("option ipv6 "));
        assert!(!dhcp.contains("elysium_previous_ppp_ipv6"));
        fs::remove_file(network).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn resolves_named_and_anonymous_lan_bridge_sections() {
        let named = "config device 'lan_bridge'\n option name 'br-lan'\n option type 'bridge'\n";
        assert_eq!(find_lan_bridge_section(named).unwrap(), "lan_bridge");
        let anonymous = "config device\n option name 'lo'\nconfig device\n option type 'bridge'\n option name 'br-lan'\n";
        assert_eq!(find_lan_bridge_section(anonymous).unwrap(), "@device[1]");
    }

    #[test]
    fn missing_or_ambiguous_bridge_fails_closed() {
        assert!(matches!(
            find_lan_bridge_section("config interface 'lan'\n"),
            Err(OpenWrtNetworkCandidateError::MissingLanBridge)
        ));
        let duplicate = "config device 'a'\n option type 'bridge'\n option name 'br-lan'\nconfig device 'b'\n option name 'br-lan'\n option type 'bridge'\n";
        assert!(matches!(
            find_lan_bridge_section(duplicate),
            Err(OpenWrtNetworkCandidateError::AmbiguousLanBridge)
        ));
    }
}
