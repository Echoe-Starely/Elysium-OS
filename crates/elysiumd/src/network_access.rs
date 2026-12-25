use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

pub const MAX_ROUTES: usize = 32;
pub const MAX_PORT_FORWARDS: usize = 64;
pub const MAX_DYNAMIC_DNS_PROFILES: usize = 16;
pub const MAX_VPN_PROFILES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkAccessSettings {
    pub routes: Vec<HomeRoute>,
    pub port_forwards: Vec<PortForward>,
    pub dynamic_dns: Vec<DynamicDnsProfile>,
    pub vpn: Vec<WireGuardClientProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HomeRoute {
    pub id: String,
    pub label: String,
    pub enabled: bool,
    pub destination: String,
    pub gateway: IpAddr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortForward {
    pub id: String,
    pub label: String,
    pub enabled: bool,
    pub protocol: ForwardProtocol,
    pub external_port: u16,
    pub internal_address: Ipv4Addr,
    pub internal_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ForwardProtocol {
    Tcp,
    Udp,
    Both,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DynamicDnsProfile {
    pub id: String,
    pub label: String,
    pub enabled: bool,
    pub provider: DynamicDnsProvider,
    pub hostname: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_name: Option<String>,
    pub username: String,
    pub secret: SecretChange,
}

impl fmt::Debug for DynamicDnsProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DynamicDnsProfile")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("enabled", &self.enabled)
            .field("provider", &self.provider)
            .field("hostname", &self.hostname)
            .field("zone_name", &self.zone_name)
            .field("username", &self.username)
            .field("secret", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DynamicDnsProvider {
    Cloudflare,
    DuckDns,
    NoIp,
    Dynv6,
}

impl DynamicDnsProvider {
    pub fn openwrt_service_name(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare.com-v4",
            Self::DuckDns => "duckdns.org",
            Self::NoIp => "no-ip.com",
            Self::Dynv6 => "dynv6.com",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "mode",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum SecretChange {
    Keep,
    Replace { value: String },
}

impl fmt::Debug for SecretChange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Keep => formatter.write_str("Keep"),
            Self::Replace { .. } => formatter.write_str("Replace(<redacted>)"),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireGuardClientProfile {
    pub id: String,
    pub label: String,
    pub enabled: bool,
    pub mode: VpnRouteMode,
    pub address: String,
    pub private_key: SecretChange,
    pub peer_public_key: String,
    pub peer_preshared_key: Option<SecretChange>,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub allowed_networks: Vec<String>,
    pub dns_servers: Vec<IpAddr>,
}

impl fmt::Debug for WireGuardClientProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WireGuardClientProfile")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("enabled", &self.enabled)
            .field("mode", &self.mode)
            .field("address", &self.address)
            .field("private_key", &"<redacted>")
            .field("peer_public_key", &self.peer_public_key)
            .field(
                "peer_preshared_key",
                &self.peer_preshared_key.as_ref().map(|_| "<redacted>"),
            )
            .field("endpoint_host", &self.endpoint_host)
            .field("endpoint_port", &self.endpoint_port)
            .field("allowed_networks", &self.allowed_networks)
            .field("dns_servers", &self.dns_servers)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum VpnRouteMode {
    RemoteNetwork,
    AllTraffic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkAccessSnapshot {
    pub schema_version: u8,
    pub source: NetworkAccessSource,
    pub firewall_protection: FirewallProtection,
    pub routes: Vec<HomeRoute>,
    pub port_forwards: Vec<PortForward>,
    pub dynamic_dns: Vec<DynamicDnsSummary>,
    pub vpn: Vec<WireGuardClientSummary>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NetworkAccessSource {
    Openwrt,
    Simulation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FirewallProtection {
    Standard,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DynamicDnsSummary {
    pub id: String,
    pub label: String,
    pub enabled: bool,
    pub provider: DynamicDnsProvider,
    pub hostname: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_name: Option<String>,
    pub username: String,
    pub secret_configured: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireGuardClientSummary {
    pub id: String,
    pub label: String,
    pub enabled: bool,
    pub mode: VpnRouteMode,
    pub address: String,
    pub peer_public_key: String,
    pub preshared_key_configured: bool,
    pub private_key_configured: bool,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub allowed_networks: Vec<String>,
    pub dns_servers: Vec<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkAccessValidationError {
    TooManyEntries,
    InvalidIdentity,
    DuplicateIdentity,
    InvalidRoute,
    InvalidPortForward,
    ConflictingPortForward,
    InvalidDynamicDns,
    InvalidDynamicDnsZone,
    InvalidVpn,
    MissingSecret,
}

impl fmt::Display for NetworkAccessValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::TooManyEntries => "one or more network access lists exceed the product limit",
            Self::InvalidIdentity => "every entry requires a safe identifier and a short name",
            Self::DuplicateIdentity => {
                "entry identifiers must be unique across network access settings"
            }
            Self::InvalidRoute => "a fixed route destination or gateway is invalid",
            Self::InvalidPortForward => "a service opening uses an unsafe address or port",
            Self::ConflictingPortForward => {
                "two service openings use the same external protocol and port"
            }
            Self::InvalidDynamicDns => "a dynamic domain profile is incomplete or invalid",
            Self::InvalidDynamicDnsZone => {
                "a DNS zone must be the Cloudflare hostname itself or a parent of that hostname"
            }
            Self::InvalidVpn => "an encrypted connection profile is incomplete or invalid",
            Self::MissingSecret => "a new credential or key must be supplied",
        })
    }
}

impl std::error::Error for NetworkAccessValidationError {}

impl NetworkAccessSettings {
    pub fn validate(
        &self,
        existing_ids: &HashSet<String>,
    ) -> Result<(), NetworkAccessValidationError> {
        if self.routes.len() > MAX_ROUTES
            || self.port_forwards.len() > MAX_PORT_FORWARDS
            || self.dynamic_dns.len() > MAX_DYNAMIC_DNS_PROFILES
            || self.vpn.len() > MAX_VPN_PROFILES
        {
            return Err(NetworkAccessValidationError::TooManyEntries);
        }
        let mut ids = HashSet::new();
        for (id, label) in self
            .routes
            .iter()
            .map(|v| (&v.id, &v.label))
            .chain(self.port_forwards.iter().map(|v| (&v.id, &v.label)))
            .chain(self.dynamic_dns.iter().map(|v| (&v.id, &v.label)))
            .chain(self.vpn.iter().map(|v| (&v.id, &v.label)))
        {
            if !valid_id(id) || !valid_label(label) {
                return Err(NetworkAccessValidationError::InvalidIdentity);
            }
            if !ids.insert(id.clone()) {
                return Err(NetworkAccessValidationError::DuplicateIdentity);
            }
        }
        for route in &self.routes {
            let Some((address, prefix)) = parse_cidr(&route.destination) else {
                return Err(NetworkAccessValidationError::InvalidRoute);
            };
            if address.is_ipv4() != route.gateway.is_ipv4()
                || invalid_unicast(route.gateway)
                || !is_canonical_network(address, prefix)
            {
                return Err(NetworkAccessValidationError::InvalidRoute);
            }
        }
        let mut exposed = HashSet::new();
        for forward in &self.port_forwards {
            if forward.external_port == 0
                || forward.internal_port == 0
                || !forward.internal_address.is_private()
                || forward.internal_address.is_unspecified()
                || forward.internal_address.is_broadcast()
                || forward.internal_address.is_multicast()
            {
                return Err(NetworkAccessValidationError::InvalidPortForward);
            }
            for protocol in forward.protocol.protocols() {
                if !exposed.insert((protocol, forward.external_port)) {
                    return Err(NetworkAccessValidationError::ConflictingPortForward);
                }
            }
        }
        for profile in &self.dynamic_dns {
            if let Some(zone) = &profile.zone_name
                && (profile.provider != DynamicDnsProvider::Cloudflare
                    || ddns_update_domain(&profile.hostname, Some(zone)).is_none())
            {
                return Err(NetworkAccessValidationError::InvalidDynamicDnsZone);
            }
            if !valid_hostname(&profile.hostname)
                || !valid_credential_component(&profile.username, 256)
                || matches!(&profile.secret, SecretChange::Replace { value } if !valid_credential_component(value, 1024))
                || (!existing_ids.contains(&profile.id)
                    && matches!(profile.secret, SecretChange::Keep))
            {
                return Err(
                    if !existing_ids.contains(&profile.id)
                        && matches!(profile.secret, SecretChange::Keep)
                    {
                        NetworkAccessValidationError::MissingSecret
                    } else {
                        NetworkAccessValidationError::InvalidDynamicDns
                    },
                );
            }
        }
        for profile in &self.vpn {
            let Some((address, prefix)) = parse_cidr(&profile.address) else {
                return Err(NetworkAccessValidationError::InvalidVpn);
            };
            if invalid_unicast(address)
                || prefix == 0
                || profile.endpoint_port == 0
                || !valid_hostname(&profile.endpoint_host)
                || !valid_wireguard_key(&profile.peer_public_key)
                || profile.allowed_networks.is_empty()
                || profile.allowed_networks.len() > 32
                || profile
                    .allowed_networks
                    .iter()
                    .any(|value| parse_cidr(value).is_none())
                || profile.dns_servers.len() > 4
                || profile.dns_servers.iter().copied().any(invalid_unicast)
                || matches!(&profile.private_key, SecretChange::Replace { value } if !valid_wireguard_key(value))
                || matches!(&profile.peer_preshared_key, Some(SecretChange::Replace { value }) if !valid_wireguard_key(value))
                || (!existing_ids.contains(&profile.id)
                    && matches!(profile.private_key, SecretChange::Keep))
            {
                return Err(
                    if !existing_ids.contains(&profile.id)
                        && matches!(profile.private_key, SecretChange::Keep)
                    {
                        NetworkAccessValidationError::MissingSecret
                    } else {
                        NetworkAccessValidationError::InvalidVpn
                    },
                );
            }
            if profile.mode == VpnRouteMode::AllTraffic
                && !profile
                    .allowed_networks
                    .iter()
                    .any(|value| value == "0.0.0.0/0" || value == "::/0")
            {
                return Err(NetworkAccessValidationError::InvalidVpn);
            }
        }
        Ok(())
    }
}

impl ForwardProtocol {
    fn protocols(self) -> &'static [&'static str] {
        match self {
            Self::Tcp => &["tcp"],
            Self::Udp => &["udp"],
            Self::Both => &["tcp", "udp"],
        }
    }
}

fn valid_id(value: &str) -> bool {
    (1..=32).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || (index > 0 && matches!(byte, b'_' | b'-'))
        })
}

fn valid_label(value: &str) -> bool {
    !value.trim().is_empty()
        && value.chars().count() <= 64
        && !value
            .chars()
            .any(|value| value.is_control() || matches!(value, '\'' | '\\'))
}

fn valid_credential_component(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b':' | b'@' | b'-'
                )
        })
}

pub(crate) fn ddns_update_domain(hostname: &str, zone_name: Option<&str>) -> Option<String> {
    if !valid_hostname(hostname) {
        return None;
    }
    let Some(zone) = zone_name else {
        return Some(hostname.to_owned());
    };
    if !valid_hostname(zone) {
        return None;
    }
    let hostname = hostname.to_ascii_lowercase();
    let zone = zone.to_ascii_lowercase();
    if hostname == zone {
        return Some(format!("@{zone}"));
    }
    let name = hostname.strip_suffix(&format!(".{zone}"))?;
    Some(format!("{name}@{zone}"))
}

fn valid_hostname(value: &str) -> bool {
    (1..=253).contains(&value.len())
        && !value.starts_with('.')
        && !value.ends_with('.')
        && value.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn valid_wireguard_key(value: &str) -> bool {
    value.len() == 44
        && value.ends_with('=')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
}

fn parse_cidr(value: &str) -> Option<(IpAddr, u8)> {
    let (address, prefix) = value.split_once('/')?;
    let address = address.parse::<IpAddr>().ok()?;
    let prefix = prefix.parse::<u8>().ok()?;
    if (address.is_ipv4() && prefix <= 32) || (address.is_ipv6() && prefix <= 128) {
        Some((address, prefix))
    } else {
        None
    }
}

fn is_canonical_network(address: IpAddr, prefix: u8) -> bool {
    match address {
        IpAddr::V4(address) => {
            let mask = u32::MAX.checked_shl((32 - prefix) as u32).unwrap_or(0);
            u32::from(address) & mask == u32::from(address)
        }
        IpAddr::V6(address) => {
            let mask = u128::MAX.checked_shl((128 - prefix) as u32).unwrap_or(0);
            u128::from(address) & mask == u128::from(address)
        }
    }
}

fn invalid_unicast(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(value) => value.is_unspecified() || value.is_broadcast() || value.is_multicast(),
        IpAddr::V6(value) => value.is_unspecified() || value.is_multicast(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: char) -> String {
        format!("{}=", byte.to_string().repeat(43))
    }

    fn settings() -> NetworkAccessSettings {
        NetworkAccessSettings {
            routes: vec![HomeRoute {
                id: "studio".to_owned(),
                label: "工作室网络".to_owned(),
                enabled: true,
                destination: "192.168.80.0/24".to_owned(),
                gateway: "192.168.1.2".parse().unwrap(),
            }],
            port_forwards: vec![PortForward {
                id: "nas_https".to_owned(),
                label: "NAS 安全访问".to_owned(),
                enabled: true,
                protocol: ForwardProtocol::Tcp,
                external_port: 8443,
                internal_address: "192.168.1.20".parse().unwrap(),
                internal_port: 443,
            }],
            dynamic_dns: vec![DynamicDnsProfile {
                id: "home_domain".to_owned(),
                label: "家庭域名".to_owned(),
                enabled: true,
                provider: DynamicDnsProvider::Cloudflare,
                hostname: "home.example.com".to_owned(),
                zone_name: Some("example.com".to_owned()),
                username: "token".to_owned(),
                secret: SecretChange::Replace {
                    value: "credential-leak".to_owned(),
                },
            }],
            vpn: vec![WireGuardClientProfile {
                id: "office".to_owned(),
                label: "办公室".to_owned(),
                enabled: true,
                mode: VpnRouteMode::RemoteNetwork,
                address: "10.8.0.2/32".to_owned(),
                private_key: SecretChange::Replace { value: key('A') },
                peer_public_key: key('B'),
                peer_preshared_key: None,
                endpoint_host: "vpn.example.com".to_owned(),
                endpoint_port: 51820,
                allowed_networks: vec!["10.20.0.0/16".to_owned()],
                dns_servers: vec!["10.20.0.1".parse().unwrap()],
            }],
        }
    }

    #[test]
    fn validates_a_complete_user_facing_access_plan() {
        settings().validate(&HashSet::new()).unwrap();
    }

    #[test]
    fn rejects_duplicate_external_ports_and_non_canonical_routes() {
        let mut value = settings();
        value.routes[0].destination = "192.168.80.4/24".to_owned();
        assert_eq!(
            value.validate(&HashSet::new()),
            Err(NetworkAccessValidationError::InvalidRoute)
        );

        let mut value = settings();
        let mut duplicate = value.port_forwards[0].clone();
        duplicate.id = "duplicate".to_owned();
        value.port_forwards.push(duplicate);
        assert_eq!(
            value.validate(&HashSet::new()),
            Err(NetworkAccessValidationError::ConflictingPortForward)
        );
    }

    #[test]
    fn never_prints_credentials_or_private_keys() {
        let value = settings();
        let debug = format!("{:?} {:?}", value.dynamic_dns[0], value.vpn[0]);
        assert!(!debug.contains("credential-leak"));
        assert!(!debug.contains(&key('A')));
    }

    #[test]
    fn provider_zone_preserves_subdomains_and_rejects_unrelated_or_unsafe_zones() {
        assert_eq!(
            ddns_update_domain("Home.Sub.Example.Co.Uk", Some("EXAMPLE.CO.UK")),
            Some("home.sub@example.co.uk".into())
        );
        assert_eq!(
            ddns_update_domain("example.com", Some("example.com")),
            Some("@example.com".into())
        );
        for zone in [
            "other.com",
            "ample.com",
            "example.com.evil",
            "example.com'",
            "example.com\n",
        ] {
            let mut value = settings();
            value.dynamic_dns[0].zone_name = Some(zone.into());
            assert_eq!(
                value.validate(&HashSet::new()),
                Err(NetworkAccessValidationError::InvalidDynamicDnsZone)
            );
        }
        let mut value = settings();
        value.dynamic_dns[0].zone_name = None;
        value.validate(&HashSet::new()).unwrap();
        value.dynamic_dns[0].provider = DynamicDnsProvider::DuckDns;
        value.dynamic_dns[0].zone_name = Some("example.com".into());
        assert_eq!(
            value.validate(&HashSet::new()),
            Err(NetworkAccessValidationError::InvalidDynamicDnsZone)
        );
    }
}
