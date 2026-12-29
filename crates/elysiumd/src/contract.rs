use serde::{Deserialize, Serialize};

pub const CPU_USAGE_WINDOW_SECONDS: u8 = 5;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemSnapshot {
    pub schema_version: u8,
    pub observed_at: String,
    pub source: SnapshotSource,
    pub device: DeviceSnapshot,
    pub network: NetworkSnapshot,
    pub resources: ResourceSnapshot,
    pub ports: Vec<PortSnapshot>,
    pub devices: ConnectedDeviceSnapshot,
    pub alerts: Vec<AlertSnapshot>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SnapshotSource {
    Mock,
    Openwrt,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSnapshot {
    pub hostname: String,
    pub model: String,
    pub architecture: Architecture,
    pub os_version: String,
    pub firmware_version: String,
    pub kernel_version: String,
    pub uptime_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Architecture {
    X86_64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSnapshot {
    pub internet: HealthState,
    pub ipv4: HealthState,
    pub ipv6: HealthState,
    pub dns: DnsState,
    pub latency_ms: Option<u32>,
    pub download_mbps: Option<f64>,
    pub upload_mbps: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub traffic_history: Option<TrafficHistory>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficHistory {
    pub as_of_unix_ms: u64,
    pub points: Vec<TrafficPoint>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveTraffic {
    #[serde(flatten)]
    pub history: TrafficHistory,
    /// Measured duration of the last pair of counters, not the poll period.
    pub interval_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficPoint {
    pub time_unix_ms: u64,
    pub download_mbps: Option<f64>,
    pub upload_mbps: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthState {
    Online,
    Degraded,
    Offline,
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsState {
    Healthy,
    Degraded,
    Offline,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceSnapshot {
    pub cpu_percent: Option<f64>,
    pub cpu_usage_window_seconds: u8,
    pub cpu_temperature_celsius: Option<f64>,
    pub cpu_temperature_source: Option<CpuTemperatureSource>,
    pub memory_used_bytes: u64,
    pub memory_total_bytes: u64,
    pub storage_used_bytes: u64,
    pub storage_total_bytes: u64,
    pub load_average: [f64; 3],
}

// Ascending preference when the kernel exports several kinds of CPU sensors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum CpuTemperatureSource {
    Soc,
    Die,
    HottestCore,
    Package,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortSnapshot {
    pub id: String,
    pub label: String,
    pub role: PortRole,
    pub link: LinkState,
    pub speed_mbps: Option<u32>,
    #[serde(flatten)]
    pub details: PortDetails,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortDetails {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplex: Option<PortDuplex>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub addresses: Option<PortAddresses>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PortDuplex {
    Full,
    Half,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortAddresses {
    pub interface_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    pub scope: PortAddressScope,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub delegated_ipv6_prefixes: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PortAddressScope {
    Wan,
    Lan,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkPortInventory {
    pub schema_version: u8,
    pub source: SnapshotSource,
    pub read_only: bool,
    pub role_state_revision: Option<u64>,
    pub ports: Vec<NetworkPortIdentitySnapshot>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkPortIdentitySnapshot {
    pub hardware_id: String,
    pub kernel_name: String,
    pub label: String,
    pub pci_address: String,
    pub vendor_id: String,
    pub device_id: String,
    pub driver: String,
    pub default_role: PortRole,
    pub current_role: PortRole,
    pub role_source: PortRoleSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PortRoleSource {
    Default,
    Saved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PortRole {
    #[serde(rename = "WAN")]
    Wan,
    #[serde(rename = "LAN")]
    Lan,
    #[serde(rename = "UNASSIGNED")]
    Unassigned,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LinkState {
    Up,
    Down,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectedDeviceSnapshot {
    pub online: Option<u32>,
    pub wired: Option<u32>,
    pub wireless: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AlertSnapshot {
    pub id: String,
    pub severity: AlertSeverity,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertSeverity {
    Info,
    Warning,
    Danger,
}
