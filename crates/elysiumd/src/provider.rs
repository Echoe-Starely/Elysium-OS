use crate::contract::{
    AlertSeverity, AlertSnapshot, Architecture, ConnectedDeviceSnapshot, DeviceSnapshot, DnsState,
    HealthState, LinkState, NetworkPortIdentitySnapshot, NetworkPortInventory, NetworkSnapshot,
    PortRole, PortRoleSource, PortSnapshot, ResourceSnapshot, SnapshotSource, SystemSnapshot,
};
use crate::network_ports::{
    DetectedPhysicalPort, PhysicalPortHardware, compare_kernel_interface_names, default_role_plan,
};
use crate::network_role_store::NetworkRoleStore;
use crate::system_observability::{
    ManagedServiceObservation, ManagedServiceState, SystemStatusSnapshot, build_system_status,
};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

mod local;
pub(crate) use local::active_time_zone;

const OPENWRT_BASELINE_ENV: &str = "ELYSIUMD_OPENWRT_BASELINE";
const OPENWRT_ROLE_STATE_DIRECTORY: &str = "/etc/elysium/network-role-state.d";
const LOAD_FIXED_POINT_SCALE: f64 = 65_536.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeSource {
    Mock,
    Openwrt,
}

impl RuntimeSource {
    pub(crate) fn start_resource_sampling(self) {
        if self == Self::Openwrt && std::env::var_os(OPENWRT_BASELINE_ENV).is_none() {
            local::cpu_window::start();
            local::wan_window::start();
        }
    }

    pub(crate) fn traffic(self, since: Option<u64>) -> Option<crate::contract::LiveTraffic> {
        if self != Self::Openwrt || std::env::var_os(OPENWRT_BASELINE_ENV).is_some() {
            return None;
        }
        local::wan_window::traffic(since)
    }

    pub fn performance(self) -> Result<Value, ProviderError> {
        if self != Self::Openwrt || std::env::var_os(OPENWRT_BASELINE_ENV).is_some() {
            return Err(ProviderError::Unavailable("实时性能采样不可用".into()));
        }
        local::performance_snapshot()
    }
    pub fn package_inventory(
        self,
    ) -> Result<crate::package_inventory::PackageInventory, ProviderError> {
        let observed = epoch_seconds()?;
        match self {
            Self::Mock => Ok(crate::package_inventory::mock_inventory(observed)),
            Self::Openwrt if std::env::var_os(OPENWRT_BASELINE_ENV).is_some() => Err(
                ProviderError::Unavailable("历史系统基线不包含实时软件包清单".into()),
            ),
            Self::Openwrt => crate::package_inventory::local_inventory(observed)
                .map_err(|message| ProviderError::Unavailable(message.into())),
        }
    }

    pub fn from_environment() -> Result<Self, String> {
        match std::env::var("ELYSIUMD_SOURCE") {
            Ok(value) if value.eq_ignore_ascii_case("mock") => Ok(Self::Mock),
            Ok(value) if value.eq_ignore_ascii_case("openwrt") => Ok(Self::Openwrt),
            Ok(value) => Err(format!(
                "unsupported ELYSIUMD_SOURCE '{value}'; expected 'openwrt' or 'mock'"
            )),
            Err(std::env::VarError::NotPresent) => Ok(Self::Openwrt),
            Err(error) => Err(format!("cannot read ELYSIUMD_SOURCE: {error}")),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Mock => "mock",
            Self::Openwrt => "openwrt",
        }
    }

    pub fn snapshot(self) -> Result<SystemSnapshot, ProviderError> {
        match self {
            Self::Mock => Ok(mock_snapshot()),
            Self::Openwrt => match std::env::var(OPENWRT_BASELINE_ENV) {
                Ok(path) => {
                    let baseline = fs::read_to_string(&path).map_err(|error| {
                        ProviderError::Unavailable(format!(
                            "cannot read OpenWrt baseline '{path}': {error}"
                        ))
                    })?;
                    parse_openwrt_baseline(&baseline)
                }
                Err(std::env::VarError::NotPresent) => local::snapshot(),
                Err(error) => Err(ProviderError::Unavailable(format!(
                    "cannot read {OPENWRT_BASELINE_ENV}: {error}"
                ))),
            },
        }
    }

    pub fn network_port_inventory(self) -> Result<NetworkPortInventory, ProviderError> {
        let mut inventory = self.base_network_port_inventory()?;
        if self == Self::Openwrt {
            apply_saved_role_state(&mut inventory, OPENWRT_ROLE_STATE_DIRECTORY)?;
        }
        Ok(inventory)
    }

    pub fn system_status(self) -> Result<SystemStatusSnapshot, ProviderError> {
        match self {
            Self::Mock => Ok(mock_system_status()),
            Self::Openwrt => match std::env::var(OPENWRT_BASELINE_ENV) {
                Ok(path) => {
                    let baseline = fs::read_to_string(&path).map_err(|error| {
                        ProviderError::Unavailable(format!(
                            "cannot read OpenWrt baseline '{path}': {error}"
                        ))
                    })?;
                    let snapshot = parse_openwrt_baseline(&baseline)?;
                    let mut status = build_system_status(
                        &snapshot,
                        epoch_seconds()?,
                        0,
                        baseline_service_observations(),
                        "",
                    );
                    status.events_available = false;
                    Ok(status)
                }
                Err(std::env::VarError::NotPresent) => local::system_status(),
                Err(error) => Err(ProviderError::Unavailable(format!(
                    "cannot read {OPENWRT_BASELINE_ENV}: {error}"
                ))),
            },
        }
    }

    pub fn detected_physical_ports(self) -> Result<Vec<DetectedPhysicalPort>, ProviderError> {
        self.base_network_port_inventory().map(|inventory| {
            inventory
                .ports
                .into_iter()
                .map(|port| DetectedPhysicalPort::new(port.kernel_name, port.hardware_id))
                .collect()
        })
    }

    fn base_network_port_inventory(self) -> Result<NetworkPortInventory, ProviderError> {
        match self {
            Self::Mock => build_network_port_inventory(Self::Mock, mock_port_hardware()),
            Self::Openwrt => match std::env::var(OPENWRT_BASELINE_ENV) {
                Ok(path) => {
                    let baseline = fs::read_to_string(&path).map_err(|error| {
                        ProviderError::Unavailable(format!(
                            "cannot read OpenWrt baseline '{path}': {error}"
                        ))
                    })?;
                    parse_network_port_inventory(&baseline)
                }
                Err(std::env::VarError::NotPresent) => local::network_port_inventory(),
                Err(error) => Err(ProviderError::Unavailable(format!(
                    "cannot read {OPENWRT_BASELINE_ENV}: {error}"
                ))),
            },
        }
    }
}

fn epoch_seconds() -> Result<u64, ProviderError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|error| invalid(format!("system clock is before Unix epoch: {error}")))
}

fn baseline_service_observations() -> Vec<ManagedServiceObservation> {
    managed_service_catalog()
        .into_iter()
        .map(|mut service| {
            service.state = ManagedServiceState::Unknown;
            service
        })
        .collect()
}

pub(super) fn managed_service_catalog() -> Vec<ManagedServiceObservation> {
    vec![
        ManagedServiceObservation {
            id: "network",
            label: "网络连接",
            state: ManagedServiceState::Unknown,
            essential: true,
        },
        ManagedServiceObservation {
            id: "dnsmasq",
            label: "设备地址与域名",
            state: ManagedServiceState::Unknown,
            essential: true,
        },
        ManagedServiceObservation {
            id: "firewall",
            label: "网络保护",
            state: ManagedServiceState::Unknown,
            essential: true,
        },
        ManagedServiceObservation {
            id: "elysium-world",
            label: "Elysium World",
            state: ManagedServiceState::Unknown,
            essential: false,
        },
        ManagedServiceObservation {
            id: "elysium-chat",
            label: "Elysium Chat",
            state: ManagedServiceState::Unknown,
            essential: false,
        },
        ManagedServiceObservation {
            id: "elysium-bili-service",
            label: "哔哩哔哩后台服务",
            state: ManagedServiceState::Unknown,
            essential: false,
        },
        ManagedServiceObservation {
            id: "odhcpd",
            label: "IPv6 地址服务",
            state: ManagedServiceState::Unknown,
            essential: false,
        },
        ManagedServiceObservation {
            id: "mwan3",
            label: "多线路调度",
            state: ManagedServiceState::Unknown,
            essential: false,
        },
        ManagedServiceObservation {
            id: "ddns",
            label: "动态域名",
            state: ManagedServiceState::Unknown,
            essential: false,
        },
        ManagedServiceObservation {
            id: "elysium-networkd",
            label: "网络设置",
            state: ManagedServiceState::Unknown,
            essential: false,
        },
    ]
}

#[derive(Debug)]
pub enum ProviderError {
    Unavailable(String),
    InvalidData(String),
}

impl ProviderError {
    pub fn message(&self) -> &str {
        match self {
            Self::Unavailable(message) | Self::InvalidData(message) => message,
        }
    }
}

fn parse_openwrt_baseline(input: &str) -> Result<SystemSnapshot, ProviderError> {
    let collector = section(input, "collector")?;
    if !collector
        .lines()
        .any(|line| line.trim() == "mode=read-only")
        || !collector.lines().any(|line| {
            matches!(
                line.trim(),
                "schema=elysium-device-baseline-v1" | "schema=elysium-device-baseline-v2"
            )
        })
        || !input.contains("===== collector complete =====")
    {
        return Err(invalid(
            "baseline is incomplete or has an unsupported schema",
        ));
    }

    let board = section(input, "system board")?;
    let runtime: Value = serde_json::from_str(section(input, "system runtime")?)
        .map_err(|error| invalid(format!("invalid system runtime section: {error}")))?;
    let openwrt_release = section(input, "OpenWrt release")?;
    let os_release = section(input, "OS release")?;

    let architecture = shell_value(os_release, "OPENWRT_ARCH")
        .or_else(|| shell_value(openwrt_release, "DISTRIB_ARCH"))
        .ok_or_else(|| invalid("missing OpenWrt architecture"))?;
    if architecture != "x86_64" {
        return Err(invalid(format!(
            "unsupported OpenWrt architecture '{architecture}'"
        )));
    }

    let memory_total = json_u64(&runtime, &["memory", "total"])?;
    let memory_available = json_u64(&runtime, &["memory", "available"])?;
    let (storage_used, storage_total) = parse_storage(section(input, "filesystems")?)?;
    let load_average = parse_load_average(&runtime)?;
    let observed_at = format_local_timestamp(json_u64(&runtime, &["localtime"])? as i64)
        .ok_or_else(|| invalid("system localtime is outside the supported range"))?;

    Ok(SystemSnapshot {
        schema_version: 2,
        observed_at,
        source: SnapshotSource::Openwrt,
        device: DeviceSnapshot {
            hostname: json_string_field(board, "hostname")?,
            model: json_string_field(board, "model")?,
            architecture: Architecture::X86_64,
            os_version: shell_value(os_release, "PRETTY_NAME")
                .unwrap_or_else(|| "OpenWrt".into()),
            firmware_version: shell_value(openwrt_release, "DISTRIB_DESCRIPTION")
                .unwrap_or_else(|| "OpenWrt firmware (version unavailable)".into()),
            kernel_version: json_string_field(board, "kernel")?,
            uptime_seconds: json_u64(&runtime, &["uptime"] )?,
            time_zone: None,
        },
        network: NetworkSnapshot {
            internet: HealthState::Unknown,
            ipv4: HealthState::Unknown,
            ipv6: HealthState::Unknown,
            dns: DnsState::Unknown,
            latency_ms: None,
            download_mbps: None,
            upload_mbps: None,
            traffic_history: None,
        },
        resources: ResourceSnapshot {
            cpu_percent: None,
            cpu_usage_window_seconds: crate::contract::CPU_USAGE_WINDOW_SECONDS,
            cpu_temperature_celsius: None,
            cpu_temperature_source: None,
            memory_used_bytes: memory_total.saturating_sub(memory_available),
            memory_total_bytes: memory_total,
            storage_used_bytes: storage_used,
            storage_total_bytes: storage_total,
            load_average,
        },
        ports: parse_physical_ports(section(input, "network interfaces without addresses")?),
        devices: ConnectedDeviceSnapshot {
            online: None,
            wired: None,
            wireless: None,
        },
        alerts: vec![AlertSnapshot {
            id: "openwrt-baseline".into(),
            severity: AlertSeverity::Info,
            title: "真实设备基线（非实时）".into(),
            detail: "设备、资源与网口信息来自只读采集；联网健康、实时流量、CPU 状态和终端数量等待实时采集器接入。".into(),
        }],
    })
}

fn parse_network_port_inventory(input: &str) -> Result<NetworkPortInventory, ProviderError> {
    let collector = section(input, "collector")?;
    if !collector
        .lines()
        .any(|line| line.trim() == "mode=read-only")
        || !collector
            .lines()
            .any(|line| line.trim() == "schema=elysium-device-baseline-v2")
        || !input.contains("===== collector complete =====")
    {
        return Err(invalid(
            "network port inventory requires a complete device baseline schema v2",
        ));
    }

    let hardware =
        parse_physical_port_hardware(section(input, "network interfaces without addresses")?)?;
    build_network_port_inventory(RuntimeSource::Openwrt, hardware)
}

pub(super) fn build_network_port_inventory(
    source: RuntimeSource,
    mut hardware: Vec<PhysicalPortHardware>,
) -> Result<NetworkPortInventory, ProviderError> {
    let detected: Vec<_> = hardware
        .iter()
        .map(PhysicalPortHardware::detected_port)
        .collect();
    let default_plan = default_role_plan(&detected).map_err(|error| {
        invalid(format!(
            "cannot calculate default network port plan: {error}"
        ))
    })?;
    let roles: HashMap<_, _> = default_plan
        .into_iter()
        .map(|port| (port.stable_hardware_id, port.role))
        .collect();

    hardware.sort_by(|left, right| {
        compare_kernel_interface_names(&left.kernel_name, &right.kernel_name)
            .then_with(|| left.stable_hardware_id().cmp(&right.stable_hardware_id()))
    });
    let ports = hardware
        .into_iter()
        .enumerate()
        .map(|(index, port)| {
            let hardware_id = port.stable_hardware_id();
            let default_role = roles
                .get(&hardware_id)
                .copied()
                .ok_or_else(|| invalid("default role plan lost a detected physical port"))?;
            Ok(NetworkPortIdentitySnapshot {
                hardware_id,
                kernel_name: port.kernel_name,
                label: format!("端口 {}", index + 1),
                pci_address: port.pci_address,
                vendor_id: port.vendor_id,
                device_id: port.device_id,
                driver: port.driver,
                default_role,
                current_role: default_role,
                role_source: PortRoleSource::Default,
            })
        })
        .collect::<Result<Vec<_>, ProviderError>>()?;

    Ok(NetworkPortInventory {
        schema_version: 2,
        source: match source {
            RuntimeSource::Mock => SnapshotSource::Mock,
            RuntimeSource::Openwrt => SnapshotSource::Openwrt,
        },
        read_only: true,
        role_state_revision: None,
        ports,
    })
}

fn apply_saved_role_state(
    inventory: &mut NetworkPortInventory,
    directory: impl AsRef<std::path::Path>,
) -> Result<(), ProviderError> {
    let detected = inventory
        .ports
        .iter()
        .map(|port| DetectedPhysicalPort::new(&port.kernel_name, &port.hardware_id))
        .collect::<Vec<_>>();
    let Some(stored) = NetworkRoleStore::new(directory.as_ref())
        .load(&detected)
        .map_err(|error| invalid(format!("cannot load saved network role state: {error}")))?
    else {
        return Ok(());
    };
    let roles = stored
        .roles
        .into_iter()
        .map(|port| (port.stable_hardware_id, port.role))
        .collect::<HashMap<_, _>>();
    for port in &mut inventory.ports {
        port.current_role = roles
            .get(&port.hardware_id)
            .copied()
            .ok_or_else(|| invalid("saved role plan lost a detected physical port"))?;
        port.role_source = PortRoleSource::Saved;
    }
    inventory.role_state_revision = Some(stored.revision);
    Ok(())
}

fn parse_physical_port_hardware(section: &str) -> Result<Vec<PhysicalPortHardware>, ProviderError> {
    let mut hardware = Vec::new();
    for line in section
        .lines()
        .filter(|line| line.starts_with("interface="))
    {
        let fields: Vec<_> = line.split_whitespace().collect();
        let field = |name: &str| {
            fields
                .iter()
                .find_map(|entry| entry.strip_prefix(&format!("{name}=")))
        };
        let Some(kernel_name) = field("interface") else {
            continue;
        };
        let Some(device_path) = field("device_path") else {
            continue;
        };
        let required = |name: &str| {
            field(name).ok_or_else(|| {
                invalid(format!(
                    "physical interface '{kernel_name}' is missing {name}"
                ))
            })
        };
        hardware.push(PhysicalPortHardware {
            kernel_name: kernel_name.into(),
            device_path: device_path.into(),
            pci_address: required("pci_address")?.into(),
            vendor_id: required("vendor_id")?.into(),
            device_id: required("device_id")?.into(),
            driver: required("driver")?.into(),
        });
    }
    if hardware.is_empty() {
        return Err(invalid(
            "baseline contains no physical Ethernet hardware identity",
        ));
    }
    Ok(hardware)
}

fn section<'a>(input: &'a str, name: &str) -> Result<&'a str, ProviderError> {
    let marker = format!("===== {name} =====");
    let start = input
        .find(&marker)
        .ok_or_else(|| invalid(format!("missing baseline section '{name}'")))?
        + marker.len();
    let remainder = input[start..].trim_start_matches(['\r', '\n']);
    let end = remainder.find("\n=====").unwrap_or(remainder.len());
    Ok(remainder[..end].trim())
}

fn json_string_field(section: &str, key: &str) -> Result<String, ProviderError> {
    let prefix = format!("\"{key}\"");
    for line in section.lines() {
        let line = line.trim();
        if !line.starts_with(&prefix) {
            continue;
        }
        let value = line
            .split_once(':')
            .map(|(_, value)| value.trim())
            .and_then(|value| value.strip_prefix('"'))
            .and_then(|value| value.split_once('"').map(|(value, _)| value));
        if let Some(value) = value {
            return Ok(value.to_owned());
        }
    }
    Err(invalid(format!("missing JSON field '{key}'")))
}

fn shell_value(section: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    section.lines().find_map(|line| {
        let value = line.trim().strip_prefix(&prefix)?.trim();
        if value.len() >= 2
            && ((value.starts_with('\'') && value.ends_with('\''))
                || (value.starts_with('"') && value.ends_with('"')))
        {
            Some(value[1..value.len() - 1].to_owned())
        } else {
            Some(value.to_owned())
        }
    })
}

fn json_u64(value: &Value, path: &[&str]) -> Result<u64, ProviderError> {
    let mut current = value;
    for key in path {
        current = current
            .get(*key)
            .ok_or_else(|| invalid(format!("missing runtime field '{}'", path.join("."))))?;
    }
    current.as_u64().ok_or_else(|| {
        invalid(format!(
            "runtime field '{}' is not an integer",
            path.join(".")
        ))
    })
}

fn parse_load_average(runtime: &Value) -> Result<[f64; 3], ProviderError> {
    let values = runtime
        .get("load")
        .and_then(Value::as_array)
        .filter(|values| values.len() == 3)
        .ok_or_else(|| invalid("runtime load must contain three values"))?;
    let mut load = [0.0; 3];
    for (index, value) in values.iter().enumerate() {
        load[index] = value
            .as_u64()
            .ok_or_else(|| invalid("runtime load contains a non-integer value"))?
            as f64
            / LOAD_FIXED_POINT_SCALE;
        load[index] = (load[index] * 100.0).round() / 100.0;
    }
    Ok(load)
}

pub(super) fn parse_storage(section: &str) -> Result<(u64, u64), ProviderError> {
    let mut seen_devices = HashSet::new();
    let mut used_kib = 0_u64;
    let mut total_kib = 0_u64;
    for line in section.lines() {
        let columns: Vec<_> = line.split_whitespace().collect();
        if columns.len() < 6 || !columns[0].starts_with("/dev/") {
            continue;
        }
        if !seen_devices.insert(columns[0]) {
            continue;
        }
        let total = columns[1]
            .parse::<u64>()
            .map_err(|_| invalid(format!("invalid filesystem size for '{}'", columns[0])))?;
        let used = columns[2]
            .parse::<u64>()
            .map_err(|_| invalid(format!("invalid filesystem usage for '{}'", columns[0])))?;
        total_kib = total_kib.saturating_add(total);
        used_kib = used_kib.saturating_add(used);
    }
    if total_kib == 0 {
        return Err(invalid("baseline contains no persistent filesystems"));
    }
    Ok((
        used_kib.saturating_mul(1024),
        total_kib.saturating_mul(1024),
    ))
}

fn parse_physical_ports(section: &str) -> Vec<PortSnapshot> {
    let mut ports = Vec::new();
    for line in section
        .lines()
        .filter(|line| line.starts_with("interface="))
    {
        let fields: Vec<_> = line.split_whitespace().collect();
        if !fields.iter().any(|field| field.starts_with("driver=")) {
            continue;
        }
        let field = |name: &str| {
            fields
                .iter()
                .find_map(|entry| entry.strip_prefix(&format!("{name}=")))
        };
        let Some(id) = field("interface") else {
            continue;
        };
        let state = field("state").unwrap_or("unknown");
        let carrier = field("carrier").unwrap_or_default();
        let link = if state == "up" && carrier == "1" {
            LinkState::Up
        } else if state == "down" || carrier == "0" {
            LinkState::Down
        } else {
            LinkState::Unknown
        };
        let speed_mbps = field("speed_mbps")
            .and_then(|value| value.parse::<i64>().ok())
            .filter(|value| *value > 0)
            .and_then(|value| u32::try_from(value).ok());
        ports.push(PortSnapshot {
            id: id.into(),
            label: format!("端口 {}", ports.len() + 1),
            role: PortRole::Unassigned,
            link,
            speed_mbps,
            details: Default::default(),
        });
    }
    ports.sort_by(|left, right| compare_kernel_interface_names(&left.id, &right.id));
    for (index, port) in ports.iter_mut().enumerate() {
        port.label = format!("端口 {}", index + 1);
    }
    ports
}

pub(super) fn format_local_timestamp(seconds: i64) -> Option<String> {
    if seconds < 0 {
        return None;
    }
    let days = seconds / 86_400;
    let seconds_of_day = seconds % 86_400;
    let shifted_days = days + 719_468;
    let era = shifted_days / 146_097;
    let day_of_era = shifted_days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    let hour = seconds_of_day / 3_600;
    let minute = seconds_of_day % 3_600 / 60;
    let second = seconds_of_day % 60;
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}"
    ))
}

fn invalid(message: impl Into<String>) -> ProviderError {
    ProviderError::InvalidData(message.into())
}

fn mock_snapshot() -> SystemSnapshot {
    SystemSnapshot {
        schema_version: 2,
        observed_at: "2026-09-03T20:18:24+08:00".into(),
        source: SnapshotSource::Mock,
        device: DeviceSnapshot {
            hostname: "elysium-gateway".into(),
            model: "Intel N5105 Router Appliance".into(),
            architecture: Architecture::X86_64,
            os_version: "Elysium OS Developer Preview".into(),
            firmware_version: "OpenWrt baseline pending device validation".into(),
            kernel_version: "6.12.79".into(),
            uptime_seconds: 1_846_920,
            time_zone: None,
        },
        network: NetworkSnapshot {
            internet: HealthState::Online,
            ipv4: HealthState::Online,
            ipv6: HealthState::Online,
            dns: DnsState::Healthy,
            latency_ms: Some(18),
            download_mbps: Some(36.8),
            upload_mbps: Some(5.4),
            traffic_history: None,
        },
        resources: ResourceSnapshot {
            cpu_percent: Some(18.0),
            cpu_usage_window_seconds: crate::contract::CPU_USAGE_WINDOW_SECONDS,
            cpu_temperature_celsius: Some(47.0),
            cpu_temperature_source: Some(crate::contract::CpuTemperatureSource::Package),
            memory_used_bytes: 4_938_842_112,
            memory_total_bytes: 17_179_869_184,
            storage_used_bytes: 32_212_254_720,
            storage_total_bytes: 128_035_676_160,
            load_average: [0.31, 0.28, 0.24],
        },
        ports: vec![
            PortSnapshot {
                id: "lan1".into(),
                details: Default::default(),
                label: "LAN 1".into(),
                role: PortRole::Lan,
                link: LinkState::Up,
                speed_mbps: Some(2500),
            },
            PortSnapshot {
                id: "lan2".into(),
                details: Default::default(),
                label: "LAN 2".into(),
                role: PortRole::Lan,
                link: LinkState::Up,
                speed_mbps: Some(1000),
            },
            PortSnapshot {
                id: "lan3".into(),
                details: Default::default(),
                label: "LAN 3".into(),
                role: PortRole::Lan,
                link: LinkState::Down,
                speed_mbps: None,
            },
            PortSnapshot {
                id: "wan".into(),
                details: Default::default(),
                label: "WAN".into(),
                role: PortRole::Wan,
                link: LinkState::Up,
                speed_mbps: Some(2500),
            },
        ],
        devices: ConnectedDeviceSnapshot {
            online: Some(23),
            wired: Some(7),
            wireless: Some(16),
        },
        alerts: vec![AlertSnapshot {
            id: "development-data".into(),
            severity: AlertSeverity::Info,
            title: "当前为开发模拟状态".into(),
            detail: "数据由 elysiumd 显式 mock 模式提供，尚未读取真实 OpenWrt。".into(),
        }],
    }
}

fn mock_system_status() -> SystemStatusSnapshot {
    let snapshot = mock_snapshot();
    let mut services = managed_service_catalog();
    for service in &mut services {
        service.state = if service.id == "ddns" {
            ManagedServiceState::Stopped
        } else {
            ManagedServiceState::Running
        };
    }
    build_system_status(
        &snapshot,
        epoch_seconds().unwrap_or(1_700_000_000),
        4,
        services,
        "daemon.warn netifd: test link timeout",
    )
}

fn mock_port_hardware() -> Vec<PhysicalPortHardware> {
    (0..4)
        .map(|index| PhysicalPortHardware {
            kernel_name: format!("eth{index}"),
            device_path: format!("/sys/devices/pci0000:00/0000:0{}:00.0", index + 2),
            pci_address: format!("0000:0{}:00.0", index + 2),
            vendor_id: "0x8086".into(),
            device_id: "0x15f3".into(),
            driver: "igc".into(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASELINE: &str = r#"
===== collector =====
mode=read-only
schema=elysium-device-baseline-v2

===== system board =====
{
  "kernel": "6.12.79",
  "hostname": "Elysium",
  "model": "Techvision TVI7309X"
}

===== system runtime =====
{
  "localtime": 1788887743,
  "uptime": 1145998,
  "load": [1152, 4640, 8576],
  "memory": { "total": 16629972992, "available": 15802929152 }
}

===== OpenWrt release =====
DISTRIB_DESCRIPTION='Kwrt 25.12-SNAPSHOT 04.22.2026'
DISTRIB_ARCH='x86_64'

===== OS release =====
PRETTY_NAME="Elysium 25.12-SNAPSHOT"
OPENWRT_ARCH="x86_64"

===== filesystems =====
Filesystem 1024-blocks Used Available Capacity Mounted on
/dev/root 6082144 845228 5220532 14% /
/dev/nvme0n1p1 16334 6862 9472 42% /boot
/dev/nvme0n1p3 116276208 562836 109760708 1% /opt
/dev/nvme0n1p3 116276208 562836 109760708 1% /opt/docker

===== network interfaces without addresses =====
interface=br-lan state=up carrier=1 speed_mbps=2500 wireless=no
interface=eth0 state=up carrier=1 speed_mbps=1000 wireless=no device_path=/sys/devices/pci0000:00/0000:02:00.0 pci_address=0000:02:00.0 vendor_id=0x8086 device_id=0x15f3 driver=igc
interface=eth1 state=down carrier=0 speed_mbps=-1 wireless=no device_path=/sys/devices/pci0000:00/0000:03:00.0 pci_address=0000:03:00.0 vendor_id=0x8086 device_id=0x15f3 driver=igc

===== collector complete =====
No configuration or service state was changed.
"#;

    #[test]
    fn mock_source_is_explicit_in_snapshot() {
        let snapshot = RuntimeSource::Mock.snapshot().expect("mock snapshot");
        let value = serde_json::to_value(snapshot).expect("serialize snapshot");

        assert_eq!(value["schemaVersion"], 2);
        assert_eq!(value["source"], "mock");
        assert_eq!(value["device"]["architecture"], "x86_64");
        assert_eq!(value["resources"]["cpuUsageWindowSeconds"], 5);
        assert_eq!(value["resources"]["cpuTemperatureSource"], "package");
        assert_eq!(value["ports"][0]["role"], "LAN");
    }

    #[test]
    fn completed_baseline_maps_only_observed_values() {
        let snapshot = parse_openwrt_baseline(BASELINE).expect("parse baseline");

        assert_eq!(snapshot.device.hostname, "Elysium");
        assert_eq!(snapshot.device.model, "Techvision TVI7309X");
        assert_eq!(snapshot.device.kernel_version, "6.12.79");
        assert_eq!(snapshot.resources.memory_total_bytes, 16_629_972_992);
        assert_eq!(snapshot.resources.memory_used_bytes, 827_043_840);
        assert_eq!(snapshot.resources.storage_total_bytes, 125_311_678_464);
        assert_eq!(snapshot.ports.len(), 2);
        assert_eq!(snapshot.ports[0].id, "eth0");
        assert!(snapshot.resources.cpu_percent.is_none());
        assert_eq!(snapshot.resources.cpu_usage_window_seconds, 5);
        assert!(snapshot.resources.cpu_temperature_celsius.is_none());
        assert!(snapshot.resources.cpu_temperature_source.is_none());
        assert!(snapshot.network.download_mbps.is_none());
        assert!(snapshot.devices.online.is_none());
    }

    #[test]
    fn baseline_ports_use_natural_numeric_order() {
        let ports = parse_physical_ports(
            "interface=eth10 state=down carrier=0 speed_mbps=-1 driver=igc\n\
             interface=eth2 state=up carrier=1 speed_mbps=2500 driver=igc\n\
             interface=eth1 state=up carrier=1 speed_mbps=1000 driver=igc",
        );

        assert_eq!(
            ports
                .iter()
                .map(|port| port.id.as_str())
                .collect::<Vec<_>>(),
            ["eth1", "eth2", "eth10"]
        );
        assert_eq!(
            ports
                .iter()
                .map(|port| port.label.as_str())
                .collect::<Vec<_>>(),
            ["端口 1", "端口 2", "端口 3"]
        );
    }

    #[test]
    fn baseline_v2_builds_stable_read_only_network_inventory() {
        let inventory = parse_network_port_inventory(BASELINE).expect("network port inventory");

        assert_eq!(inventory.schema_version, 2);
        assert!(inventory.read_only);
        assert_eq!(inventory.role_state_revision, None);
        assert_eq!(inventory.ports.len(), 2);
        assert_eq!(inventory.ports[0].kernel_name, "eth0");
        assert_eq!(inventory.ports[0].pci_address, "0000:02:00.0");
        assert_eq!(inventory.ports[0].driver, "igc");
        assert_eq!(inventory.ports[0].default_role, PortRole::Wan);
        assert_eq!(inventory.ports[0].current_role, PortRole::Wan);
        assert_eq!(inventory.ports[0].role_source, PortRoleSource::Default);
        assert_eq!(inventory.ports[1].default_role, PortRole::Lan);
        assert_ne!(
            inventory.ports[0].hardware_id,
            inventory.ports[1].hardware_id
        );
    }

    #[test]
    fn saved_roles_are_exposed_without_changing_install_defaults() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "elysium-provider-role-state-{}-{nonce}",
            std::process::id()
        ));
        let mut inventory = parse_network_port_inventory(BASELINE).expect("network port inventory");
        let detected = inventory
            .ports
            .iter()
            .map(|port| DetectedPhysicalPort::new(&port.kernel_name, &port.hardware_id))
            .collect::<Vec<_>>();
        let selections = detected
            .iter()
            .map(|port| crate::network_ports::RoleSelection {
                stable_hardware_id: port.stable_hardware_id.clone(),
                role: if port.kernel_name == "eth1" {
                    PortRole::Wan
                } else {
                    PortRole::Lan
                },
            })
            .collect::<Vec<_>>();
        NetworkRoleStore::new(&directory)
            .save(&detected, &selections)
            .expect("save role state");

        apply_saved_role_state(&mut inventory, &directory).expect("apply saved roles");

        assert_eq!(inventory.role_state_revision, Some(1));
        assert_eq!(inventory.ports[0].default_role, PortRole::Wan);
        assert_eq!(inventory.ports[0].current_role, PortRole::Lan);
        assert_eq!(inventory.ports[1].default_role, PortRole::Lan);
        assert_eq!(inventory.ports[1].current_role, PortRole::Wan);
        assert!(
            inventory
                .ports
                .iter()
                .all(|port| port.role_source == PortRoleSource::Saved)
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn incomplete_baseline_is_rejected() {
        let error = parse_openwrt_baseline("===== collector =====\nmode=read-only")
            .expect_err("incomplete baseline must fail closed");

        assert!(error.message().contains("incomplete"));
    }
}
