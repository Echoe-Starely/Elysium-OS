use super::{
    ProviderError, RuntimeSource, build_network_port_inventory, format_local_timestamp, invalid,
    json_u64, managed_service_catalog, parse_load_average, parse_storage, shell_value,
};
use crate::contract::{
    AlertSeverity, AlertSnapshot, Architecture, ConnectedDeviceSnapshot, DeviceSnapshot, DnsState,
    HealthState, LinkState, NetworkPortInventory, NetworkSnapshot, PortRole, PortSnapshot,
    ResourceSnapshot, SnapshotSource, SystemSnapshot,
};
use crate::network_ports::{PhysicalPortHardware, compare_kernel_interface_names};
use crate::system_observability::{ManagedServiceState, SystemStatusSnapshot, build_system_status};
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const OPENWRT_RELEASE_PATH: &str = "/etc/openwrt_release";
const OS_RELEASE_PATH: &str = "/etc/os-release";
const SYS_CLASS_NET_PATH: &str = "/sys/class/net";
// Used only by the on-demand process CPU breakdown in performance.rs.
const SAMPLE_INTERVAL: Duration = Duration::from_millis(250);
#[path = "cpu_window.rs"]
pub(super) mod cpu_window;
#[path = "performance.rs"]
mod performance;
#[path = "port_addresses.rs"]
mod port_addresses;
#[path = "temperature.rs"]
mod temperature;
#[path = "wan_window.rs"]
pub(super) mod wan_window;
pub(super) fn performance_snapshot() -> Result<Value, ProviderError> {
    performance::snapshot()
}
static SNAPSHOT_CACHE: std::sync::Mutex<Option<(Instant, SystemSnapshot)>> =
    std::sync::Mutex::new(None);

pub(super) fn snapshot() -> Result<SystemSnapshot, ProviderError> {
    // Concurrent views share the same observation rather than repeatedly
    // spawning ubus/UCI/df collectors. Failed observations are never cached.
    let mut cache = SNAPSHOT_CACHE
        .lock()
        .map_err(|_| invalid("system observation unavailable"))?;
    if let Some((observed, snapshot)) = cache.as_ref()
        && observed.elapsed() < Duration::from_secs(2)
    {
        return Ok(snapshot.clone());
    }
    let snapshot = collect_snapshot()?;
    *cache = Some((Instant::now(), snapshot.clone()));
    Ok(snapshot)
}

fn collect_snapshot() -> Result<SystemSnapshot, ProviderError> {
    if !Path::new(OPENWRT_RELEASE_PATH).is_file() {
        return Err(ProviderError::Unavailable(
            "local OpenWrt runtime is unavailable; run elysiumd on OpenWrt or set ELYSIUMD_OPENWRT_BASELINE"
                .into(),
        ));
    }

    let board = command_json("ubus", &["call", "system", "board"])?;
    let runtime = command_json("ubus", &["call", "system", "info"])?;
    let openwrt_release = read_required(OPENWRT_RELEASE_PATH)?;
    let os_release = read_required(OS_RELEASE_PATH)?;
    let architecture = shell_value(&os_release, "OPENWRT_ARCH")
        .or_else(|| shell_value(&openwrt_release, "DISTRIB_ARCH"))
        .ok_or_else(|| invalid("missing OpenWrt architecture"))?;
    if architecture != "x86_64" {
        return Err(invalid(format!(
            "unsupported OpenWrt architecture '{architecture}'"
        )));
    }

    let dump = optional_command_json("ubus", &["call", "network.interface", "dump"]);
    let interfaces = dump
        .as_ref()
        .and_then(|dump| dump["interface"].as_array())
        .map(Vec::as_slice)
        .unwrap_or_default();
    let wan_status = port_addresses::named(interfaces, "wan");
    let wan6_status = port_addresses::named(interfaces, "wan6");
    let wan_link = wan_window::active_link(wan_status, wan6_status);
    let standalone = wan_window::standalone_baseline(wan_link.as_ref());
    let wan_devices = interface_devices(&[
        (wan_status, "network.wan.device"),
        (wan6_status, "network.wan6.device"),
    ]);
    let lan_devices = configured_lan_devices(port_addresses::named(interfaces, "lan"));
    let ports = physical_ports(&wan_devices, &lan_devices, interfaces)?;
    let cpu_percent = cpu_window::average();
    let (rates, traffic_history) = wan_window::observation(wan_link.as_ref(), standalone);
    let (download_mbps, upload_mbps) = rates
        .map(|(download, upload)| (Some(download), Some(upload)))
        .unwrap_or((None, None));

    let memory_total = json_u64(&runtime, &["memory", "total"])?;
    let memory_available = json_u64(&runtime, &["memory", "available"]).or_else(|_| {
        let free = json_u64(&runtime, &["memory", "free"])?;
        let buffered = json_u64(&runtime, &["memory", "buffered"])?;
        Ok::<u64, ProviderError>(free.saturating_add(buffered))
    })?;
    let filesystems = command_output("df", &["-kP"])?;
    let (storage_used, storage_total) = parse_storage(&filesystems)?;
    let observed_at = format_local_timestamp(json_u64(&runtime, &["localtime"])? as i64)
        .ok_or_else(|| invalid("system localtime is outside the supported range"))?;

    let temperature = temperature::preferred(temperature::readings());
    Ok(SystemSnapshot {
        schema_version: 2,
        observed_at,
        source: SnapshotSource::Openwrt,
        device: DeviceSnapshot {
            hostname: required_json_string(&board, "hostname")?,
            model: required_json_string(&board, "model")?,
            architecture: Architecture::X86_64,
            os_version: shell_value(&os_release, "PRETTY_NAME")
                .unwrap_or_else(|| "OpenWrt".into()),
            firmware_version: board
                .get("release")
                .and_then(|release| release.get("description"))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| shell_value(&openwrt_release, "DISTRIB_DESCRIPTION"))
                .unwrap_or_else(|| "OpenWrt firmware (version unavailable)".into()),
            kernel_version: required_json_string(&board, "kernel")?,
            uptime_seconds: json_u64(&runtime, &["uptime"] )?,
            time_zone: active_time_zone(Path::new("/etc"), Path::new("/usr/share/zoneinfo")),
        },
        network: NetworkSnapshot {
            internet: HealthState::Unknown,
            ipv4: interface_health(wan_status, "ipv4-address"),
            ipv6: interface_health(wan6_status.or(wan_status), "ipv6-address"),
            dns: DnsState::Unknown,
            latency_ms: None,
            download_mbps,
            upload_mbps,
            traffic_history,
        },
        resources: ResourceSnapshot {
            cpu_percent,
            cpu_usage_window_seconds: crate::contract::CPU_USAGE_WINDOW_SECONDS,
            cpu_temperature_celsius: temperature.map(|(_, celsius)| celsius),
            cpu_temperature_source: temperature.map(|(source, _)| source),
            memory_used_bytes: memory_total.saturating_sub(memory_available),
            memory_total_bytes: memory_total,
            storage_used_bytes: storage_used,
            storage_total_bytes: storage_total,
            load_average: parse_load_average(&runtime)?,
        },
        ports,
        devices: ConnectedDeviceSnapshot {
            online: None,
            wired: None,
            wireless: None,
        },
        alerts: vec![AlertSnapshot {
            id: "openwrt-live-readonly".into(),
            severity: AlertSeverity::Info,
            title: "OpenWrt 实时只读状态".into(),
            detail: "设备资源、接口链路和可用的 WAN 流量来自本机只读采集；外网可达性、DNS 健康和终端分类尚未主动探测。".into(),
        }],
    })
}

pub(super) fn network_port_inventory() -> Result<NetworkPortInventory, ProviderError> {
    build_network_port_inventory(RuntimeSource::Openwrt, physical_port_hardware()?)
}

pub(super) fn system_status() -> Result<SystemStatusSnapshot, ProviderError> {
    let snapshot = snapshot()?;
    let service_list = optional_command_json("ubus", &["call", "service", "list"]);
    let mut services = managed_service_catalog();
    for service in &mut services {
        let installed = Path::new("/etc/init.d").join(service.id).is_file();
        service.state = if service.id == "firewall" {
            firewall_service_state(installed)
        } else if let Some(list) = service_list.as_ref().filter(|list| list.is_object()) {
            service_state(list, service.id, installed)
        } else {
            ManagedServiceState::Unknown
        };
    }
    // Ask only this child for UTC. The UI applies the configured time zone once.
    let log_output = Command::new("logread")
        .args(["-l", "200"])
        .env("TZ", "UTC0")
        .env("LC_ALL", "C")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned());
    let observed_at_epoch_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|error| invalid(format!("system clock is before Unix epoch: {error}")))?;
    let cpu_count = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(0);
    let mut status = build_system_status(
        &snapshot,
        observed_at_epoch_seconds,
        cpu_count,
        services,
        log_output.as_deref().unwrap_or_default(),
    );
    status.events_available = log_output.is_some();
    crate::system_observability::activity::append_to(&mut status.events);
    Ok(status)
}

fn service_state(service_list: &Value, name: &str, installed: bool) -> ManagedServiceState {
    if !installed {
        return ManagedServiceState::NotInstalled;
    }
    let Some(service) = service_list.get(name) else {
        return ManagedServiceState::Stopped;
    };
    let Some(instances) = service.get("instances") else {
        return ManagedServiceState::Stopped;
    };
    let Some(instances) = instances.as_object() else {
        return if instances.as_array().is_some_and(Vec::is_empty) {
            ManagedServiceState::Stopped
        } else {
            ManagedServiceState::Unknown
        };
    };
    if instances.values().any(|instance| {
        instance["running"].as_bool().unwrap_or_else(|| {
            instance["pid"].as_u64().is_some_and(|pid| pid > 0)
        })
    }) {
        ManagedServiceState::Running
    } else {
        ManagedServiceState::Stopped
    }
}

fn firewall_service_state(installed: bool) -> ManagedServiceState {
    if !installed {
        return ManagedServiceState::NotInstalled;
    }
    match Command::new("nft")
        .args(["list", "table", "inet", "fw4"])
        .output()
    {
        Ok(output) if output.status.success() => ManagedServiceState::Running,
        Ok(_) => ManagedServiceState::Stopped,
        Err(_) => ManagedServiceState::Unknown,
    }
}

fn command_json(program: &str, args: &[&str]) -> Result<Value, ProviderError> {
    let output = command_output(program, args)?;
    serde_json::from_str(&output)
        .map_err(|error| invalid(format!("{program} returned invalid JSON: {error}")))
}

fn optional_command_json(program: &str, args: &[&str]) -> Option<Value> {
    command_output(program, args)
        .ok()
        .and_then(|output| serde_json::from_str(&output).ok())
}

fn command_output(program: &str, args: &[&str]) -> Result<String, ProviderError> {
    let output = Command::new(program).args(args).output().map_err(|error| {
        ProviderError::Unavailable(format!(
            "cannot execute read-only command '{program}': {error}"
        ))
    })?;
    if !output.status.success() {
        return Err(ProviderError::Unavailable(format!(
            "read-only command '{program}' failed with status {}",
            output.status
        )));
    }
    String::from_utf8(output.stdout)
        .map_err(|error| invalid(format!("{program} returned non-UTF-8 output: {error}")))
}

fn read_required(path: &str) -> Result<String, ProviderError> {
    fs::read_to_string(path).map_err(|error| {
        ProviderError::Unavailable(format!("cannot read OpenWrt state '{path}': {error}"))
    })
}

pub(crate) fn active_time_zone(etc: &Path, zoneinfo: &Path) -> Option<String> {
    // OpenWrt musl reads /etc/TZ before /etc/localtime when TZ is unset,
    // including for logread. Both paths follow the system's live /tmp links.
    match fs::File::open(etc.join("TZ")) {
        Ok(file) => {
            let mut value = String::new();
            file.take(257).read_to_string(&mut value).ok()?;
            if value.len() > 256 {
                return None;
            }
            let rule = value.trim_end_matches(['\r', '\n']);
            return (!rule.is_empty() && rule.bytes().all(|c| c.is_ascii_graphic()))
                .then(|| rule.to_owned());
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(_) => return None,
    }

    let localtime = fs::canonicalize(etc.join("localtime")).ok()?;
    let zoneinfo = fs::canonicalize(zoneinfo).ok()?;
    let zone = localtime.strip_prefix(zoneinfo).ok()?.to_str()?;
    (!zone.is_empty()).then(|| zone.replace(std::path::MAIN_SEPARATOR, "/"))
}

fn required_json_string(value: &Value, key: &str) -> Result<String, ProviderError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| invalid(format!("missing system board field '{key}'")))
}

fn interface_devices(bindings: &[(Option<&Value>, &str)]) -> HashSet<String> {
    // netifd already supplies the configured device in a normal observation.
    // Read UCI only for an interface whose runtime binding is unavailable.
    bindings.iter()
        .filter_map(|(status, key)| {
            status.and_then(|s| s["device"].as_str())
                .filter(|d| !d.is_empty())
                .map(str::to_owned)
                .or_else(|| command_output("uci", &["-q", "get", key]).ok())
        })
        .flat_map(|value| {
            value
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect()
}

fn configured_lan_devices(status: Option<&Value>) -> HashSet<String> {
    let mut devices = interface_devices(&[(status, "network.lan.device")]);
    let bridge_names: Vec<_> = devices.iter().cloned().collect();
    for bridge in bridge_names {
        let bridge_members = Path::new("/sys/class/net").join(&bridge).join("brif");
        let Ok(entries) = fs::read_dir(bridge_members) else {
            continue;
        };
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                devices.insert(name.to_owned());
            }
        }
    }
    devices
}

fn physical_ports(
    wan_devices: &HashSet<String>,
    lan_devices: &HashSet<String>,
    interfaces: &[Value],
) -> Result<Vec<PortSnapshot>, ProviderError> {
    let counters = fs::read_to_string("/proc/net/dev").unwrap_or_default();
    let net = Path::new(SYS_CLASS_NET_PATH);
    Ok(physical_port_hardware()?
        .into_iter()
        .enumerate()
        .map(|(index, hardware)| {
            let id = hardware.kernel_name;
            let base = net.join(&id);
            let state = fs::read_to_string(base.join("operstate"))
                .unwrap_or_default()
                .trim()
                .to_owned();
            let carrier = fs::read_to_string(base.join("carrier"))
                .unwrap_or_default()
                .trim()
                .to_owned();
            let link = if state == "up" && carrier == "1" {
                LinkState::Up
            } else if state == "down" || carrier == "0" {
                LinkState::Down
            } else {
                LinkState::Unknown
            };
            let speed_mbps = fs::read_to_string(base.join("speed"))
                .ok()
                .and_then(|value| value.trim().parse::<i64>().ok())
                .filter(|value| *value > 0)
                .and_then(|value| u32::try_from(value).ok());
            let (role, addresses) = port_addresses::observe(
                &id, port_role(&id, wan_devices, lan_devices), interfaces, net,
            );
            let counters = parse_network_counters(&counters, &id);
            let duplex = if matches!(link, LinkState::Up) {
                fs::read_to_string(base.join("duplex"))
                    .ok()
                    .and_then(|d| match d.trim() {
                        "full" => Some(crate::contract::PortDuplex::Full),
                        "half" => Some(crate::contract::PortDuplex::Half),
                        _ => None,
                    })
            } else {
                None
            };
            PortSnapshot {
                label: format!("端口 {}", index + 1),
                role,
                id,
                link,
                speed_mbps,
                details: crate::contract::PortDetails {
                    duplex, addresses,
                    rx_bytes: counters.as_ref().map(|c| c.received_bytes),
                    tx_bytes: counters.as_ref().map(|c| c.transmitted_bytes),
                },
            }
        })
        .collect())
}

fn physical_port_hardware() -> Result<Vec<PhysicalPortHardware>, ProviderError> {
    let root = Path::new(SYS_CLASS_NET_PATH);
    let entries = fs::read_dir(root).map_err(|error| {
        ProviderError::Unavailable(format!("cannot list OpenWrt network devices: {error}"))
    })?;
    let mut hardware = Vec::new();
    for entry in entries.flatten() {
        let Some(kernel_name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let base = root.join(&kernel_name);
        let device_link = base.join("device");
        if !device_link.exists()
            || base.join("wireless").exists()
            || base.join("phy80211").exists()
            || fs::read_to_string(base.join("type"))
                .map(|value| value.trim() != "1")
                .unwrap_or(true)
        {
            continue;
        }

        let device_path = fs::canonicalize(&device_link).map_err(|error| {
            invalid(format!(
                "cannot resolve hardware path for '{kernel_name}': {error}"
            ))
        })?;
        let pci_address = device_path
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or_else(|| invalid(format!("invalid hardware address for '{kernel_name}'")))?
            .to_owned();
        let driver_path = fs::canonicalize(device_link.join("driver")).map_err(|error| {
            invalid(format!(
                "cannot resolve network driver for '{kernel_name}': {error}"
            ))
        })?;
        let driver = driver_path
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or_else(|| invalid(format!("invalid network driver for '{kernel_name}'")))?
            .to_owned();
        let device_path = device_path
            .to_str()
            .ok_or_else(|| invalid(format!("non-UTF-8 hardware path for '{kernel_name}'")))?
            .to_owned();

        hardware.push(PhysicalPortHardware {
            kernel_name,
            device_path,
            pci_address,
            vendor_id: read_hardware_value(&device_link.join("vendor"))?,
            device_id: read_hardware_value(&device_link.join("device"))?,
            driver,
        });
    }
    if hardware.is_empty() {
        return Err(invalid("OpenWrt reports no usable physical Ethernet ports"));
    }
    hardware.sort_by(|left, right| {
        compare_kernel_interface_names(&left.kernel_name, &right.kernel_name)
            .then_with(|| left.stable_hardware_id().cmp(&right.stable_hardware_id()))
    });
    Ok(hardware)
}

fn read_hardware_value(path: &Path) -> Result<String, ProviderError> {
    fs::read_to_string(path)
        .map(|value| value.trim().to_owned())
        .map_err(|error| {
            invalid(format!(
                "cannot read network hardware identity '{}': {error}",
                path.display()
            ))
        })
}

fn port_role(id: &str, wan_devices: &HashSet<String>, lan_devices: &HashSet<String>) -> PortRole {
    if wan_devices.contains(id) {
        PortRole::Wan
    } else if lan_devices.contains(id) {
        PortRole::Lan
    } else {
        PortRole::Unassigned
    }
}

fn interface_health(status: Option<&Value>, address_key: &str) -> HealthState {
    let Some(status) = status else {
        return HealthState::Unknown;
    };
    if status.get("up").and_then(Value::as_bool) != Some(true) {
        return HealthState::Offline;
    }
    match status.get(address_key).and_then(Value::as_array) {
        Some(addresses)
            if addresses.iter().any(|address| {
                address
                    .get("address")
                    .and_then(Value::as_str)
                    .and_then(|text| text.parse::<std::net::IpAddr>().ok())
                    .is_some_and(|ip| {
                        !ip.is_unspecified()
                            && !ip.is_loopback()
                            && !ip.is_multicast()
                            && match ip {
                                std::net::IpAddr::V4(ip) => !ip.is_link_local(),
                                std::net::IpAddr::V6(ip) => ip.segments()[0] & 0xffc0 != 0xfe80,
                            }
                    })
            }) =>
        {
            HealthState::Online
        }
        Some(_) => HealthState::Degraded,
        None => HealthState::Unknown,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CpuTimes {
    total: u64,
    idle: u64,
}

fn parse_cpu_stat(input: &str) -> Option<CpuTimes> {
    let line = input.lines().find(|line| line.starts_with("cpu "))?;
    let values: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    if values.len() < 4 {
        return None;
    }
    Some(CpuTimes {
        // guest/guest_nice are already included in user/nice by Linux. Counting
        // them again inflates CPU usage when optional VMs are running.
        total: values
            .iter()
            .take(8)
            .try_fold(0u64, |sum, n| sum.checked_add(*n))?,
        idle: values[3].saturating_add(values.get(4).copied().unwrap_or(0)),
    })
}

fn cpu_usage_percent(before: CpuTimes, after: CpuTimes) -> Option<f64> {
    let total_delta = after.total.checked_sub(before.total)?;
    let idle_delta = after.idle.checked_sub(before.idle)?;
    if total_delta == 0 || idle_delta > total_delta {
        return None;
    }
    let active = total_delta - idle_delta;
    Some(((active as f64 / total_delta as f64) * 1_000.0).round() / 10.0)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NetworkCounters {
    received_bytes: u64,
    transmitted_bytes: u64,
}

fn read_network_counters(device: &str) -> Option<NetworkCounters> {
    let input = fs::read_to_string("/proc/net/dev").ok()?;
    parse_network_counters(&input, device)
}

fn parse_network_counters(input: &str, device: &str) -> Option<NetworkCounters> {
    input.lines().find_map(|line| {
        let (name, counters) = line.split_once(':')?;
        if name.trim() != device {
            return None;
        }
        let values: Vec<_> = counters.split_whitespace().collect();
        Some(NetworkCounters {
            received_bytes: values.first()?.parse().ok()?,
            transmitted_bytes: values.get(8)?.parse().ok()?,
        })
    })
}

fn network_rates(
    before: NetworkCounters,
    after: NetworkCounters,
    elapsed_seconds: f64,
) -> Option<(f64, f64)> {
    if elapsed_seconds <= 0.0 {
        return None;
    }
    let received = after.received_bytes.checked_sub(before.received_bytes)?;
    let transmitted = after
        .transmitted_bytes
        .checked_sub(before.transmitted_bytes)?;
    // Preserve sub-kilobit traffic through the API. Only the display picks
    // the unit and precision; rounding to 0.1 Mbps here erased small reads.
    let to_mbps = |bytes: u64| bytes as f64 * 8.0 / elapsed_seconds / 1_000_000.0;
    Some((to_mbps(received), to_mbps(transmitted)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_time_zone_reads_applied_posix_rules_and_omits_unavailable_values() {
        let root = std::env::temp_dir().join(format!("elysium-time-zone-{}", std::process::id()));
        let etc = root.join("etc");
        let zoneinfo = root.join("usr/share/zoneinfo");
        fs::create_dir_all(&etc).unwrap();
        assert_eq!(active_time_zone(&etc, &zoneinfo), None);
        for rule in ["UTC0", "CST-8", "EST5EDT,M3.2.0,M11.1.0"] {
            fs::write(etc.join("TZ"), format!("{rule}\n")).unwrap();
            assert_eq!(active_time_zone(&etc, &zoneinfo).as_deref(), Some(rule));
        }
        for invalid in ["", "UTC0\nCST-8", &"a".repeat(257)] {
            fs::write(etc.join("TZ"), invalid).unwrap();
            assert_eq!(active_time_zone(&etc, &zoneinfo), None);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn active_time_zone_follows_openwrt_links_and_prefers_the_active_tz_rule() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!("elysium-time-zone-links-{}", std::process::id()));
        let etc = root.join("etc");
        let tmp = root.join("tmp");
        let zoneinfo = root.join("usr/share/zoneinfo");
        fs::create_dir_all(&etc).unwrap();
        fs::create_dir_all(&tmp).unwrap();
        fs::create_dir_all(zoneinfo.join("Asia")).unwrap();
        fs::write(zoneinfo.join("Asia/Shanghai"), b"TZif").unwrap();
        symlink(tmp.join("TZ"), etc.join("TZ")).unwrap();
        symlink(tmp.join("localtime"), etc.join("localtime")).unwrap();
        symlink(zoneinfo.join("Asia/Shanghai"), tmp.join("localtime")).unwrap();
        assert_eq!(active_time_zone(&etc, &zoneinfo).as_deref(), Some("Asia/Shanghai"));
        fs::write(tmp.join("TZ"), "GMT0\n").unwrap();
        assert_eq!(active_time_zone(&etc, &zoneinfo).as_deref(), Some("GMT0"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cpu_usage_uses_delta_without_counting_idle_time() {
        let before = parse_cpu_stat("cpu  100 10 20 400 20 0 0 0\n").expect("before");
        let after = parse_cpu_stat("cpu  130 10 30 440 20 0 0 0\n").expect("after");

        assert_eq!(cpu_usage_percent(before, after), Some(50.0));
    }

    #[test]
    fn cpu_usage_does_not_double_count_guest_time_and_rejects_resets() {
        let before = parse_cpu_stat("cpu 100 0 0 100 0 0 0 0 80 0\n").unwrap();
        let after = parse_cpu_stat("cpu 150 0 0 150 0 0 0 0 130 0\n").unwrap();
        assert_eq!(cpu_usage_percent(before, after), Some(50.0));
        assert_eq!(cpu_usage_percent(after, before), None);
        assert!(parse_cpu_stat("cpu 18446744073709551615 1 1 1\n").is_none());
    }

    #[test]
    fn network_rate_uses_the_named_interface_only() {
        let before = parse_network_counters(
            "Inter-| Receive | Transmit\n eth0: 1000 0 0 0 0 0 0 0 2000 0 0 0 0 0 0 0\n",
            "eth0",
        )
        .expect("before");
        let after = parse_network_counters(
            "Inter-| Receive | Transmit\n eth0: 126000 0 0 0 0 0 0 0 252000 0 0 0 0 0 0 0\n",
            "eth0",
        )
        .expect("after");

        assert_eq!(network_rates(before, after, 1.0), Some((1.0, 2.0)));
    }

    #[test]
    fn interface_state_does_not_claim_health_without_addresses() {
        let online: Value = serde_json::from_str(
            r#"{"up":true,"ipv4-address":[{"address":"192.0.2.2","mask":24}]}"#,
        )
        .expect("online JSON");
        let missing: Value = serde_json::from_str(r#"{"up":true}"#).expect("missing JSON");
        let offline: Value = serde_json::from_str(r#"{"up":false}"#).expect("offline JSON");
        let link_local: Value =
            serde_json::json!({"up":true,"ipv6-address":[{"address":"fe80::1234","mask":64}]});
        assert!(matches!(
            interface_health(Some(&link_local), "ipv6-address"),
            HealthState::Degraded
        ));

        assert!(matches!(
            interface_health(Some(&online), "ipv4-address"),
            HealthState::Online
        ));
        assert!(matches!(
            interface_health(Some(&missing), "ipv4-address"),
            HealthState::Unknown
        ));
        assert!(matches!(
            interface_health(Some(&offline), "ipv4-address"),
            HealthState::Offline
        ));
    }

    #[test]
    fn configured_role_sets_are_respected() {
        let wan = HashSet::from(["eth0".to_owned()]);
        let lan = HashSet::from(["eth1".to_owned(), "eth2".to_owned()]);

        assert!(matches!(port_role("eth0", &wan, &lan), PortRole::Wan));
        assert!(matches!(port_role("eth1", &wan, &lan), PortRole::Lan));
        assert!(matches!(
            port_role("eth3", &wan, &lan),
            PortRole::Unassigned
        ));
    }

    #[test]
    fn application_processes_are_observed_independently_from_platform_sign_in() {
        let services = serde_json::json!({
            "elysium-world": {"instances":{"main":{"running": true}}},
            "elysium-chat": {"instances":{"qq":{"running": false, "pid": 99}}},
            "elysium-bili-service": {"instances":{"reader":{"pid": 1300}}}
        });
        for (name, state) in [
            ("elysium-world", ManagedServiceState::Running),
            ("elysium-chat", ManagedServiceState::Stopped),
            ("elysium-bili-service", ManagedServiceState::Running)
        ] {
            assert!(managed_service_catalog().iter().any(|s| s.id == name && !s.essential));
            assert_eq!(service_state(&services, name, true), state);
        }
    }

    #[test]
    fn service_state_uses_only_allowlisted_catalog_observations() {
        let services: Value = serde_json::from_str(
            r#"{"network":{"instances":{"instance1":{"running":true}}},"dnsmasq":{"instances":{}}}"#,
        )
        .expect("service list");
        assert_eq!(
            service_state(&services, "network", true),
            ManagedServiceState::Running
        );
        assert_eq!(
            service_state(&services, "dnsmasq", true),
            ManagedServiceState::Stopped
        );
        let no_instances: Value =
            serde_json::from_str(r#"{"ddns":{"instances":[]}}"#).expect("empty instances");
        assert_eq!(
            service_state(&no_instances, "ddns", true),
            ManagedServiceState::Stopped
        );
        assert_eq!(
            service_state(&services, "unknown", false),
            ManagedServiceState::NotInstalled
        );
    }
}
