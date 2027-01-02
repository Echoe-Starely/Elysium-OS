use crate::contract::{NetworkPortInventory, PortRole};
use crate::provider::RuntimeSource;
use crate::uplink_settings::{Binding, SavedNetwork, read_policy};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_SYS_CLASS_NET: &str = "/sys/class/net";
const DEFAULT_UBUS: &str = "/bin/ubus";
const INITIAL_RETRY_SECONDS: u64 = 5;
const MAX_RETRY_SECONDS: u64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum UplinkRuntimeState {
    Online,
    Connecting,
    Degraded,
    Offline,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum UplinkFailureReason {
    None,
    CableDisconnected,
    AuthenticationFailed,
    AddressUnavailable,
    HealthCheckFailed,
    InterfaceUnavailable,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PhysicalLinkState {
    Connected,
    Disconnected,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum UplinkHealthState {
    Online,
    Offline,
    Disabled,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum UplinkConnectionKind {
    Dhcp,
    Pppoe,
    StaticIpv4,
    Other,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AutomaticReconnectState {
    NotNeeded,
    WaitingForCable,
    Scheduled,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutomaticReconnectSnapshot {
    pub enabled: bool,
    pub state: AutomaticReconnectState,
    pub attempts: u32,
    pub next_attempt_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UplinkRuntimeLine {
    pub stable_hardware_id: String,
    pub kernel_name: String,
    pub interface_name: Option<String>,
    pub connection: UplinkConnectionKind,
    pub state: UplinkRuntimeState,
    pub reason: UplinkFailureReason,
    pub physical_link: PhysicalLinkState,
    pub health: UplinkHealthState,
    pub ipv4_address: Option<String>,
    pub uptime_seconds: Option<u64>,
    pub can_reconnect: bool,
    pub automatic_reconnect: AutomaticReconnectSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UplinkRuntimeSnapshot {
    pub schema_version: u8,
    pub source: UplinkRuntimeSource,
    pub observed_at_epoch_seconds: u64,
    pub uplinks: Vec<UplinkRuntimeLine>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<crate::network_control::RequestedMultiUplinkPolicy>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UplinkRuntimeSource {
    Openwrt,
    Simulation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BaseUplinkObservation {
    stable_hardware_id: String,
    kernel_name: String,
    interface_name: Option<String>,
    connection: UplinkConnectionKind,
    physical_link: PhysicalLinkState,
    health: UplinkHealthState,
    interface_up: bool,
    pending: bool,
    available: bool,
    autostart: bool,
    ipv4_address: Option<String>,
    uptime_seconds: Option<u64>,
    errors: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct UplinkReconnectTracker {
    entries: HashMap<String, ReconnectEntry>,
}

#[derive(Debug, Clone, Copy, Default)]
struct ReconnectEntry {
    attempts: u32,
    consecutive_attempts: u32,
    retry_eligible: bool,
    next_attempt_at: Option<u64>,
    waiting_for_cable: bool,
}

impl UplinkReconnectTracker {
    fn present(
        &mut self,
        observations: Vec<BaseUplinkObservation>,
        now: u64,
        enabled: bool,
    ) -> Vec<UplinkRuntimeLine> {
        let observed_ids = observations
            .iter()
            .map(|line| line.stable_hardware_id.clone())
            .collect::<HashSet<_>>();
        self.entries.retain(|id, _| observed_ids.contains(id));
        observations
            .into_iter()
            .map(|observation| {
                let (state, reason) = classify(&observation);
                let sibling = observation.stable_hardware_id.contains('#');
                let automatic_reconnect = if !enabled || sibling {
                    self.entries.remove(&observation.stable_hardware_id);
                    AutomaticReconnectSnapshot {
                        enabled: false,
                        state: AutomaticReconnectState::Disabled,
                        attempts: 0,
                        next_attempt_at: None,
                    }
                } else if state == UplinkRuntimeState::Online
                    || reason == UplinkFailureReason::HealthCheckFailed
                {
                    // Let mwan3 withdraw and restore this line without killing PPP on a failed probe.
                    let entry = self
                        .entries
                        .entry(observation.stable_hardware_id.clone())
                        .or_default();
                    entry.waiting_for_cable = false;
                    entry.consecutive_attempts = 0;
                    entry.retry_eligible = false;
                    entry.next_attempt_at = None;
                    AutomaticReconnectSnapshot {
                        enabled: true,
                        state: AutomaticReconnectState::NotNeeded,
                        attempts: entry.attempts,
                        next_attempt_at: None,
                    }
                } else if observation.physical_link == PhysicalLinkState::Disconnected {
                    let entry = self
                        .entries
                        .entry(observation.stable_hardware_id.clone())
                        .or_default();
                    entry.waiting_for_cable = true;
                    entry.retry_eligible = false;
                    entry.next_attempt_at = None;
                    AutomaticReconnectSnapshot {
                        enabled: true,
                        state: AutomaticReconnectState::WaitingForCable,
                        attempts: entry.attempts,
                        next_attempt_at: None,
                    }
                } else if observation.interface_name.is_none() {
                    self.entries.remove(&observation.stable_hardware_id);
                    AutomaticReconnectSnapshot {
                        enabled: true,
                        state: AutomaticReconnectState::Scheduled,
                        attempts: 0,
                        next_attempt_at: None,
                    }
                } else {
                    let entry = self
                        .entries
                        .entry(observation.stable_hardware_id.clone())
                        .or_insert(ReconnectEntry {
                            attempts: 0,
                            consecutive_attempts: 0,
                            retry_eligible: false,
                            next_attempt_at: Some(now.saturating_add(INITIAL_RETRY_SECONDS)),
                            waiting_for_cable: false,
                        });
                    entry.retry_eligible = observation.available && !observation.pending;
                    if entry.waiting_for_cable {
                        entry.waiting_for_cable = false;
                        entry.next_attempt_at = Some(now);
                    } else if entry.next_attempt_at.is_none() {
                        entry.next_attempt_at = Some(now.saturating_add(INITIAL_RETRY_SECONDS));
                    }
                    AutomaticReconnectSnapshot {
                        enabled: true,
                        state: AutomaticReconnectState::Scheduled,
                        attempts: entry.attempts,
                        next_attempt_at: entry.next_attempt_at,
                    }
                };
                UplinkRuntimeLine {
                    stable_hardware_id: observation.stable_hardware_id,
                    kernel_name: observation.kernel_name,
                    interface_name: observation.interface_name,
                    connection: observation.connection,
                    state,
                    reason,
                    physical_link: observation.physical_link,
                    health: observation.health,
                    ipv4_address: observation.ipv4_address,
                    uptime_seconds: observation.uptime_seconds,
                    can_reconnect: !sibling
                        && observation.physical_link != PhysicalLinkState::Disconnected
                        && observation.available
                        && !observation.pending,
                    automatic_reconnect,
                }
            })
            .collect()
    }

    pub fn due(&self, now: u64) -> Vec<String> {
        self.entries
            .iter()
            .filter_map(|(id, entry)| {
                entry
                    .next_attempt_at
                    .filter(|next| *next <= now && !entry.waiting_for_cable && entry.retry_eligible)
                    .map(|_| id.clone())
            })
            .collect()
    }

    pub fn record_attempt(&mut self, stable_hardware_id: &str, now: u64) {
        let Some(entry) = self.entries.get_mut(stable_hardware_id) else {
            return;
        };
        if !entry.retry_eligible || entry.waiting_for_cable {
            return;
        }
        entry.attempts = entry.attempts.saturating_add(1);
        entry.consecutive_attempts = entry.consecutive_attempts.saturating_add(1);
        let exponent = entry.consecutive_attempts.saturating_sub(1).min(6);
        let delay = INITIAL_RETRY_SECONDS
            .saturating_mul(1_u64 << exponent)
            .min(MAX_RETRY_SECONDS);
        entry.next_attempt_at = Some(now.saturating_add(delay));
    }
}

#[derive(Debug, Clone)]
pub struct OpenWrtUplinkRuntime {
    sys_class_net: PathBuf,
    ubus_program: PathBuf,
}

impl Default for OpenWrtUplinkRuntime {
    fn default() -> Self {
        Self {
            sys_class_net: PathBuf::from(DEFAULT_SYS_CLASS_NET),
            ubus_program: PathBuf::from(DEFAULT_UBUS),
        }
    }
}

impl OpenWrtUplinkRuntime {
    pub fn snapshot(
        &self,
        tracker: &mut UplinkReconnectTracker,
        now: u64,
        automatic_reconnect_enabled: bool,
    ) -> Result<UplinkRuntimeSnapshot, String> {
        let inventory = RuntimeSource::Openwrt
            .network_port_inventory()
            .map_err(|error| error.message().to_owned())?;
        let dump = self.command_json(&["call", "network.interface", "dump"])?;
        let bindings = line_bindings(&inventory, &SavedNetwork::read()?)?;
        let policy = read_policy(&bindings)?;
        let health = if policy.is_some() {
            self.mwan_health()
        } else {
            HashMap::new()
        };
        let observations = observations_from_runtime(&bindings, &dump, &health, |kernel_name| {
            read_carrier(&self.sys_class_net, kernel_name)
        })?;
        Ok(UplinkRuntimeSnapshot {
            schema_version: 1,
            source: UplinkRuntimeSource::Openwrt,
            policy,
            observed_at_epoch_seconds: now,
            uplinks: tracker.present(observations, now, automatic_reconnect_enabled),
        })
    }

    pub fn reconnect(
        &self,
        snapshot: &UplinkRuntimeSnapshot,
        stable_id: &str,
    ) -> Result<(), String> {
        let line = snapshot
            .uplinks
            .iter()
            .find(|line| line.stable_hardware_id == stable_id)
            .ok_or_else(|| "the requested hardware is not a current WAN port".to_owned())?;
        if !line.can_reconnect {
            return Err("the requested WAN cannot be reconnected in its current state".to_owned());
        }
        let interface = line
            .interface_name
            .as_deref()
            .ok_or_else(|| "the requested WAN has no logical interface".to_owned())?;
        validate_interface_name(interface)?;
        let object = format!("network.interface.{interface}");
        self.command(&["call", &object, "down"])?;
        if line.connection == UplinkConnectionKind::Pppoe {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let status = self.command_json(&["-t", "1", "call", &object, "status"])?;
                let down = status.get("up").and_then(Value::as_bool) == Some(false)
                    && status.get("pending").and_then(Value::as_bool) == Some(false);
                // /proc/net/pppoe lists physical devices. Sibling sessions on
                // this port are expected to remain up during a targeted redial.
                let shared = snapshot.uplinks.iter().any(|s| {
                    s.kernel_name == line.kernel_name
                        && s.stable_hardware_id != line.stable_hardware_id
                });
                if down
                    && if shared {
                        !self
                            .sys_class_net
                            .join(format!("pppoe-{interface}"))
                            .try_exists()
                            .map_err(|e| e.to_string())?
                    } else {
                        !pppoe_session_present(&line.kernel_name)?
                    }
                {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err("the previous PPPoE session did not close before the bounded reconnect deadline".to_owned());
                }
                thread::sleep(Duration::from_millis(20));
            }
        } else {
            thread::sleep(Duration::from_millis(500));
        }
        self.command(&["call", &object, "up"])?;
        Ok(())
    }

    fn command(&self, args: &[&str]) -> Result<(), String> {
        let status = Command::new(&self.ubus_program)
            .args(args)
            .status()
            .map_err(|error| format!("cannot execute fixed ubus operation: {error}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("fixed ubus operation failed with status {status}"))
        }
    }

    fn command_json(&self, args: &[&str]) -> Result<Value, String> {
        let output = Command::new(&self.ubus_program)
            .args(args)
            .output()
            .map_err(|error| format!("cannot execute fixed ubus operation: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "fixed ubus operation failed with status {}",
                output.status
            ));
        }
        let stdout = String::from_utf8(output.stdout)
            .map_err(|error| format!("ubus returned non-UTF-8 output: {error}"))?;
        serde_json::from_str(&stdout)
            .map_err(|error| format!("ubus returned invalid JSON: {error}"))
    }

    fn mwan_health(&self) -> HashMap<String, UplinkHealthState> {
        let Ok(output) = Command::new("/usr/sbin/mwan3").arg("interfaces").output() else {
            return HashMap::new();
        };
        if !output.status.success() {
            return HashMap::new();
        }
        String::from_utf8(output.stdout)
            .map(|value| parse_mwan_interfaces(&value))
            .unwrap_or_default()
    }
}

fn pppoe_session_present(device: &str) -> Result<bool, String> {
    use std::io::Read;
    let file = fs::File::open("/proc/net/pppoe")
        .map_err(|_| "cannot verify the previous PPPoE session".to_owned())?;
    let mut text = String::new();
    file.take(16_385)
        .read_to_string(&mut text)
        .map_err(|_| "cannot read the bounded PPPoE session table".to_owned())?;
    parse_pppoe_sessions(&text, device)
}

fn parse_pppoe_sessions(text: &str, device: &str) -> Result<bool, String> {
    let refuse = || "the kernel PPPoE session table is outside its expected format".to_owned();
    if text.len() > 16_384 {
        return Err(refuse());
    }
    let mut lines = text.lines();
    if lines
        .next()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        != Some(vec!["Id", "Address", "Device"])
    {
        return Err(refuse());
    }
    let mut found = false;
    for line in lines {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() != 3
            || fields[0].len() != 8
            || !fields[0].bytes().all(|b| b.is_ascii_hexdigit())
            || fields[1].len() != 17
            || fields[1].split(':').count() != 6
            || fields[1]
                .split(':')
                .any(|p| p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
            || fields[2].len() > 15
            || fields[2].is_empty()
            || !fields[2]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.:".contains(&b))
        {
            return Err(refuse());
        }
        found |= fields[2] == device;
    }
    Ok(found)
}

fn line_bindings(
    inventory: &NetworkPortInventory,
    saved: &SavedNetwork,
) -> Result<Vec<Binding>, String> {
    let mut result = Vec::new();
    for port in inventory
        .ports
        .iter()
        .filter(|p| p.current_role == PortRole::Wan)
    {
        let mut lines = saved.bindings(&port.hardware_id, &port.kernel_name)?;
        if lines.is_empty() {
            lines.push(Binding {
                id: port.hardware_id.clone(),
                kernel: port.kernel_name.clone(),
                interface: String::new(),
                proto: String::new(),
            });
        }
        result.extend(lines);
    }
    Ok(result)
}

fn observations_from_runtime(
    bindings: &[Binding],
    interface_dump: &Value,
    health: &HashMap<String, UplinkHealthState>,
    carrier: impl Fn(&str) -> PhysicalLinkState,
) -> Result<Vec<BaseUplinkObservation>, String> {
    let interfaces = interface_dump
        .get("interface")
        .and_then(Value::as_array)
        .ok_or_else(|| "network interface dump omitted its interface array".to_owned())?;
    bindings
        .iter()
        .map(|port| {
            let status = interfaces.iter().find(|status| {
                if !port.interface.is_empty() {
                    return status["interface"] == port.interface;
                }
                status["proto"] != "dhcpv6"
                    && (status["device"] == port.kernel || status["l3_device"] == port.kernel)
            });
            let interface_name = status
                .and_then(|value| value.get("interface"))
                .and_then(Value::as_str)
                .or(Some(port.interface.as_str()))
                .filter(|name| validate_interface_name(name).is_ok())
                .map(str::to_owned);
            let protocol = status
                .and_then(|value| value.get("proto"))
                .and_then(Value::as_str)
                .map(connection_kind)
                .unwrap_or_else(|| connection_kind(&port.proto));
            let ipv4_address = status
                .and_then(|value| value.get("ipv4-address"))
                .and_then(Value::as_array)
                .and_then(|values| values.first())
                .and_then(|value| value.get("address"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let errors = status
                .and_then(|value| value.get("errors"))
                .and_then(Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .filter_map(|value| value.get("code").and_then(Value::as_str))
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            Ok(BaseUplinkObservation {
                stable_hardware_id: port.id.clone(),
                kernel_name: port.kernel.clone(),
                interface_name: interface_name.clone(),
                connection: protocol,
                physical_link: carrier(&port.kernel),
                health: interface_name
                    .as_ref()
                    .and_then(|name| health.get(name))
                    .copied()
                    .unwrap_or(UplinkHealthState::Unknown),
                interface_up: status
                    .and_then(|value| value.get("up"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                pending: status
                    .and_then(|value| value.get("pending"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                available: status
                    .and_then(|value| value.get("available"))
                    .and_then(Value::as_bool)
                    .unwrap_or(status.is_some()),
                autostart: status
                    .and_then(|value| value.get("autostart"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                ipv4_address,
                uptime_seconds: status
                    .and_then(|value| value.get("uptime"))
                    .and_then(Value::as_u64),
                errors,
            })
        })
        .collect()
}

fn classify(observation: &BaseUplinkObservation) -> (UplinkRuntimeState, UplinkFailureReason) {
    if observation.physical_link == PhysicalLinkState::Disconnected {
        return (
            UplinkRuntimeState::Offline,
            UplinkFailureReason::CableDisconnected,
        );
    }
    if observation.interface_name.is_none() || !observation.available {
        return (
            UplinkRuntimeState::Offline,
            UplinkFailureReason::InterfaceUnavailable,
        );
    }
    if observation
        .errors
        .iter()
        .any(|error| error.contains("AUTH") || error.contains("PASSWORD"))
    {
        return (
            UplinkRuntimeState::Offline,
            UplinkFailureReason::AuthenticationFailed,
        );
    }
    if observation.pending || (!observation.interface_up && observation.autostart) {
        return (
            UplinkRuntimeState::Connecting,
            UplinkFailureReason::AddressUnavailable,
        );
    }
    if !observation.interface_up {
        return (
            UplinkRuntimeState::Offline,
            UplinkFailureReason::AddressUnavailable,
        );
    }
    if observation.ipv4_address.is_none() {
        return (
            UplinkRuntimeState::Degraded,
            UplinkFailureReason::AddressUnavailable,
        );
    }
    if observation.health == UplinkHealthState::Offline {
        return (
            UplinkRuntimeState::Degraded,
            UplinkFailureReason::HealthCheckFailed,
        );
    }
    (UplinkRuntimeState::Online, UplinkFailureReason::None)
}

fn connection_kind(protocol: &str) -> UplinkConnectionKind {
    match protocol {
        "dhcp" => UplinkConnectionKind::Dhcp,
        "pppoe" => UplinkConnectionKind::Pppoe,
        "static" => UplinkConnectionKind::StaticIpv4,
        "" => UplinkConnectionKind::Unknown,
        _ => UplinkConnectionKind::Other,
    }
}

fn read_carrier(root: &Path, kernel_name: &str) -> PhysicalLinkState {
    match fs::read_to_string(root.join(kernel_name).join("carrier")) {
        Ok(value) if value.trim() == "1" => PhysicalLinkState::Connected,
        Ok(value) if value.trim() == "0" => PhysicalLinkState::Disconnected,
        _ => PhysicalLinkState::Unknown,
    }
}

fn parse_mwan_interfaces(input: &str) -> HashMap<String, UplinkHealthState> {
    input
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            let rest = line.strip_prefix("interface ")?;
            let (name, state) = rest.split_once(" is ")?;
            let state = match state.split_whitespace().next()? {
                "online" => UplinkHealthState::Online,
                "offline" => UplinkHealthState::Offline,
                "disabled" => UplinkHealthState::Disabled,
                _ => UplinkHealthState::Unknown,
            };
            validate_interface_name(name).ok()?;
            Some((name.to_owned(), state))
        })
        .collect()
}

fn validate_interface_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 32
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return Err("logical interface name is outside the supported safe subset".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pppoe_shutdown_requires_a_valid_table_and_only_the_target_device_to_be_clear() {
        let header = "Id       Address              Device\n";
        assert_eq!(parse_pppoe_sessions(header, "eth0"), Ok(false));
        let other = format!("{header}00000001 52:54:00:71:00:01     eth1\n");
        assert_eq!(parse_pppoe_sessions(&other, "eth0"), Ok(false));
        assert_eq!(parse_pppoe_sessions(&other, "eth1"), Ok(true));
        for invalid in ["", "Id Device\n", "Id Address Device\n00000001 bad eth0\n"] {
            assert!(parse_pppoe_sessions(invalid, "eth0").is_err());
        }
        assert!(parse_pppoe_sessions(&format!("{header}{}", " ".repeat(16_384)), "eth0").is_err());
    }
    use crate::contract::{NetworkPortIdentitySnapshot, PortRoleSource, SnapshotSource};
    use serde_json::json;

    fn inventory() -> NetworkPortInventory {
        NetworkPortInventory {
            schema_version: 2,
            source: SnapshotSource::Openwrt,
            read_only: true,
            role_state_revision: Some(1),
            ports: vec![
                port("pci:1", "eth1", PortRole::Wan),
                port("pci:2", "eth2", PortRole::Wan),
                port("pci:3", "eth3", PortRole::Lan),
            ],
        }
    }

    fn port(id: &str, kernel: &str, role: PortRole) -> NetworkPortIdentitySnapshot {
        NetworkPortIdentitySnapshot {
            hardware_id: id.to_owned(),
            kernel_name: kernel.to_owned(),
            label: kernel.to_owned(),
            pci_address: id.to_owned(),
            vendor_id: "0x8086".to_owned(),
            device_id: "0x15f3".to_owned(),
            driver: "igc".to_owned(),
            default_role: role,
            current_role: role,
            role_source: PortRoleSource::Saved,
        }
    }

    #[test]
    fn runtime_maps_only_current_wan_ports_without_exposing_credentials() {
        let dump = json!({ "interface": [
            { "interface": "wan", "up": true, "pending": false, "available": true,
              "autostart": true, "uptime": 42, "proto": "pppoe", "device": "eth1",
              "l3_device": "pppoe-wan", "ipv4-address": [{ "address": "198.51.100.2" }] },
            { "interface": "ely_wan_002", "up": false, "pending": true, "available": true,
              "autostart": true, "proto": "dhcp", "device": "eth2", "ipv4-address": [] }
        ]});
        let health = parse_mwan_interfaces(
            " interface wan is online and tracking is active\n interface ely_wan_002 is offline and tracking is active\n",
        );
        let bindings = line_bindings(&inventory(), &SavedNetwork::fixture("")).unwrap();
        let observations = observations_from_runtime(&bindings, &dump, &health, |kernel| {
            if kernel == "eth1" {
                PhysicalLinkState::Connected
            } else {
                PhysicalLinkState::Disconnected
            }
        })
        .unwrap();
        let mut tracker = UplinkReconnectTracker::default();
        let lines = tracker.present(observations, 100, true);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].connection, UplinkConnectionKind::Pppoe);
        assert_eq!(lines[0].state, UplinkRuntimeState::Online);
        assert_eq!(lines[0].ipv4_address.as_deref(), Some("198.51.100.2"));
        assert_eq!(lines[1].reason, UplinkFailureReason::CableDisconnected);
        assert_eq!(
            lines[1].automatic_reconnect.state,
            AutomaticReconnectState::WaitingForCable
        );
        assert!(!lines[1].can_reconnect);
        assert!(!format!("{lines:?}").contains("password"));
    }

    #[test]
    fn same_cable_maps_separate_logical_sessions_even_when_one_is_down() {
        let config = "config interface 'wan'\n option proto 'pppoe'\n option device 'eth1'\nconfig interface 'ely_w002'\n option elysium_managed '1'\n option device 'eth1'\n option proto 'pppoe'\n option elysium_session '2'\n";
        let bindings = line_bindings(&inventory(), &SavedNetwork::fixture(config)).unwrap();
        let dump = json!({"interface":[
            {"interface":"wan6","device":"eth1","proto":"dhcpv6","up":true},
            {"interface":"ely_w002","proto":"pppoe","up":true,"device":"eth1","ipv4-address":[{"address":"192.0.2.2"}]},
            {"interface":"wan","proto":"pppoe","up":false,"available":true,"errors":[{"code":"AUTH_FAILED"}]}
        ]});
        let health = parse_mwan_interfaces(
            "interface ely_w002 is online and tracking is active (online 00h:10m:25s)",
        );
        let observed =
            observations_from_runtime(&bindings, &dump, &health, |_| PhysicalLinkState::Connected)
                .unwrap();
        let mut tracker = UplinkReconnectTracker::default();
        let lines = tracker.present(observed, 100, true);
        assert_eq!(lines[0].reason, UplinkFailureReason::AuthenticationFailed);
        assert_eq!(lines[1].stable_hardware_id, "pci:1#2");
        assert!(!lines[1].can_reconnect);
        assert!(!lines[1].automatic_reconnect.enabled);
        assert_eq!(lines[1].health, UplinkHealthState::Online);
        assert_eq!(lines[1].ipv4_address.as_deref(), Some("192.0.2.2"));
        assert_eq!(tracker.due(110), ["pci:1"]);
    }

    #[test]
    fn classification_distinguishes_auth_address_and_health_failures() {
        let base = BaseUplinkObservation {
            stable_hardware_id: "pci:1".into(),
            kernel_name: "eth1".into(),
            interface_name: Some("wan".into()),
            connection: UplinkConnectionKind::Pppoe,
            physical_link: PhysicalLinkState::Connected,
            health: UplinkHealthState::Unknown,
            interface_up: false,
            pending: false,
            available: true,
            autostart: true,
            ipv4_address: None,
            uptime_seconds: None,
            errors: vec!["AUTH_FAILED".into()],
        };
        assert_eq!(classify(&base).1, UplinkFailureReason::AuthenticationFailed);
        let address = BaseUplinkObservation {
            errors: vec![],
            ..base.clone()
        };
        assert_eq!(
            classify(&address),
            (
                UplinkRuntimeState::Connecting,
                UplinkFailureReason::AddressUnavailable
            )
        );
        let health = BaseUplinkObservation {
            interface_up: true,
            ipv4_address: Some("192.0.2.2".into()),
            health: UplinkHealthState::Offline,
            ..address
        };
        assert_eq!(
            classify(&health),
            (
                UplinkRuntimeState::Degraded,
                UplinkFailureReason::HealthCheckFailed
            )
        );
        let mut tracker = UplinkReconnectTracker::default();
        tracker.present(vec![health], 100, true);
        assert!(tracker.due(500).is_empty());
    }

    #[test]
    fn automatic_reconnect_waits_for_cable_then_uses_bounded_backoff() {
        let offline = BaseUplinkObservation {
            stable_hardware_id: "pci:1".into(),
            kernel_name: "eth1".into(),
            interface_name: Some("wan".into()),
            connection: UplinkConnectionKind::Dhcp,
            physical_link: PhysicalLinkState::Disconnected,
            health: UplinkHealthState::Offline,
            interface_up: false,
            pending: false,
            available: true,
            autostart: true,
            ipv4_address: None,
            uptime_seconds: None,
            errors: vec![],
        };
        let mut tracker = UplinkReconnectTracker::default();
        let waiting = tracker.present(vec![offline.clone()], 100, true);
        assert_eq!(
            waiting[0].automatic_reconnect.state,
            AutomaticReconnectState::WaitingForCable
        );
        assert!(tracker.due(1_000).is_empty());

        let connected = BaseUplinkObservation {
            physical_link: PhysicalLinkState::Connected,
            ..offline
        };
        let scheduled = tracker.present(vec![connected], 110, true);
        assert_eq!(scheduled[0].automatic_reconnect.next_attempt_at, Some(110));
        assert_eq!(tracker.due(110), ["pci:1"]);
        for attempt in 0..10 {
            tracker.record_attempt("pci:1", 200 + attempt);
        }
        let entry = tracker.entries.get("pci:1").unwrap();
        assert!(entry.next_attempt_at.unwrap() <= 509);
        assert_eq!(entry.attempts, 10);

        let online = BaseUplinkObservation {
            interface_up: true,
            ipv4_address: Some("192.0.2.2".into()),
            health: UplinkHealthState::Online,
            ..BaseUplinkObservation {
                stable_hardware_id: "pci:1".into(),
                kernel_name: "eth1".into(),
                interface_name: Some("wan".into()),
                connection: UplinkConnectionKind::Dhcp,
                physical_link: PhysicalLinkState::Connected,
                health: UplinkHealthState::Unknown,
                interface_up: false,
                pending: false,
                available: true,
                autostart: true,
                ipv4_address: None,
                uptime_seconds: None,
                errors: vec![],
            }
        };
        let recovered = tracker.present(vec![online], 510, true);
        assert_eq!(recovered[0].automatic_reconnect.attempts, 10);
        assert!(tracker.due(510).is_empty());
    }

    #[test]
    fn parser_accepts_only_safe_interface_names_and_known_states() {
        let parsed = parse_mwan_interfaces(
            "interface wan is online\ninterface ely_wan_002 is offline\ninterface ../bad is online\n",
        );
        assert_eq!(parsed.get("wan"), Some(&UplinkHealthState::Online));
        assert_eq!(parsed.get("ely_wan_002"), Some(&UplinkHealthState::Offline));
        assert!(!parsed.contains_key("../bad"));
        assert!(validate_interface_name("wan;reboot").is_err());
    }

    fn dial_latency_fixture() -> BaseUplinkObservation {
        BaseUplinkObservation {
            stable_hardware_id: "pci:1".into(),
            kernel_name: "eth1".into(),
            interface_name: Some("wan".into()),
            connection: UplinkConnectionKind::Pppoe,
            physical_link: PhysicalLinkState::Connected,
            health: UplinkHealthState::Unknown,
            interface_up: false,
            pending: false,
            available: true,
            autostart: true,
            ipv4_address: None,
            uptime_seconds: None,
            errors: vec![],
        }
    }

    #[test]
    fn pending_negotiation_does_not_consume_retries_and_resumes_when_it_ends() {
        let offline = dial_latency_fixture();
        let pending = BaseUplinkObservation {
            pending: true,
            ..offline.clone()
        };
        let mut tracker = UplinkReconnectTracker::default();
        tracker.present(vec![pending.clone()], 100, true);
        for now in [105, 110, 120, 400, 10000] {
            let snapshot = UplinkRuntimeSnapshot {
                schema_version: 1,
                source: UplinkRuntimeSource::Simulation,
                policy: None,
                observed_at_epoch_seconds: now,
                uplinks: tracker.present(vec![pending.clone()], now, true),
            };
            assert!(tracker.due(now).is_empty());
            assert_eq!(snapshot.uplinks[0].automatic_reconnect.attempts, 0);
            assert!(
                OpenWrtUplinkRuntime::default()
                    .reconnect(&snapshot, "pci:1")
                    .unwrap_err()
                    .contains("current state")
            );
            tracker.record_attempt("pci:1", now);
            assert_eq!(tracker.entries["pci:1"].attempts, 0);
        }
        let ended = tracker.present(vec![offline], 10001, true);
        assert_eq!(ended[0].automatic_reconnect.next_attempt_at, Some(105));
        assert_eq!(tracker.due(10001), ["pci:1"]);
        tracker.record_attempt("pci:1", 10001);
        assert_eq!(tracker.entries["pci:1"].attempts, 1);
        assert_eq!(tracker.entries["pci:1"].next_attempt_at, Some(10006));
    }

    #[test]
    fn carrier_connected_session_loss_rearms_after_success() {
        let offline = dial_latency_fixture();
        let online = BaseUplinkObservation {
            interface_up: true,
            ipv4_address: Some("192.0.2.2".into()),
            health: UplinkHealthState::Online,
            ..offline.clone()
        };
        let mut tracker = UplinkReconnectTracker::default();
        tracker.present(vec![online], 100, true);
        let lost = tracker.present(vec![offline], 110, true);
        assert_eq!(
            lost[0].automatic_reconnect.state,
            AutomaticReconnectState::Scheduled
        );
        assert_eq!(lost[0].automatic_reconnect.next_attempt_at, Some(115));
        assert!(tracker.due(114).is_empty());
        assert_eq!(tracker.due(115), ["pci:1"]);
    }

    #[test]
    fn successful_connection_resets_backoff_but_keeps_attempt_history() {
        let offline = dial_latency_fixture();
        let online = BaseUplinkObservation {
            interface_up: true,
            ipv4_address: Some("192.0.2.2".into()),
            health: UplinkHealthState::Online,
            ..offline.clone()
        };
        let mut tracker = UplinkReconnectTracker::default();
        tracker.present(vec![offline.clone()], 100, true);
        for attempt in 0..10 {
            tracker.record_attempt("pci:1", 200 + attempt);
        }
        assert_eq!(
            tracker.present(vec![online], 510, true)[0]
                .automatic_reconnect
                .attempts,
            10
        );
        tracker.present(vec![offline], 520, true);
        assert_eq!(tracker.due(525), ["pci:1"]);
        tracker.record_attempt("pci:1", 525);
        assert_eq!(tracker.entries["pci:1"].attempts, 11);
        assert_eq!(tracker.entries["pci:1"].next_attempt_at, Some(530));
    }

    #[test]
    fn pending_preserves_real_failure_backoff_without_expanding_it() {
        let offline = dial_latency_fixture();
        let mut tracker = UplinkReconnectTracker::default();
        tracker.present(vec![offline.clone()], 100, true);
        tracker.record_attempt("pci:1", 105);
        tracker.record_attempt("pci:1", 110);
        let pending = BaseUplinkObservation {
            pending: true,
            ..offline.clone()
        };
        let line = tracker.present(vec![pending], 111, true).remove(0);
        assert_eq!(line.automatic_reconnect.next_attempt_at, Some(120));
        assert!(tracker.due(1000).is_empty());
        tracker.record_attempt("pci:1", 1000);
        assert_eq!(tracker.entries["pci:1"].attempts, 2);
        let line = tracker.present(vec![offline], 1001, true).remove(0);
        assert_eq!(line.automatic_reconnect.next_attempt_at, Some(120));
        assert_eq!(tracker.due(1001), ["pci:1"]);
    }

    #[test]
    fn unavailable_or_missing_interfaces_never_create_phantom_attempts() {
        let offline = dial_latency_fixture();
        let mut tracker = UplinkReconnectTracker::default();
        tracker.record_attempt("missing", 100);
        assert!(tracker.entries.is_empty());
        let unavailable = BaseUplinkObservation {
            available: false,
            ..offline.clone()
        };
        tracker.present(vec![unavailable], 100, true);
        assert!(tracker.due(1000).is_empty());
        tracker.record_attempt("pci:1", 1000);
        assert_eq!(tracker.entries["pci:1"].attempts, 0);
        tracker.present(vec![offline.clone()], 1001, true);
        assert_eq!(tracker.due(1001), ["pci:1"]);
        let missing = BaseUplinkObservation {
            interface_name: None,
            ..offline
        };
        tracker.present(vec![missing], 1002, true);
        assert!(tracker.due(10000).is_empty());
        assert!(tracker.entries.is_empty());
    }

    #[test]
    fn cable_roles_disable_and_other_wans_preserve_reconnect_boundaries() {
        let offline = dial_latency_fixture();
        let mut tracker = UplinkReconnectTracker::default();
        let cable = BaseUplinkObservation {
            physical_link: PhysicalLinkState::Disconnected,
            ..offline.clone()
        };
        tracker.present(vec![cable], 100, true);
        tracker.record_attempt("pci:1", 200);
        assert_eq!(tracker.entries["pci:1"].attempts, 0);
        let second = BaseUplinkObservation {
            stable_hardware_id: "pci:2".into(),
            kernel_name: "eth2".into(),
            interface_name: Some("wan2".into()),
            interface_up: true,
            ipv4_address: Some("198.51.100.2".into()),
            health: UplinkHealthState::Online,
            ..offline.clone()
        };
        tracker.present(vec![offline.clone(), second.clone()], 201, true);
        assert_eq!(tracker.due(201), ["pci:1"]);
        tracker.present(vec![second.clone()], 202, true);
        assert!(tracker.due(1000).is_empty());
        assert!(!tracker.entries.contains_key("pci:1"));
        tracker.present(vec![offline.clone(), second.clone()], 203, false);
        assert!(tracker.entries.is_empty());
        tracker.present(vec![offline, second], 204, true);
        assert!(tracker.due(208).is_empty());
        assert_eq!(tracker.due(209), ["pci:1"]);
    }

    #[test]
    fn repeated_failures_keep_the_original_bounded_backoff_and_saturate() {
        let mut tracker = UplinkReconnectTracker::default();
        tracker.present(vec![dial_latency_fixture()], 100, true);
        for (i, delay) in [5, 10, 20, 40, 80, 160, 300, 300].into_iter().enumerate() {
            tracker.record_attempt("pci:1", 200 + i as u64);
            assert_eq!(
                tracker.entries["pci:1"].next_attempt_at,
                Some(200 + i as u64 + delay)
            );
        }
        let entry = tracker.entries.get_mut("pci:1").unwrap();
        entry.attempts = u32::MAX;
        entry.consecutive_attempts = u32::MAX;
        tracker.record_attempt("pci:1", u64::MAX - 1);
        assert_eq!(tracker.entries["pci:1"].attempts, u32::MAX);
        assert_eq!(tracker.entries["pci:1"].next_attempt_at, Some(u64::MAX));
    }

    #[test]
    fn pending_success_cancels_deadline_and_public_snapshot_schema_is_unchanged() {
        let offline = dial_latency_fixture();
        let mut tracker = UplinkReconnectTracker::default();
        tracker.present(
            vec![BaseUplinkObservation {
                pending: true,
                ..offline.clone()
            }],
            100,
            true,
        );
        let online = BaseUplinkObservation {
            interface_up: true,
            ipv4_address: Some("192.0.2.2".into()),
            health: UplinkHealthState::Online,
            ..offline
        };
        let line = tracker.present(vec![online], 101, true).remove(0);
        assert!(tracker.due(10000).is_empty());
        assert_eq!(
            serde_json::to_value(line.automatic_reconnect).unwrap(),
            json!({"enabled":true,"state":"notNeeded","attempts":0,"nextAttemptAt":null})
        );
    }
}
