use crate::contract::PortRole;
use crate::openwrt_multi_uplink_plan::{OpenWrtMultiUplinkPlan, OpenWrtUplinkLine};
use crate::openwrt_uci::IsolatedUciConfig;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::Stdio;

const OWNERSHIP_OPTION: &str = "elysium_managed";
const OWNERSHIP_VALUE: &str = "1";

#[path = "openwrt_single_wan.rs"]
pub(crate) mod single_wan;

#[derive(Clone, PartialEq, Eq)]
pub struct UplinkConnectionProfile {
    pub stable_hardware_id: String,
    pub connection: UplinkConnection,
}

impl fmt::Debug for UplinkConnectionProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UplinkConnectionProfile")
            .field("stable_hardware_id", &self.stable_hardware_id)
            .field("connection", &self.connection)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum UplinkConnection {
    ExistingInterface {
        interface_name: String,
    },
    Dhcp,
    Pppoe {
        username: String,
        password: String,
    },
    StaticIpv4 {
        address: Ipv4Addr,
        netmask: Ipv4Addr,
        gateway: Ipv4Addr,
        dns_servers: Vec<Ipv4Addr>,
    },
}

impl fmt::Debug for UplinkConnection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExistingInterface { interface_name } => formatter
                .debug_struct("ExistingInterface")
                .field("interface_name", interface_name)
                .finish(),
            Self::Dhcp => formatter.write_str("Dhcp"),
            Self::Pppoe { .. } => formatter
                .debug_struct("Pppoe")
                .field("credentials", &"<redacted>")
                .finish(),
            Self::StaticIpv4 {
                address,
                netmask,
                gateway,
                dns_servers,
            } => formatter
                .debug_struct("StaticIpv4")
                .field("address", address)
                .field("netmask", netmask)
                .field("gateway", gateway)
                .field("dns_servers", dns_servers)
                .finish(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UciPackage {
    Network,
    Firewall,
    Mwan3,
}

impl UciPackage {
    fn as_str(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Firewall => "firewall",
            Self::Mwan3 => "mwan3",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum UciMutation {
    DeleteSection {
        package: UciPackage,
        section: String,
    },
    SetSection {
        package: UciPackage,
        section: String,
        section_type: String,
    },
    SetOption {
        package: UciPackage,
        section: String,
        option: String,
        value: String,
        sensitive: bool,
    },
    DeleteListValue {
        package: UciPackage,
        section: String,
        option: String,
        value: String,
    },
    AddListValue {
        package: UciPackage,
        section: String,
        option: String,
        value: String,
    },
    ReorderSection {
        package: UciPackage,
        section: String,
        position: usize,
    },
}

impl fmt::Debug for UciMutation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeleteSection { package, section } => formatter
                .debug_struct("DeleteSection")
                .field("package", package)
                .field("section", section)
                .finish(),
            Self::SetSection {
                package,
                section,
                section_type,
            } => formatter
                .debug_struct("SetSection")
                .field("package", package)
                .field("section", section)
                .field("section_type", section_type)
                .finish(),
            Self::SetOption {
                package,
                section,
                option,
                value,
                sensitive,
            } => formatter
                .debug_struct("SetOption")
                .field("package", package)
                .field("section", section)
                .field("option", option)
                .field("value", if *sensitive { &"<redacted>" } else { value })
                .finish(),
            Self::DeleteListValue {
                package,
                section,
                option,
                value,
            } => formatter
                .debug_struct("DeleteListValue")
                .field("package", package)
                .field("section", section)
                .field("option", option)
                .field("value", value)
                .finish(),
            Self::AddListValue {
                package,
                section,
                option,
                value,
            } => formatter
                .debug_struct("AddListValue")
                .field("package", package)
                .field("section", section)
                .field("option", option)
                .field("value", value)
                .finish(),
            Self::ReorderSection {
                package,
                section,
                position,
            } => formatter
                .debug_struct("ReorderSection")
                .field("package", package)
                .field("section", section)
                .field("position", position)
                .finish(),
        }
    }
}

impl UciMutation {
    fn verb(&self) -> &'static str {
        match self {
            Self::DeleteSection { .. } => "delete",
            Self::SetSection { .. } | Self::SetOption { .. } => "set",
            Self::DeleteListValue { .. } => "del_list",
            Self::AddListValue { .. } => "add_list",
            Self::ReorderSection { .. } => "reorder",
        }
    }

    fn package(&self) -> UciPackage {
        match self {
            Self::DeleteSection { package, .. }
            | Self::SetSection { package, .. }
            | Self::SetOption { package, .. }
            | Self::DeleteListValue { package, .. }
            | Self::AddListValue { package, .. }
            | Self::ReorderSection { package, .. } => *package,
        }
    }

    fn argument(&self) -> String {
        match self {
            Self::DeleteSection { package, section } => {
                format!("{}.{section}", package.as_str())
            }
            Self::SetSection {
                package,
                section,
                section_type,
            } => format!("{}.{section}={section_type}", package.as_str()),
            Self::SetOption {
                package,
                section,
                option,
                sensitive: true,
                ..
            } => format!(
                "{}.{section}.{option}=<sensitive-value-is-stdin>",
                package.as_str()
            ),
            Self::SetOption {
                package,
                section,
                option,
                value,
                sensitive: false,
            }
            | Self::DeleteListValue {
                package,
                section,
                option,
                value,
            }
            | Self::AddListValue {
                package,
                section,
                option,
                value,
            } => format!("{}.{section}.{option}={value}", package.as_str()),
            Self::ReorderSection {
                package,
                section,
                position,
            } => format!("{}.{section}={position}", package.as_str()),
        }
    }

    fn sensitive_batch_line(&self) -> Option<String> {
        match self {
            Self::SetOption {
                package,
                section,
                option,
                value,
                sensitive: true,
            } => Some(format!(
                "set {}.{section}.{option}='{value}'\n",
                package.as_str()
            )),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiUplinkCandidatePlan {
    pub mutations: Vec<UciMutation>,
    pub effective_network_interfaces: Vec<String>,
}

#[derive(Debug)]
pub enum MultiUplinkCandidateError {
    Io(io::Error),
    ConfigNotUtf8 {
        package: UciPackage,
    },
    MissingConnectionProfile(String),
    DuplicateConnectionProfile(String),
    UnknownConnectionProfile(String),
    UnsafeInterfaceName(String),
    DuplicateNetworkInterface(String),
    MissingExistingInterface(String),
    AmbiguousExistingInterface(String),
    ExistingInterfaceIsManaged(String),
    ExistingInterfaceDeviceMismatch {
        interface: String,
        expected: String,
        actual: Option<String>,
    },
    ExistingInterfaceMissingProtocol(String),
    ExistingMwan3InterfaceMismatch(String),
    ManagedSectionCollision {
        package: UciPackage,
        section: String,
    },
    InvalidManagedSection {
        package: UciPackage,
        section: String,
    },
    MissingWanFirewallZone,
    AmbiguousWanFirewallZone,
    InvalidPppoeCredential(&'static str),
    InvalidStaticAddress(&'static str, Ipv4Addr),
    InvalidStaticNetmask(Ipv4Addr),
    EmptyStaticDns,
    DuplicateStaticDns(Ipv4Addr),
    UciFailed {
        package: UciPackage,
        operation: &'static str,
        message: String,
    },
}

impl fmt::Display for MultiUplinkCandidateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "multi-uplink candidate I/O failed: {error}"),
            Self::ConfigNotUtf8 { package } => {
                write!(formatter, "{} config is not UTF-8", package.as_str())
            }
            Self::MissingConnectionProfile(id) => {
                write!(formatter, "WAN hardware '{id}' has no connection profile")
            }
            Self::DuplicateConnectionProfile(id) => {
                write!(
                    formatter,
                    "WAN hardware '{id}' has multiple connection profiles"
                )
            }
            Self::UnknownConnectionProfile(id) => {
                write!(
                    formatter,
                    "connection profile references unknown WAN hardware '{id}'"
                )
            }
            Self::UnsafeInterfaceName(name) => {
                write!(formatter, "network interface name '{name}' is unsafe")
            }
            Self::DuplicateNetworkInterface(name) => {
                write!(
                    formatter,
                    "network interface '{name}' is used by multiple WAN lines"
                )
            }
            Self::MissingExistingInterface(name) => {
                write!(
                    formatter,
                    "existing network interface '{name}' was not found"
                )
            }
            Self::AmbiguousExistingInterface(name) => {
                write!(
                    formatter,
                    "existing network interface '{name}' is ambiguous"
                )
            }
            Self::ExistingInterfaceIsManaged(name) => write!(
                formatter,
                "existing network interface '{name}' is Elysium-managed; use an explicit managed profile"
            ),
            Self::ExistingInterfaceDeviceMismatch {
                interface,
                expected,
                actual,
            } => write!(
                formatter,
                "existing network interface '{interface}' uses device {:?}, expected '{expected}'",
                actual
            ),
            Self::ExistingInterfaceMissingProtocol(interface) => write!(
                formatter,
                "existing network interface '{interface}' has no explicit protocol"
            ),
            Self::ExistingMwan3InterfaceMismatch(interface) => write!(
                formatter,
                "existing mwan3 interface '{interface}' does not match the requested health profile"
            ),
            Self::ManagedSectionCollision { package, section } => write!(
                formatter,
                "{} section '{section}' exists without Elysium ownership",
                package.as_str()
            ),
            Self::InvalidManagedSection { package, section } => write!(
                formatter,
                "{} section '{section}' has an invalid Elysium ownership marker",
                package.as_str()
            ),
            Self::MissingWanFirewallZone => {
                formatter.write_str("the firewall WAN zone was not found")
            }
            Self::AmbiguousWanFirewallZone => {
                formatter.write_str("multiple firewall WAN zones were found")
            }
            Self::InvalidPppoeCredential(field) => {
                write!(
                    formatter,
                    "PPPoE {field} is empty, too long, or cannot be encoded safely"
                )
            }
            Self::InvalidStaticAddress(field, address) => {
                write!(formatter, "static IPv4 {field} '{address}' is not usable")
            }
            Self::InvalidStaticNetmask(mask) => {
                write!(formatter, "static IPv4 netmask '{mask}' is not contiguous")
            }
            Self::EmptyStaticDns => {
                formatter.write_str("static IPv4 profile requires at least one DNS server")
            }
            Self::DuplicateStaticDns(address) => {
                write!(
                    formatter,
                    "static IPv4 DNS server '{address}' is duplicated"
                )
            }
            Self::UciFailed {
                package,
                operation,
                message,
            } => write!(
                formatter,
                "isolated {} UCI {operation} failed: {message}",
                package.as_str()
            ),
        }
    }
}

impl std::error::Error for MultiUplinkCandidateError {}

impl From<io::Error> for MultiUplinkCandidateError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenWrtMultiUplinkCandidate {
    pub network: Vec<u8>,
    pub firewall: Vec<u8>,
    pub mwan3: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct OpenWrtMultiUplinkCandidateRenderer {
    network_config_path: PathBuf,
    firewall_config_path: PathBuf,
    mwan3_config_path: PathBuf,
    uci_program: PathBuf,
}

impl OpenWrtMultiUplinkCandidateRenderer {
    pub fn production() -> Self {
        Self {
            network_config_path: PathBuf::from("/etc/config/network"),
            firewall_config_path: PathBuf::from("/etc/config/firewall"),
            mwan3_config_path: PathBuf::from("/etc/config/mwan3"),
            uci_program: PathBuf::from("/sbin/uci"),
        }
    }

    pub fn render(
        &self,
        plan: &OpenWrtMultiUplinkPlan,
        profiles: &[UplinkConnectionProfile],
    ) -> Result<OpenWrtMultiUplinkCandidate, MultiUplinkCandidateError> {
        let originals = OriginalConfigs {
            network: fs::read(&self.network_config_path)?,
            firewall: fs::read(&self.firewall_config_path)?,
            mwan3: fs::read(&self.mwan3_config_path)?,
        };
        let network = config_text(UciPackage::Network, &originals.network)?;
        let firewall = config_text(UciPackage::Firewall, &originals.firewall)?;
        let mwan3 = config_text(UciPackage::Mwan3, &originals.mwan3)?;
        let candidate_plan =
            MultiUplinkCandidatePlan::from_configs(network, firewall, mwan3, plan, profiles)?;

        let temporary = IsolatedUciConfig::new(&[
            ("network", &originals.network),
            ("firewall", &originals.firewall),
            ("mwan3", &originals.mwan3),
        ])?;

        for mutation in &candidate_plan.mutations {
            self.run_uci(&temporary, mutation)?;
        }
        for package in [UciPackage::Network, UciPackage::Firewall, UciPackage::Mwan3] {
            let output = temporary
                .command(&self.uci_program)
                .arg("commit")
                .arg(temporary.argument(package.as_str())?)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .output()?;
            if !output.status.success() {
                return Err(MultiUplinkCandidateError::UciFailed {
                    package,
                    operation: "commit",
                    message: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
                });
            }
        }

        Ok(OpenWrtMultiUplinkCandidate {
            network: temporary.read("network")?,
            firewall: temporary.read("firewall")?,
            mwan3: temporary.read("mwan3")?,
        })
    }

    fn run_uci(
        &self,
        temporary: &IsolatedUciConfig,
        mutation: &UciMutation,
    ) -> Result<(), MultiUplinkCandidateError> {
        if let Some(batch_line) = mutation.sensitive_batch_line() {
            let batch_line = temporary.batch(&batch_line)?;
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
                .expect("piped UCI stdin")
                .write_all(batch_line.as_bytes())?;
            let output = child.wait_with_output()?;
            if !output.status.success() {
                return Err(MultiUplinkCandidateError::UciFailed {
                    package: mutation.package(),
                    operation: "set-sensitive",
                    message: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
                });
            }
            return Ok(());
        }
        let output = temporary
            .command(&self.uci_program)
            .arg(mutation.verb())
            .arg(temporary.argument(&mutation.argument())?)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()?;
        if !output.status.success() {
            return Err(MultiUplinkCandidateError::UciFailed {
                package: mutation.package(),
                operation: mutation.verb(),
                message: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            });
        }
        Ok(())
    }
}

impl MultiUplinkCandidatePlan {
    pub fn from_configs(
        network_config: &str,
        firewall_config: &str,
        mwan3_config: &str,
        plan: &OpenWrtMultiUplinkPlan,
        profiles: &[UplinkConnectionProfile],
    ) -> Result<Self, MultiUplinkCandidateError> {
        let network_sections = parse_uci_sections(network_config);
        let firewall_sections = parse_uci_sections(firewall_config);
        let mwan3_sections = parse_uci_sections(mwan3_config);
        let profile_map = validate_profile_coverage(plan, profiles)?;
        let old_network_sections = managed_sections(
            UciPackage::Network,
            &network_sections,
            &["interface"],
            is_managed_network_section,
        )?;
        let old_mwan3_sections = managed_sections(
            UciPackage::Mwan3,
            &mwan3_sections,
            &["interface", "member", "policy", "rule"],
            is_managed_mwan3_section,
        )?;
        let firewall_zone = find_wan_firewall_zone(&firewall_sections)?;
        let old_network_names = old_network_sections
            .iter()
            .map(|section| section.name.as_str())
            .collect::<HashSet<_>>();

        let mut effective_names = Vec::with_capacity(plan.lines.len());
        let mut seen_effective_names = HashSet::new();
        let mut mutations = Vec::new();
        let bridge = find_lan_bridge(&network_sections)?;
        reconcile_lan_ports(&mut mutations, bridge, plan)?;
        for section in &old_network_sections {
            mutations.push(delete_section(UciPackage::Network, &section.name));
        }

        for line in &plan.lines {
            let profile = profile_map
                .get(line.stable_hardware_id.as_str())
                .expect("profile coverage validated");
            let effective_name = match &profile.connection {
                UplinkConnection::ExistingInterface { interface_name } => {
                    validate_interface_name(interface_name)?;
                    let section = find_existing_interface(&network_sections, interface_name)?;
                    if section.is_managed() {
                        return Err(MultiUplinkCandidateError::ExistingInterfaceIsManaged(
                            interface_name.clone(),
                        ));
                    }
                    let actual_device = section.options.get("device").cloned();
                    if actual_device.as_deref() != Some(line.kernel_name.as_str()) {
                        return Err(MultiUplinkCandidateError::ExistingInterfaceDeviceMismatch {
                            interface: interface_name.clone(),
                            expected: line.kernel_name.clone(),
                            actual: actual_device,
                        });
                    }
                    if section
                        .options
                        .get("proto")
                        .is_none_or(|protocol| protocol.is_empty())
                    {
                        return Err(MultiUplinkCandidateError::ExistingInterfaceMissingProtocol(
                            interface_name.clone(),
                        ));
                    }
                    mutations.push(set_option(
                        UciPackage::Network,
                        interface_name,
                        "metric",
                        line.network_metric.to_string(),
                        false,
                    ));
                    interface_name.clone()
                }
                connection => {
                    validate_interface_name(&line.network_interface)?;
                    ensure_target_is_available(
                        UciPackage::Network,
                        &network_sections,
                        &line.network_interface,
                        &old_network_names,
                    )?;
                    append_managed_network_interface(&mut mutations, line, connection)?;
                    line.network_interface.clone()
                }
            };
            if !seen_effective_names.insert(effective_name.clone()) {
                return Err(MultiUplinkCandidateError::DuplicateNetworkInterface(
                    effective_name,
                ));
            }
            effective_names.push(effective_name);
        }

        let existing_firewall_networks = firewall_zone
            .lists
            .get("network")
            .cloned()
            .unwrap_or_default();
        for old_name in &old_network_names {
            if existing_firewall_networks
                .iter()
                .any(|name| name == old_name)
            {
                mutations.push(list_mutation(
                    false,
                    UciPackage::Firewall,
                    &firewall_zone.reference,
                    "network",
                    *old_name,
                ));
            }
        }
        for interface_name in &effective_names {
            let already_present = existing_firewall_networks
                .iter()
                .any(|name| name == interface_name)
                && !old_network_names.contains(interface_name.as_str());
            if !already_present {
                mutations.push(list_mutation(
                    true,
                    UciPackage::Firewall,
                    &firewall_zone.reference,
                    "network",
                    interface_name,
                ));
            }
        }

        let old_mwan3_names = old_mwan3_sections
            .iter()
            .map(|section| section.name.as_str())
            .collect::<HashSet<_>>();
        for section in &old_mwan3_sections {
            mutations.push(delete_section(UciPackage::Mwan3, &section.name));
        }
        let mut reused_mwan3_interfaces = HashSet::new();
        for (line, effective_name) in plan.lines.iter().zip(&effective_names) {
            let profile = profile_map
                .get(line.stable_hardware_id.as_str())
                .expect("profile coverage validated");
            let may_reuse_existing = matches!(
                profile.connection,
                UplinkConnection::ExistingInterface { .. }
            );
            if resolve_mwan3_interface_target(
                &mwan3_sections,
                effective_name,
                &old_mwan3_names,
                may_reuse_existing,
                &plan.health,
            )? {
                reused_mwan3_interfaces.insert(effective_name.clone());
            }
            ensure_target_is_available(
                UciPackage::Mwan3,
                &mwan3_sections,
                &line.member_name,
                &old_mwan3_names,
            )?;
        }
        ensure_target_is_available(
            UciPackage::Mwan3,
            &mwan3_sections,
            &plan.policy_name,
            &old_mwan3_names,
        )?;
        ensure_target_is_available(
            UciPackage::Mwan3,
            &mwan3_sections,
            &plan.default_rule_name,
            &old_mwan3_names,
        )?;
        let default_rule_position =
            first_unmanaged_ipv4_catch_all_position(&mwan3_sections, &old_mwan3_names);
        append_mwan3_sections(
            &mut mutations,
            plan,
            &effective_names,
            &reused_mwan3_interfaces,
            default_rule_position,
        );

        Ok(Self {
            mutations,
            effective_network_interfaces: effective_names,
        })
    }
}

fn find_lan_bridge(sections: &[UciSection]) -> Result<&UciSection, MultiUplinkCandidateError> {
    let mut bridges = sections.iter().filter(|section| {
        section.kind == "device"
            && section
                .options
                .get("type")
                .is_some_and(|kind| kind == "bridge")
            && section
                .options
                .get("name")
                .is_some_and(|name| name == "br-lan")
    });
    let bridge = bridges.next().filter(|_| bridges.next().is_none());
    bridge.ok_or_else(|| io::Error::other("expected exactly one LAN bridge device").into())
}

fn reconcile_lan_ports(
    mutations: &mut Vec<UciMutation>,
    bridge: &UciSection,
    plan: &OpenWrtMultiUplinkPlan,
) -> Result<(), MultiUplinkCandidateError> {
    if bridge.options.contains_key("ports") {
        return Err(io::Error::other("LAN bridge ports must use named list entries").into());
    }
    let ports = bridge.lists.get("ports").map_or(&[][..], Vec::as_slice);
    for role in plan.port_roles() {
        let present = ports.contains(&role.kernel_name);
        let desired = role.role == PortRole::Lan;
        if present != desired {
            mutations.push(list_mutation(
                desired,
                UciPackage::Network,
                &bridge.reference,
                "ports",
                &role.kernel_name,
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn has_bootable_native_multiwan(
    network: &str,
    mwan3: &str,
    roles: &[crate::network_ports::PlannedPortRole],
) -> bool {
    let wan_ports: HashSet<_> = roles
        .iter()
        .filter(|role| role.role == PortRole::Wan)
        .map(|role| role.kernel_name.as_str())
        .collect();
    if wan_ports.len() < 2 {
        return false;
    }
    let sections = parse_uci_sections(mwan3);
    let lookup = |kind: &str, name: &str| unique_named_section(&sections, kind, name);
    let Some(rule) = lookup("rule", "ely_default_v4").filter(|rule| rule.is_managed()) else {
        return false;
    };
    if rule.option("dest_ip") != Some("0.0.0.0/0") || rule.option("family") != Some("ipv4") {
        return false;
    }
    let Some(policy_name @ ("ely_failover" | "ely_balanced")) = rule.option("use_policy") else {
        return false;
    };
    let Some(members) = lookup("policy", policy_name)
        .filter(|policy| policy.is_managed())
        .and_then(|policy| policy.lists.get("use_member"))
    else {
        return false;
    };
    if members.len() != wan_ports.len() {
        return false;
    }
    let network = parse_uci_sections(network);
    let Ok(bridge) = find_lan_bridge(&network) else {
        return false;
    };
    let mut verified_ports = HashSet::new();
    for member in members {
        let Some(interface) = lookup("member", member)
            .filter(|member| member.is_managed() && is_managed_member_name(&member.name))
            .and_then(|member| member.option("interface"))
        else {
            return false;
        };
        if !lookup("interface", interface).is_some_and(|line| {
            line.option("enabled") == Some("1") && line.option("family") == Some("ipv4")
        }) {
            return false;
        }
        let Some(port) = unique_named_section(&network, "interface", interface)
            .and_then(|line| line.option("device"))
        else {
            return false;
        };
        if !wan_ports.contains(port)
            || !verified_ports.insert(port)
            || bridge
                .lists
                .get("ports")
                .is_some_and(|ports| ports.iter().any(|entry| entry == port))
            || bridge.option("ports").is_some()
        {
            return false;
        }
    }
    true
}

#[cfg(target_os = "linux")]
fn unique_named_section<'a>(
    sections: &'a [UciSection],
    kind: &str,
    name: &str,
) -> Option<&'a UciSection> {
    let mut matches = sections.iter().filter(|section| section.name == name);
    matches
        .next()
        .filter(|section| section.kind == kind && matches.next().is_none())
}

fn append_managed_network_interface(
    mutations: &mut Vec<UciMutation>,
    line: &OpenWrtUplinkLine,
    connection: &UplinkConnection,
) -> Result<(), MultiUplinkCandidateError> {
    let section = &line.network_interface;
    mutations.push(set_section(UciPackage::Network, section, "interface"));
    mutations.push(set_option(
        UciPackage::Network,
        section,
        OWNERSHIP_OPTION,
        OWNERSHIP_VALUE,
        false,
    ));
    mutations.push(set_option(
        UciPackage::Network,
        section,
        "device",
        &line.kernel_name,
        false,
    ));
    mutations.push(set_option(
        UciPackage::Network,
        section,
        "metric",
        line.network_metric.to_string(),
        false,
    ));
    match connection {
        UplinkConnection::Dhcp => mutations.push(set_option(
            UciPackage::Network,
            section,
            "proto",
            "dhcp",
            false,
        )),
        UplinkConnection::Pppoe { username, password } => {
            validate_credential("username", username)?;
            validate_credential("password", password)?;
            mutations.push(set_option(
                UciPackage::Network,
                section,
                "proto",
                "pppoe",
                false,
            ));
            mutations.push(set_option(
                UciPackage::Network,
                section,
                "username",
                username,
                true,
            ));
            mutations.push(set_option(
                UciPackage::Network,
                section,
                "password",
                password,
                true,
            ));
        }
        UplinkConnection::StaticIpv4 {
            address,
            netmask,
            gateway,
            dns_servers,
        } => {
            validate_static_profile(*address, *netmask, *gateway, dns_servers)?;
            mutations.push(set_option(
                UciPackage::Network,
                section,
                "proto",
                "static",
                false,
            ));
            for (option, value) in [
                ("ipaddr", address.to_string()),
                ("netmask", netmask.to_string()),
                ("gateway", gateway.to_string()),
            ] {
                mutations.push(set_option(
                    UciPackage::Network,
                    section,
                    option,
                    value,
                    false,
                ));
            }
            for dns in dns_servers {
                mutations.push(list_mutation(
                    true,
                    UciPackage::Network,
                    section,
                    "dns",
                    dns.to_string(),
                ));
            }
        }
        UplinkConnection::ExistingInterface { .. } => {
            unreachable!("existing profiles are handled without creating a managed section")
        }
    }
    Ok(())
}

fn append_mwan3_sections(
    mutations: &mut Vec<UciMutation>,
    plan: &OpenWrtMultiUplinkPlan,
    effective_names: &[String],
    reused_interfaces: &HashSet<String>,
    default_rule_position: Option<usize>,
) {
    for (line, effective_name) in plan.lines.iter().zip(effective_names) {
        if !reused_interfaces.contains(effective_name) {
            mutations.push(set_section(UciPackage::Mwan3, effective_name, "interface"));
            append_ownership(mutations, UciPackage::Mwan3, effective_name);
            mutations.push(set_option(
                UciPackage::Mwan3,
                effective_name,
                "enabled",
                "1",
                false,
            ));
            mutations.push(set_option(
                UciPackage::Mwan3,
                effective_name,
                "family",
                "ipv4",
                false,
            ));
            mutations.push(set_option(
                UciPackage::Mwan3,
                effective_name,
                "reliability",
                plan.health.required_successes.to_string(),
                false,
            ));
            for target in &plan.health.targets {
                mutations.push(list_mutation(
                    true,
                    UciPackage::Mwan3,
                    effective_name,
                    "track_ip",
                    target.to_string(),
                ));
            }
        }

        mutations.push(set_section(UciPackage::Mwan3, &line.member_name, "member"));
        append_ownership(mutations, UciPackage::Mwan3, &line.member_name);
        for (option, value) in [
            ("interface", effective_name.clone()),
            ("metric", line.member_metric.to_string()),
            ("weight", line.member_weight.to_string()),
        ] {
            mutations.push(set_option(
                UciPackage::Mwan3,
                &line.member_name,
                option,
                value,
                false,
            ));
        }
    }

    mutations.push(set_section(UciPackage::Mwan3, &plan.policy_name, "policy"));
    append_ownership(mutations, UciPackage::Mwan3, &plan.policy_name);
    for line in &plan.lines {
        mutations.push(list_mutation(
            true,
            UciPackage::Mwan3,
            &plan.policy_name,
            "use_member",
            &line.member_name,
        ));
    }

    mutations.push(set_section(
        UciPackage::Mwan3,
        &plan.default_rule_name,
        "rule",
    ));
    append_ownership(mutations, UciPackage::Mwan3, &plan.default_rule_name);
    for (option, value) in [
        ("dest_ip", "0.0.0.0/0"),
        ("use_policy", plan.policy_name.as_str()),
        ("family", "ipv4"),
    ] {
        mutations.push(set_option(
            UciPackage::Mwan3,
            &plan.default_rule_name,
            option,
            value,
            false,
        ));
    }
    if let Some(position) = default_rule_position {
        mutations.push(UciMutation::ReorderSection {
            package: UciPackage::Mwan3,
            section: plan.default_rule_name.clone(),
            position,
        });
    }
}

fn append_ownership(mutations: &mut Vec<UciMutation>, package: UciPackage, section: &str) {
    mutations.push(set_option(
        package,
        section,
        OWNERSHIP_OPTION,
        OWNERSHIP_VALUE,
        false,
    ));
}

fn validate_profile_coverage<'a>(
    plan: &OpenWrtMultiUplinkPlan,
    profiles: &'a [UplinkConnectionProfile],
) -> Result<HashMap<&'a str, &'a UplinkConnectionProfile>, MultiUplinkCandidateError> {
    let known = plan
        .lines
        .iter()
        .map(|line| line.stable_hardware_id.as_str())
        .collect::<HashSet<_>>();
    let mut result = HashMap::new();
    for profile in profiles {
        if !known.contains(profile.stable_hardware_id.as_str()) {
            return Err(MultiUplinkCandidateError::UnknownConnectionProfile(
                profile.stable_hardware_id.clone(),
            ));
        }
        if result
            .insert(profile.stable_hardware_id.as_str(), profile)
            .is_some()
        {
            return Err(MultiUplinkCandidateError::DuplicateConnectionProfile(
                profile.stable_hardware_id.clone(),
            ));
        }
    }
    for id in known {
        if !result.contains_key(id) {
            return Err(MultiUplinkCandidateError::MissingConnectionProfile(
                id.to_owned(),
            ));
        }
    }
    Ok(result)
}

fn validate_credential(field: &'static str, value: &str) -> Result<(), MultiUplinkCandidateError> {
    if value.is_empty()
        || value.len() > 256
        || value.chars().any(char::is_control)
        || value.contains('\'')
    {
        return Err(MultiUplinkCandidateError::InvalidPppoeCredential(field));
    }
    Ok(())
}

fn validate_static_profile(
    address: Ipv4Addr,
    netmask: Ipv4Addr,
    gateway: Ipv4Addr,
    dns_servers: &[Ipv4Addr],
) -> Result<(), MultiUplinkCandidateError> {
    for (field, value) in [("address", address), ("gateway", gateway)] {
        if !is_usable_ipv4(value) {
            return Err(MultiUplinkCandidateError::InvalidStaticAddress(
                field, value,
            ));
        }
    }
    let inverse = !u32::from(netmask);
    if u32::from(netmask) == 0 || inverse & inverse.wrapping_add(1) != 0 {
        return Err(MultiUplinkCandidateError::InvalidStaticNetmask(netmask));
    }
    if dns_servers.is_empty() {
        return Err(MultiUplinkCandidateError::EmptyStaticDns);
    }
    let mut seen = HashSet::new();
    for dns in dns_servers {
        if !is_usable_ipv4(*dns) {
            return Err(MultiUplinkCandidateError::InvalidStaticAddress("DNS", *dns));
        }
        if !seen.insert(*dns) {
            return Err(MultiUplinkCandidateError::DuplicateStaticDns(*dns));
        }
    }
    Ok(())
}

fn is_usable_ipv4(address: Ipv4Addr) -> bool {
    !address.is_unspecified()
        && !address.is_loopback()
        && !address.is_multicast()
        && !address.is_broadcast()
}

fn validate_interface_name(name: &str) -> Result<(), MultiUplinkCandidateError> {
    if !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return Ok(());
    }
    Err(MultiUplinkCandidateError::UnsafeInterfaceName(
        name.to_owned(),
    ))
}

fn ensure_target_is_available(
    package: UciPackage,
    sections: &[UciSection],
    target: &str,
    replaceable: &HashSet<&str>,
) -> Result<(), MultiUplinkCandidateError> {
    let matching = sections
        .iter()
        .filter(|section| section.name == target)
        .collect::<Vec<_>>();
    if matching.is_empty() || (matching.len() == 1 && replaceable.contains(target)) {
        return Ok(());
    }
    Err(MultiUplinkCandidateError::ManagedSectionCollision {
        package,
        section: target.to_owned(),
    })
}

fn resolve_mwan3_interface_target(
    sections: &[UciSection],
    target: &str,
    replaceable: &HashSet<&str>,
    may_reuse_existing: bool,
    health: &crate::openwrt_multi_uplink_plan::HealthCheckProfile,
) -> Result<bool, MultiUplinkCandidateError> {
    let matching = sections
        .iter()
        .filter(|section| section.name == target)
        .collect::<Vec<_>>();
    if matching.is_empty() {
        return Ok(false);
    }
    if matching.len() != 1 {
        return Err(MultiUplinkCandidateError::ManagedSectionCollision {
            package: UciPackage::Mwan3,
            section: target.to_owned(),
        });
    }
    if replaceable.contains(target) {
        return Ok(false);
    }
    if !may_reuse_existing || matching[0].kind != "interface" {
        return Err(MultiUplinkCandidateError::ManagedSectionCollision {
            package: UciPackage::Mwan3,
            section: target.to_owned(),
        });
    }

    let section = matching[0];
    let expected_targets = health
        .targets
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let expected_reliability = health.required_successes.to_string();
    let matches_health = section.options.get("enabled").map(String::as_str) == Some("1")
        && section.options.get("family").map(String::as_str) == Some("ipv4")
        && section.options.get("reliability") == Some(&expected_reliability)
        && section.lists.get("track_ip") == Some(&expected_targets);
    if !matches_health {
        return Err(MultiUplinkCandidateError::ExistingMwan3InterfaceMismatch(
            target.to_owned(),
        ));
    }
    Ok(true)
}

fn first_unmanaged_ipv4_catch_all_position(
    sections: &[UciSection],
    removed_names: &HashSet<&str>,
) -> Option<usize> {
    let mut retained_position = 0;
    for section in sections {
        if removed_names.contains(section.name.as_str()) {
            continue;
        }
        let is_catch_all = section.kind == "rule"
            && !section.is_managed()
            && section.options.get("dest_ip").map(String::as_str) == Some("0.0.0.0/0")
            && section.options.get("family").map(String::as_str) == Some("ipv4")
            && section
                .options
                .get("proto")
                .is_none_or(|protocol| protocol == "all")
            && ["src_ip", "src_port", "dest_port", "ipset", "src_iface"]
                .iter()
                .all(|option| !section.options.contains_key(*option));
        if is_catch_all {
            return Some(retained_position);
        }
        retained_position += 1;
    }
    None
}

fn find_existing_interface<'a>(
    sections: &'a [UciSection],
    name: &str,
) -> Result<&'a UciSection, MultiUplinkCandidateError> {
    let matches = sections
        .iter()
        .filter(|section| section.kind == "interface" && section.name == name)
        .collect::<Vec<_>>();
    match matches.len() {
        0 => Err(MultiUplinkCandidateError::MissingExistingInterface(
            name.to_owned(),
        )),
        1 => Ok(matches[0]),
        _ => Err(MultiUplinkCandidateError::AmbiguousExistingInterface(
            name.to_owned(),
        )),
    }
}

fn find_wan_firewall_zone(
    sections: &[UciSection],
) -> Result<&UciSection, MultiUplinkCandidateError> {
    let matches = sections
        .iter()
        .filter(|section| {
            section.kind == "zone" && section.options.get("name").map(String::as_str) == Some("wan")
        })
        .collect::<Vec<_>>();
    match matches.len() {
        0 => Err(MultiUplinkCandidateError::MissingWanFirewallZone),
        1 => Ok(matches[0]),
        _ => Err(MultiUplinkCandidateError::AmbiguousWanFirewallZone),
    }
}

fn managed_sections<'a>(
    package: UciPackage,
    sections: &'a [UciSection],
    allowed_kinds: &[&str],
    valid_section: fn(&str, &str) -> bool,
) -> Result<Vec<&'a UciSection>, MultiUplinkCandidateError> {
    let mut result = Vec::new();
    for section in sections.iter().filter(|section| section.is_managed()) {
        if !allowed_kinds.contains(&section.kind.as_str())
            || !valid_section(&section.kind, &section.name)
        {
            return Err(MultiUplinkCandidateError::InvalidManagedSection {
                package,
                section: section.name.clone(),
            });
        }
        result.push(section);
    }
    Ok(result)
}

fn is_managed_line_name(name: &str) -> bool {
    name.strip_prefix("ely_wan_").is_some_and(|suffix| {
        !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn is_managed_network_section(kind: &str, name: &str) -> bool {
    kind == "interface" && is_managed_line_name(name)
}

fn is_managed_mwan3_section(kind: &str, name: &str) -> bool {
    match kind {
        "interface" => validate_interface_name(name).is_ok(),
        "member" => is_managed_member_name(name),
        "policy" => matches!(name, "ely_failover" | "ely_balanced"),
        "rule" => name == "ely_default_v4",
        _ => false,
    }
}

fn is_managed_member_name(name: &str) -> bool {
    let Some(member) = name.strip_prefix("ely_") else {
        return false;
    };
    let Some((line_number, member)) = member.split_once("_m") else {
        return false;
    };
    let Some((metric, weight)) = member.split_once('w') else {
        return false;
    };
    line_number.len() == 3
        && line_number.bytes().all(|byte| byte.is_ascii_digit())
        && !metric.is_empty()
        && metric.bytes().all(|byte| byte.is_ascii_digit())
        && !weight.is_empty()
        && weight.bytes().all(|byte| byte.is_ascii_digit())
}

fn set_section(package: UciPackage, section: &str, section_type: &str) -> UciMutation {
    UciMutation::SetSection {
        package,
        section: section.to_owned(),
        section_type: section_type.to_owned(),
    }
}

fn delete_section(package: UciPackage, section: &str) -> UciMutation {
    UciMutation::DeleteSection {
        package,
        section: section.to_owned(),
    }
}

fn set_option(
    package: UciPackage,
    section: &str,
    option: &str,
    value: impl Into<String>,
    sensitive: bool,
) -> UciMutation {
    UciMutation::SetOption {
        package,
        section: section.to_owned(),
        option: option.to_owned(),
        value: value.into(),
        sensitive,
    }
}

fn list_mutation(
    add: bool,
    package: UciPackage,
    section: &str,
    option: &str,
    value: impl Into<String>,
) -> UciMutation {
    if add {
        UciMutation::AddListValue {
            package,
            section: section.to_owned(),
            option: option.to_owned(),
            value: value.into(),
        }
    } else {
        UciMutation::DeleteListValue {
            package,
            section: section.to_owned(),
            option: option.to_owned(),
            value: value.into(),
        }
    }
}

fn config_text(package: UciPackage, bytes: &[u8]) -> Result<&str, MultiUplinkCandidateError> {
    std::str::from_utf8(bytes).map_err(|_| MultiUplinkCandidateError::ConfigNotUtf8 { package })
}

#[derive(Debug)]
struct OriginalConfigs {
    network: Vec<u8>,
    firewall: Vec<u8>,
    mwan3: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UciSection {
    kind: String,
    name: String,
    reference: String,
    options: HashMap<String, String>,
    lists: HashMap<String, Vec<String>>,
}

impl UciSection {
    #[cfg(target_os = "linux")]
    fn option(&self, name: &str) -> Option<&str> {
        self.options.get(name).map(String::as_str)
    }

    fn is_managed(&self) -> bool {
        self.options.get(OWNERSHIP_OPTION).map(String::as_str) == Some(OWNERSHIP_VALUE)
    }
}

fn parse_uci_sections(config: &str) -> Vec<UciSection> {
    let mut type_indices = HashMap::<String, usize>::new();
    let mut current: Option<UciSection> = None;
    let mut result = Vec::new();
    for raw_line in config.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("config ") {
            if let Some(section) = current.take() {
                result.push(section);
            }
            let mut fields = rest.split_whitespace();
            let kind = unquote(fields.next().unwrap_or_default()).to_owned();
            if kind.is_empty() {
                continue;
            }
            let index = type_indices.entry(kind.clone()).or_default();
            let explicit_name = fields.next().map(unquote).filter(|name| !name.is_empty());
            let (name, reference) = if let Some(name) = explicit_name {
                (name.to_owned(), name.to_owned())
            } else {
                let reference = format!("@{kind}[{index}]");
                (reference.clone(), reference)
            };
            *index += 1;
            current = Some(UciSection {
                kind,
                name,
                reference,
                options: HashMap::new(),
                lists: HashMap::new(),
            });
            continue;
        }
        let Some(section) = current.as_mut() else {
            continue;
        };
        let (directive, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        let rest = rest.trim_start();
        let (key, value) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        let value = unquote(value.trim());
        match directive {
            "option" => {
                if !key.is_empty() {
                    section.options.insert(key.to_owned(), value.to_owned());
                }
            }
            "list" if !key.is_empty() => {
                section
                    .lists
                    .entry(key.to_owned())
                    .or_default()
                    .push(value.to_owned());
            }
            _ => {}
        }
    }
    if let Some(section) = current {
        result.push(section);
    }
    result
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
    use crate::network_ports::PlannedPortRole;
    use crate::openwrt_multi_uplink_plan::{
        HealthCheckProfile, MultiUplinkPolicy, OpenWrtMultiUplinkPlan,
    };

    const NETWORK: &str = "\
config device 'lan_bridge'\n\
\toption name 'br-lan'\n\
\toption type 'bridge'\n\
\tlist ports 'eth1'\n\
\tlist ports 'eth2'\n\
\tlist ports 'guest0'\n\
\n\
config interface 'loopback'\n\
\toption device 'lo'\n\
\toption proto 'static'\n\
\n\
config interface 'wan'\n\
\toption device 'eth0'\n\
\toption proto 'dhcp'\n\
\toption peerdns '0'\n";
    const FIREWALL: &str = "\
config zone 'internet'\n\
\toption name 'wan'\n\
\tlist network 'wan'\n\
\tlist network 'vpn'\n";
    const MWAN3: &str = "\
config interface 'third_party'\n\
\toption enabled '1'\n\
\n\
config rule 'custom_rule'\n\
\toption use_policy 'custom_policy'\n";

    fn role(index: usize, role: PortRole) -> PlannedPortRole {
        PlannedPortRole {
            kernel_name: format!("eth{index}"),
            stable_hardware_id: format!("pci:{index:03}"),
            role,
        }
    }

    fn plan() -> OpenWrtMultiUplinkPlan {
        OpenWrtMultiUplinkPlan::from_roles(
            &[
                role(0, PortRole::Wan),
                role(1, PortRole::Wan),
                role(2, PortRole::Lan),
            ],
            &MultiUplinkPolicy::Failover {
                ordered_stable_hardware_ids: vec!["pci:000".to_owned(), "pci:001".to_owned()],
            },
            HealthCheckProfile {
                targets: vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)],
                required_successes: 1,
            },
        )
        .expect("multi-uplink plan")
    }

    fn profiles() -> Vec<UplinkConnectionProfile> {
        vec![
            UplinkConnectionProfile {
                stable_hardware_id: "pci:000".to_owned(),
                connection: UplinkConnection::ExistingInterface {
                    interface_name: "wan".to_owned(),
                },
            },
            UplinkConnectionProfile {
                stable_hardware_id: "pci:001".to_owned(),
                connection: UplinkConnection::Dhcp,
            },
        ]
    }

    #[test]
    fn promoting_a_port_removes_it_from_lan_in_the_same_candidate() {
        let candidate =
            MultiUplinkCandidatePlan::from_configs(NETWORK, FIREWALL, MWAN3, &plan(), &profiles())
                .unwrap();
        let bridge_changes: Vec<_> = candidate
            .mutations
            .iter()
            .filter_map(|mutation| {
                let argument = mutation.argument();
                argument
                    .starts_with("network.lan_bridge.ports=")
                    .then_some((mutation.verb(), argument))
            })
            .collect();
        assert_eq!(
            bridge_changes,
            [("del_list", "network.lan_bridge.ports=eth1".to_owned())]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn startup_requires_distinct_saved_wan_members_outside_the_lan_bridge() {
        let plan = plan();
        let network = NETWORK.replace("\tlist ports 'eth1'\n", "")
            + "\nconfig interface 'ely_wan_002'\n option device 'eth1'\n";
        let mwan3 = "config interface 'wan'\n option enabled '1'\n option family 'ipv4'\n\
                     config interface 'ely_wan_002'\n option enabled '1'\n option family 'ipv4'\n\
                     config member 'ely_001_m1w1'\n option elysium_managed '1'\n option interface 'wan'\n\
                     config member 'ely_002_m2w1'\n option elysium_managed '1'\n option interface 'ely_wan_002'\n\
                     config policy 'ely_failover'\n option elysium_managed '1'\n list use_member 'ely_001_m1w1'\n list use_member 'ely_002_m2w1'\n\
                     config rule 'ely_default_v4'\n option elysium_managed '1'\n option dest_ip '0.0.0.0/0'\n option family 'ipv4'\n option use_policy 'ely_failover'\n";
        assert!(has_bootable_native_multiwan(
            &network,
            mwan3,
            plan.port_roles()
        ));
        let duplicate = mwan3.replace("option interface 'ely_wan_002'", "option interface 'wan'");
        assert!(!has_bootable_native_multiwan(
            &network,
            &duplicate,
            plan.port_roles()
        ));
        let bridged = network.replace(
            "\tlist ports 'eth2'",
            "\tlist ports 'eth1'\n\tlist ports 'eth2'",
        );
        assert!(!has_bootable_native_multiwan(
            &bridged,
            mwan3,
            plan.port_roles()
        ));
        assert!(!has_bootable_native_multiwan(
            &network,
            MWAN3,
            plan.port_roles()
        ));
    }

    #[test]
    fn complete_profiles_merge_three_private_config_domains() {
        let candidate =
            MultiUplinkCandidatePlan::from_configs(NETWORK, FIREWALL, MWAN3, &plan(), &profiles())
                .expect("candidate plan");

        assert_eq!(
            candidate.effective_network_interfaces,
            ["wan", "ely_wan_002"]
        );
        assert!(
            candidate
                .mutations
                .iter()
                .any(|mutation| { mutation.argument() == "network.wan.metric=10" })
        );
        assert!(
            candidate
                .mutations
                .iter()
                .any(|mutation| { mutation.argument() == "network.ely_wan_002=interface" })
        );
        assert!(candidate.mutations.iter().any(|mutation| {
            mutation.argument() == "firewall.internet.network=ely_wan_002"
                && mutation.verb() == "add_list"
        }));
        assert!(
            candidate
                .mutations
                .iter()
                .any(|mutation| { mutation.argument() == "mwan3.ely_001_m1w1.interface=wan" })
        );
        assert!(candidate.mutations.iter().any(|mutation| {
            mutation.verb() == "set" && mutation.argument() == "mwan3.wan=interface"
        }));
        assert!(!candidate.mutations.iter().any(|mutation| {
            mutation.verb() == "set" && mutation.argument() == "mwan3.ely_wan_001=interface"
        }));
        assert!(!candidate.mutations.iter().any(|mutation| {
            mutation.argument().contains("third_party")
                || mutation.argument().contains("custom_rule")
                || mutation.argument().contains("vpn")
        }));
    }

    #[test]
    fn stale_owned_sections_are_replaced_without_touching_unowned_sections() {
        let network = format!(
            "{NETWORK}\nconfig interface 'ely_wan_099'\n\toption elysium_managed '1'\n\toption device 'eth9'\n"
        );
        let firewall = format!("{FIREWALL}\tlist network 'ely_wan_099'\n");
        let mwan3 =
            format!("{MWAN3}\nconfig policy 'ely_balanced'\n\toption elysium_managed '1'\n");
        let candidate = MultiUplinkCandidatePlan::from_configs(
            &network,
            &firewall,
            &mwan3,
            &plan(),
            &profiles(),
        )
        .expect("candidate plan");

        assert!(candidate.mutations.iter().any(|mutation| {
            mutation.verb() == "delete" && mutation.argument() == "network.ely_wan_099"
        }));
        assert!(candidate.mutations.iter().any(|mutation| {
            mutation.verb() == "del_list"
                && mutation.argument() == "firewall.internet.network=ely_wan_099"
        }));
        assert!(candidate.mutations.iter().any(|mutation| {
            mutation.verb() == "delete" && mutation.argument() == "mwan3.ely_balanced"
        }));
    }

    #[test]
    fn missing_duplicate_and_unknown_profiles_fail_closed() {
        let one = vec![profiles().remove(0)];
        assert!(matches!(
            MultiUplinkCandidatePlan::from_configs(NETWORK, FIREWALL, MWAN3, &plan(), &one),
            Err(MultiUplinkCandidateError::MissingConnectionProfile(_))
        ));
        let mut duplicate = profiles();
        duplicate.push(duplicate[0].clone());
        assert!(matches!(
            MultiUplinkCandidatePlan::from_configs(NETWORK, FIREWALL, MWAN3, &plan(), &duplicate),
            Err(MultiUplinkCandidateError::DuplicateConnectionProfile(_))
        ));
        let mut unknown = profiles();
        unknown.push(UplinkConnectionProfile {
            stable_hardware_id: "pci:999".to_owned(),
            connection: UplinkConnection::Dhcp,
        });
        assert!(matches!(
            MultiUplinkCandidatePlan::from_configs(NETWORK, FIREWALL, MWAN3, &plan(), &unknown),
            Err(MultiUplinkCandidateError::UnknownConnectionProfile(_))
        ));
    }

    #[test]
    fn existing_interface_must_match_the_selected_physical_device() {
        let mut profiles = profiles();
        profiles[0].stable_hardware_id = "pci:001".to_owned();
        profiles[1].stable_hardware_id = "pci:000".to_owned();
        assert!(matches!(
            MultiUplinkCandidatePlan::from_configs(NETWORK, FIREWALL, MWAN3, &plan(), &profiles),
            Err(MultiUplinkCandidateError::ExistingInterfaceDeviceMismatch { .. })
        ));
    }

    #[test]
    fn existing_interface_requires_an_explicit_protocol() {
        let network = NETWORK.replace("\toption proto 'dhcp'\n", "");
        assert!(matches!(
            MultiUplinkCandidatePlan::from_configs(&network, FIREWALL, MWAN3, &plan(), &profiles()),
            Err(MultiUplinkCandidateError::ExistingInterfaceMissingProtocol(
                _
            ))
        ));
    }

    #[test]
    fn unowned_name_collision_is_never_overwritten() {
        let network = format!(
            "{NETWORK}\nconfig interface 'ely_wan_002'\n\toption device 'eth8'\n\toption proto 'dhcp'\n"
        );
        assert!(matches!(
            MultiUplinkCandidatePlan::from_configs(&network, FIREWALL, MWAN3, &plan(), &profiles()),
            Err(MultiUplinkCandidateError::ManagedSectionCollision {
                package: UciPackage::Network,
                ..
            })
        ));
    }

    #[test]
    fn matching_unowned_mwan3_interface_is_reused_without_becoming_owned() {
        let mwan3 = format!(
            "{MWAN3}\nconfig interface 'wan'\n\toption enabled '1'\n\tlist track_ip '1.1.1.1'\n\tlist track_ip '9.9.9.9'\n\toption family 'ipv4'\n\toption reliability '1'\n"
        );
        let candidate =
            MultiUplinkCandidatePlan::from_configs(NETWORK, FIREWALL, &mwan3, &plan(), &profiles())
                .expect("matching existing mwan3 interface");

        assert!(!candidate.mutations.iter().any(|mutation| {
            mutation.argument() == "mwan3.wan=interface"
                || mutation.argument().starts_with("mwan3.wan.")
        }));
        assert!(
            candidate
                .mutations
                .iter()
                .any(|mutation| { mutation.argument() == "mwan3.ely_001_m1w1.interface=wan" })
        );
    }

    #[test]
    fn owned_default_rule_is_ordered_before_an_existing_ipv4_catch_all() {
        let mwan3 = format!(
            "{MWAN3}\nconfig rule 'default_rule_v4'\n\toption dest_ip '0.0.0.0/0'\n\toption family 'ipv4'\n\toption proto 'all'\n\toption use_policy 'third_party'\n"
        );
        let candidate =
            MultiUplinkCandidatePlan::from_configs(NETWORK, FIREWALL, &mwan3, &plan(), &profiles())
                .expect("candidate with existing IPv4 catch-all");

        assert!(candidate.mutations.iter().any(|mutation| {
            mutation.verb() == "reorder" && mutation.argument() == "mwan3.ely_default_v4=2"
        }));
        assert!(!candidate.mutations.iter().any(|mutation| {
            mutation.verb() == "delete" && mutation.argument() == "mwan3.default_rule_v4"
        }));
    }

    #[test]
    fn unowned_mwan3_interface_with_different_health_is_never_adopted() {
        let mwan3 = format!(
            "{MWAN3}\nconfig interface 'wan'\n\toption enabled '1'\n\tlist track_ip '8.8.8.8'\n"
        );
        assert!(matches!(
            MultiUplinkCandidatePlan::from_configs(
                NETWORK,
                FIREWALL,
                &mwan3,
                &plan(),
                &profiles()
            ),
            Err(MultiUplinkCandidateError::ExistingMwan3InterfaceMismatch(section))
                if section == "wan"
        ));
    }

    #[test]
    fn previously_owned_mwan3_interface_can_be_replaced() {
        let mwan3 = format!(
            "{MWAN3}\nconfig interface 'wan'\n\toption elysium_managed '1'\n\toption enabled '1'\n"
        );
        let candidate =
            MultiUplinkCandidatePlan::from_configs(NETWORK, FIREWALL, &mwan3, &plan(), &profiles())
                .expect("owned mwan3 interface replacement");

        assert!(
            candidate.mutations.iter().any(|mutation| {
                mutation.verb() == "delete" && mutation.argument() == "mwan3.wan"
            })
        );
        assert!(candidate.mutations.iter().any(|mutation| {
            mutation.verb() == "set" && mutation.argument() == "mwan3.wan=interface"
        }));
    }

    #[test]
    fn pppoe_credentials_are_explicit_and_redacted_from_debug_output() {
        let mut profiles = profiles();
        profiles[1].connection = UplinkConnection::Pppoe {
            username: "subscriber@example".to_owned(),
            password: "do-not-print-this".to_owned(),
        };
        let candidate =
            MultiUplinkCandidatePlan::from_configs(NETWORK, FIREWALL, MWAN3, &plan(), &profiles)
                .expect("PPPoE candidate");
        let debug = format!("{:?}", candidate.mutations);

        assert!(!debug.contains("subscriber@example"));
        assert!(!debug.contains("do-not-print-this"));
        assert!(
            !candidate
                .mutations
                .iter()
                .any(|mutation| mutation.argument().contains("do-not-print-this"))
        );
        assert!(candidate.mutations.iter().any(|mutation| {
            matches!(
                mutation,
                UciMutation::SetOption {
                    option,
                    sensitive: true,
                    ..
                } if option == "password"
            )
        }));
    }

    #[test]
    fn pppoe_credentials_that_cannot_be_safely_batched_fail_closed() {
        let mut profiles = profiles();
        profiles[1].connection = UplinkConnection::Pppoe {
            username: "subscriber@example".to_owned(),
            password: "unsafe'password".to_owned(),
        };
        assert!(matches!(
            MultiUplinkCandidatePlan::from_configs(NETWORK, FIREWALL, MWAN3, &plan(), &profiles),
            Err(MultiUplinkCandidateError::InvalidPppoeCredential(
                "password"
            ))
        ));
    }

    #[test]
    fn static_profile_requires_usable_values_and_contiguous_netmask() {
        let mut profiles = profiles();
        profiles[1].connection = UplinkConnection::StaticIpv4 {
            address: Ipv4Addr::new(192, 0, 2, 2),
            netmask: Ipv4Addr::new(255, 0, 255, 0),
            gateway: Ipv4Addr::new(192, 0, 2, 1),
            dns_servers: vec![Ipv4Addr::new(1, 1, 1, 1)],
        };
        assert!(matches!(
            MultiUplinkCandidatePlan::from_configs(NETWORK, FIREWALL, MWAN3, &plan(), &profiles),
            Err(MultiUplinkCandidateError::InvalidStaticNetmask(_))
        ));
    }

    #[test]
    fn missing_or_ambiguous_wan_firewall_zone_fails_closed() {
        assert!(matches!(
            MultiUplinkCandidatePlan::from_configs(
                NETWORK,
                "config zone 'lan'\n option name 'lan'\n",
                MWAN3,
                &plan(),
                &profiles()
            ),
            Err(MultiUplinkCandidateError::MissingWanFirewallZone)
        ));
        let duplicate = format!("{FIREWALL}\nconfig zone 'other_wan'\n\toption name 'wan'\n");
        assert!(matches!(
            MultiUplinkCandidatePlan::from_configs(
                NETWORK,
                &duplicate,
                MWAN3,
                &plan(),
                &profiles()
            ),
            Err(MultiUplinkCandidateError::AmbiguousWanFirewallZone)
        ));
    }
}
