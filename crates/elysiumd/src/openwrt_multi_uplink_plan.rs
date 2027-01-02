use crate::contract::PortRole;
use crate::network_ports::PlannedPortRole;
use crate::network_uplinks::UplinkMode;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::Ipv4Addr;

pub const OPENWRT_25_12_MWAN3_VERSION: &str = "2.12.0-r3";
pub const MWAN3_ENGINE_MAX_UPLINKS: usize = 250;
const MAX_WEIGHT: u16 = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthCheckProfile {
    pub targets: Vec<Ipv4Addr>,
    pub required_successes: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeightedUplink {
    pub stable_hardware_id: String,
    pub weight: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MultiUplinkPolicy {
    Failover {
        ordered_stable_hardware_ids: Vec<String>,
    },
    LoadBalance {
        uplinks: Vec<WeightedUplink>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenWrtUplinkLine {
    pub stable_hardware_id: String,
    pub kernel_name: String,
    pub network_interface: String,
    pub network_metric: u16,
    pub member_name: String,
    pub member_metric: u16,
    pub member_weight: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenWrtMultiUplinkPlan {
    pub mode: UplinkMode,
    pub policy_name: String,
    pub default_rule_name: String,
    pub lines: Vec<OpenWrtUplinkLine>,
    pub health: HealthCheckProfile,
    port_roles: Vec<PlannedPortRole>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MultiUplinkPlanError {
    UnsupportedMode(UplinkMode),
    FewerThanTwoWanPorts,
    EngineCapacityExceeded(usize),
    UnsafeKernelName(String),
    DuplicateKernelName(String),
    DuplicateStableHardwareId(String),
    DuplicatePolicyEntry(String),
    UnknownPolicyEntry(String),
    MissingPolicyEntry(String),
    InvalidWeight {
        stable_hardware_id: String,
        weight: u16,
    },
    TooFewHealthTargets,
    DuplicateHealthTarget(Ipv4Addr),
    UnsafeHealthTarget(Ipv4Addr),
    InvalidHealthReliability {
        required: u8,
        available: usize,
    },
}

impl fmt::Display for MultiUplinkPlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedMode(mode) => {
                write!(
                    formatter,
                    "multi-uplink mode {mode:?} is not planned in this stage"
                )
            }
            Self::FewerThanTwoWanPorts => {
                formatter.write_str("a multi-uplink plan requires at least two WAN ports")
            }
            Self::EngineCapacityExceeded(actual) => write!(
                formatter,
                "mwan3 supports at most {MWAN3_ENGINE_MAX_UPLINKS} uplinks, got {actual}"
            ),
            Self::UnsafeKernelName(name) => {
                write!(formatter, "kernel interface name '{name}' is unsafe")
            }
            Self::DuplicateKernelName(name) => {
                write!(formatter, "duplicate kernel interface name '{name}'")
            }
            Self::DuplicateStableHardwareId(id) => {
                write!(formatter, "duplicate stable hardware identity '{id}'")
            }
            Self::DuplicatePolicyEntry(id) => {
                write!(formatter, "duplicate uplink policy entry for '{id}'")
            }
            Self::UnknownPolicyEntry(id) => {
                write!(
                    formatter,
                    "uplink policy references unknown WAN hardware '{id}'"
                )
            }
            Self::MissingPolicyEntry(id) => {
                write!(formatter, "uplink policy is missing WAN hardware '{id}'")
            }
            Self::InvalidWeight {
                stable_hardware_id,
                weight,
            } => write!(
                formatter,
                "uplink '{stable_hardware_id}' has invalid weight {weight}; expected 1 through {MAX_WEIGHT}"
            ),
            Self::TooFewHealthTargets => {
                formatter.write_str("at least two independent health targets are required")
            }
            Self::DuplicateHealthTarget(target) => {
                write!(formatter, "duplicate health target '{target}'")
            }
            Self::UnsafeHealthTarget(target) => {
                write!(
                    formatter,
                    "health target '{target}' cannot prove connectivity"
                )
            }
            Self::InvalidHealthReliability {
                required,
                available,
            } => write!(
                formatter,
                "health reliability {required} is invalid for {available} targets"
            ),
        }
    }
}

impl std::error::Error for MultiUplinkPlanError {}

impl OpenWrtMultiUplinkPlan {
    pub fn from_roles(
        roles: &[PlannedPortRole],
        policy: &MultiUplinkPolicy,
        health: HealthCheckProfile,
    ) -> Result<Self, MultiUplinkPlanError> {
        Self::plan(roles, &[], policy, health)
    }

    /// Logical PPPoE sessions share the physical port but must not become
    /// extra bridge ports or persisted hardware assignments.
    pub(crate) fn for_sessions(
        roles: &[PlannedPortRole],
        sessions: &[PlannedPortRole],
        policy: &MultiUplinkPolicy,
        health: HealthCheckProfile,
    ) -> Result<Self, MultiUplinkPlanError> {
        let mut plan = Self::plan(roles, sessions, policy, health)?;
        for (index, line) in plan.lines.iter_mut().enumerate() {
            // netifd prefixes the L3 device with "pppoe-" (IFNAMSIZ = 16).
            line.network_interface = format!("ely_w{:03}", index + 1);
        }
        Ok(plan)
    }

    fn plan(
        roles: &[PlannedPortRole],
        sessions: &[PlannedPortRole],
        policy: &MultiUplinkPolicy,
        health: HealthCheckProfile,
    ) -> Result<Self, MultiUplinkPlanError> {
        validate_health(&health)?;
        let mut kernel_names = HashSet::new();
        let mut hardware_ids = HashSet::new();
        for role in roles {
            if !is_safe_kernel_name(&role.kernel_name) {
                return Err(MultiUplinkPlanError::UnsafeKernelName(
                    role.kernel_name.clone(),
                ));
            }
            if !kernel_names.insert(role.kernel_name.as_str()) {
                return Err(MultiUplinkPlanError::DuplicateKernelName(
                    role.kernel_name.clone(),
                ));
            }
            if !hardware_ids.insert(role.stable_hardware_id.as_str()) {
                return Err(MultiUplinkPlanError::DuplicateStableHardwareId(
                    role.stable_hardware_id.clone(),
                ));
            }
        }

        for extra in sessions {
            if !roles.iter().any(|physical| {
                physical.role == PortRole::Wan
                    && extra.role == PortRole::Wan
                    && physical.kernel_name == extra.kernel_name
                    && crate::uplink_settings::session_number(
                        &physical.stable_hardware_id,
                        &extra.stable_hardware_id,
                    )
                    .is_some()
            }) {
                return Err(MultiUplinkPlanError::UnknownPolicyEntry(
                    extra.stable_hardware_id.clone(),
                ));
            }
            if !hardware_ids.insert(extra.stable_hardware_id.as_str()) {
                return Err(MultiUplinkPlanError::DuplicateStableHardwareId(
                    extra.stable_hardware_id.clone(),
                ));
            }
        }
        let mut wan_roles = roles
            .iter()
            .chain(sessions)
            .filter(|role| role.role == PortRole::Wan)
            .collect::<Vec<_>>();
        wan_roles.sort_by(|left, right| {
            left.stable_hardware_id
                .cmp(&right.stable_hardware_id)
                .then_with(|| left.kernel_name.cmp(&right.kernel_name))
        });
        if wan_roles.len() < 2 {
            return Err(MultiUplinkPlanError::FewerThanTwoWanPorts);
        }
        if wan_roles.len() > MWAN3_ENGINE_MAX_UPLINKS {
            return Err(MultiUplinkPlanError::EngineCapacityExceeded(
                wan_roles.len(),
            ));
        }

        let known_wan_ids = wan_roles
            .iter()
            .map(|role| role.stable_hardware_id.as_str())
            .collect::<HashSet<_>>();
        let (mode, policy_name, member_values) = match policy {
            MultiUplinkPolicy::Failover {
                ordered_stable_hardware_ids,
            } => {
                let ranks = validate_policy_ids(&known_wan_ids, ordered_stable_hardware_ids)?;
                let values = ranks
                    .into_iter()
                    .map(|(id, rank)| (id, (rank as u16 + 1, 1)))
                    .collect::<HashMap<_, _>>();
                (UplinkMode::Failover, "ely_failover", values)
            }
            MultiUplinkPolicy::LoadBalance { uplinks } => {
                let ids = uplinks
                    .iter()
                    .map(|uplink| uplink.stable_hardware_id.clone())
                    .collect::<Vec<_>>();
                validate_policy_ids(&known_wan_ids, &ids)?;
                let mut values = HashMap::new();
                for uplink in uplinks {
                    if !(1..=MAX_WEIGHT).contains(&uplink.weight) {
                        return Err(MultiUplinkPlanError::InvalidWeight {
                            stable_hardware_id: uplink.stable_hardware_id.clone(),
                            weight: uplink.weight,
                        });
                    }
                    values.insert(uplink.stable_hardware_id.as_str(), (1, uplink.weight));
                }
                (UplinkMode::LoadBalance, "ely_balanced", values)
            }
        };

        let lines = wan_roles
            .into_iter()
            .enumerate()
            .map(|(index, role)| {
                let line_number = index + 1;
                let network_interface = format!("ely_wan_{line_number:03}");
                let (member_metric, member_weight) = member_values
                    .get(role.stable_hardware_id.as_str())
                    .copied()
                    .expect("policy membership validated against every WAN role");
                OpenWrtUplinkLine {
                    stable_hardware_id: role.stable_hardware_id.clone(),
                    kernel_name: role.kernel_name.clone(),
                    network_metric: 10 + index as u16,
                    member_name: format!("ely_{line_number:03}_m{member_metric}w{member_weight}"),
                    network_interface,
                    member_metric,
                    member_weight,
                }
            })
            .collect();

        Ok(Self {
            mode,
            policy_name: policy_name.to_owned(),
            default_rule_name: "ely_default_v4".to_owned(),
            lines,
            health,
            port_roles: roles.to_vec(),
        })
    }

    pub(crate) fn port_roles(&self) -> &[PlannedPortRole] {
        &self.port_roles
    }

    pub fn firewall_wan_networks(&self) -> Vec<&str> {
        self.lines
            .iter()
            .map(|line| line.network_interface.as_str())
            .collect()
    }

    pub fn render_owned_mwan3_fragment(&self) -> String {
        let mut lines = Vec::new();
        for line in &self.lines {
            lines.push(format!("config interface '{}'", line.network_interface));
            lines.push("\toption enabled '1'".to_owned());
            for target in &self.health.targets {
                lines.push(format!("\tlist track_ip '{target}'"));
            }
            lines.push("\toption family 'ipv4'".to_owned());
            lines.push(format!(
                "\toption reliability '{}'",
                self.health.required_successes
            ));
            lines.push(String::new());
            lines.push(format!("config member '{}'", line.member_name));
            lines.push(format!("\toption interface '{}'", line.network_interface));
            lines.push(format!("\toption metric '{}'", line.member_metric));
            lines.push(format!("\toption weight '{}'", line.member_weight));
            lines.push(String::new());
        }
        lines.push(format!("config policy '{}'", self.policy_name));
        for line in &self.lines {
            lines.push(format!("\tlist use_member '{}'", line.member_name));
        }
        lines.push(String::new());
        lines.push(format!("config rule '{}'", self.default_rule_name));
        lines.push("\toption dest_ip '0.0.0.0/0'".to_owned());
        lines.push(format!("\toption use_policy '{}'", self.policy_name));
        lines.push("\toption family 'ipv4'".to_owned());
        format!("{}\n", lines.join("\n"))
    }
}

fn validate_policy_ids<'a>(
    known_wan_ids: &HashSet<&str>,
    policy_ids: &'a [String],
) -> Result<HashMap<&'a str, usize>, MultiUplinkPlanError> {
    let mut ranks = HashMap::new();
    for (rank, id) in policy_ids.iter().enumerate() {
        if !known_wan_ids.contains(id.as_str()) {
            return Err(MultiUplinkPlanError::UnknownPolicyEntry(id.clone()));
        }
        if ranks.insert(id.as_str(), rank).is_some() {
            return Err(MultiUplinkPlanError::DuplicatePolicyEntry(id.clone()));
        }
    }
    for known in known_wan_ids {
        if !ranks.contains_key(known) {
            return Err(MultiUplinkPlanError::MissingPolicyEntry(
                (*known).to_owned(),
            ));
        }
    }
    Ok(ranks)
}

fn validate_health(health: &HealthCheckProfile) -> Result<(), MultiUplinkPlanError> {
    if health.targets.len() < 2 {
        return Err(MultiUplinkPlanError::TooFewHealthTargets);
    }
    let mut targets = HashSet::new();
    for target in &health.targets {
        if target.is_unspecified()
            || target.is_loopback()
            || target.is_multicast()
            || target.is_broadcast()
        {
            return Err(MultiUplinkPlanError::UnsafeHealthTarget(*target));
        }
        if !targets.insert(*target) {
            return Err(MultiUplinkPlanError::DuplicateHealthTarget(*target));
        }
    }
    if health.required_successes == 0
        || usize::from(health.required_successes) > health.targets.len()
    {
        return Err(MultiUplinkPlanError::InvalidHealthReliability {
            required: health.required_successes,
            available: health.targets.len(),
        });
    }
    Ok(())
}

fn is_safe_kernel_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn role(index: usize, role: PortRole) -> PlannedPortRole {
        PlannedPortRole {
            kernel_name: format!("eth{index}"),
            stable_hardware_id: format!("pci:{index:03}"),
            role,
        }
    }

    fn roles() -> Vec<PlannedPortRole> {
        vec![
            role(0, PortRole::Wan),
            role(1, PortRole::Wan),
            role(2, PortRole::Wan),
            role(3, PortRole::Lan),
        ]
    }

    fn health() -> HealthCheckProfile {
        HealthCheckProfile {
            targets: [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)].to_vec(),
            required_successes: 1,
        }
    }

    #[test]
    fn failover_order_becomes_member_priority_without_changing_stable_line_names() {
        let plan = OpenWrtMultiUplinkPlan::from_roles(
            &roles(),
            &MultiUplinkPolicy::Failover {
                ordered_stable_hardware_ids: vec![
                    "pci:002".to_owned(),
                    "pci:000".to_owned(),
                    "pci:001".to_owned(),
                ],
            },
            health(),
        )
        .expect("failover plan");

        assert_eq!(plan.mode, UplinkMode::Failover);
        assert_eq!(plan.lines[0].network_interface, "ely_wan_001");
        assert_eq!(plan.lines[0].member_metric, 2);
        assert_eq!(plan.lines[1].member_metric, 3);
        assert_eq!(plan.lines[2].member_metric, 1);
        assert!(plan.lines.iter().all(|line| line.member_weight == 1));
        assert_eq!(plan.firewall_wan_networks().len(), 3);
    }

    #[test]
    fn load_balance_uses_one_tier_and_explicit_connection_weights() {
        let plan = OpenWrtMultiUplinkPlan::from_roles(
            &roles(),
            &MultiUplinkPolicy::LoadBalance {
                uplinks: vec![
                    WeightedUplink {
                        stable_hardware_id: "pci:000".to_owned(),
                        weight: 5,
                    },
                    WeightedUplink {
                        stable_hardware_id: "pci:001".to_owned(),
                        weight: 3,
                    },
                    WeightedUplink {
                        stable_hardware_id: "pci:002".to_owned(),
                        weight: 2,
                    },
                ],
            },
            health(),
        )
        .expect("load-balance plan");

        assert_eq!(plan.mode, UplinkMode::LoadBalance);
        assert_eq!(
            plan.lines
                .iter()
                .map(|line| (line.member_metric, line.member_weight))
                .collect::<Vec<_>>(),
            [(1, 5), (1, 3), (1, 2)]
        );
    }

    #[test]
    fn rendered_fragment_contains_only_generated_owned_sections() {
        let plan = OpenWrtMultiUplinkPlan::from_roles(
            &roles(),
            &MultiUplinkPolicy::Failover {
                ordered_stable_hardware_ids: vec![
                    "pci:000".to_owned(),
                    "pci:001".to_owned(),
                    "pci:002".to_owned(),
                ],
            },
            health(),
        )
        .expect("plan");
        let fragment = plan.render_owned_mwan3_fragment();

        assert!(fragment.contains("config policy 'ely_failover'"));
        assert!(fragment.contains("config rule 'ely_default_v4'"));
        assert_eq!(fragment.matches("config interface").count(), 3);
        assert_eq!(fragment.matches("config member").count(), 3);
        assert!(!fragment.contains("commit "));
        assert!(!fragment.contains("network."));
        assert!(!fragment.contains("firewall."));
    }

    #[test]
    fn generated_mwan3_names_fit_the_upstream_fifteen_character_limit() {
        let roles = (0..MWAN3_ENGINE_MAX_UPLINKS)
            .map(|index| role(index, PortRole::Wan))
            .collect::<Vec<_>>();
        let ids = roles
            .iter()
            .map(|role| role.stable_hardware_id.clone())
            .collect::<Vec<_>>();
        let plan = OpenWrtMultiUplinkPlan::from_roles(
            &roles,
            &MultiUplinkPolicy::Failover {
                ordered_stable_hardware_ids: ids,
            },
            health(),
        )
        .expect("maximum-size failover plan");

        assert!(plan.policy_name.len() <= 15);
        assert!(plan.default_rule_name.len() <= 15);
        assert!(
            plan.lines
                .iter()
                .all(|line| { line.network_interface.len() <= 15 && line.member_name.len() <= 15 })
        );

        let weighted = roles
            .iter()
            .map(|role| WeightedUplink {
                stable_hardware_id: role.stable_hardware_id.clone(),
                weight: MAX_WEIGHT,
            })
            .collect::<Vec<_>>();
        let plan = OpenWrtMultiUplinkPlan::from_roles(
            &roles,
            &MultiUplinkPolicy::LoadBalance { uplinks: weighted },
            health(),
        )
        .expect("maximum-size load-balance plan");
        assert!(plan.policy_name.len() <= 15);
        assert!(plan.default_rule_name.len() <= 15);
        assert!(plan.lines.iter().all(|line| line.member_name.len() <= 15));
    }

    #[test]
    fn incomplete_or_unsafe_requests_fail_closed() {
        assert_eq!(
            OpenWrtMultiUplinkPlan::from_roles(
                &[role(0, PortRole::Wan), role(1, PortRole::Lan)],
                &MultiUplinkPolicy::Failover {
                    ordered_stable_hardware_ids: vec!["pci:000".to_owned()],
                },
                health(),
            ),
            Err(MultiUplinkPlanError::FewerThanTwoWanPorts)
        );
        assert!(matches!(
            OpenWrtMultiUplinkPlan::from_roles(
                &roles(),
                &MultiUplinkPolicy::LoadBalance {
                    uplinks: vec![
                        WeightedUplink {
                            stable_hardware_id: "pci:000".to_owned(),
                            weight: 0,
                        },
                        WeightedUplink {
                            stable_hardware_id: "pci:001".to_owned(),
                            weight: 1,
                        },
                        WeightedUplink {
                            stable_hardware_id: "pci:002".to_owned(),
                            weight: 1,
                        },
                    ],
                },
                health(),
            ),
            Err(MultiUplinkPlanError::InvalidWeight { .. })
        ));
        assert_eq!(
            OpenWrtMultiUplinkPlan::from_roles(
                &roles(),
                &MultiUplinkPolicy::Failover {
                    ordered_stable_hardware_ids: vec![
                        "pci:000".to_owned(),
                        "pci:000".to_owned(),
                        "pci:002".to_owned(),
                    ],
                },
                health(),
            ),
            Err(MultiUplinkPlanError::DuplicatePolicyEntry(
                "pci:000".to_owned()
            ))
        );
        assert_eq!(
            OpenWrtMultiUplinkPlan::from_roles(
                &roles(),
                &MultiUplinkPolicy::Failover {
                    ordered_stable_hardware_ids: vec![
                        "pci:000".to_owned(),
                        "pci:001".to_owned(),
                        "pci:002".to_owned(),
                    ],
                },
                HealthCheckProfile {
                    targets: vec![Ipv4Addr::LOCALHOST, Ipv4Addr::new(1, 1, 1, 1)],
                    required_successes: 1,
                },
            ),
            Err(MultiUplinkPlanError::UnsafeHealthTarget(
                Ipv4Addr::LOCALHOST
            ))
        );
        assert!(matches!(
            OpenWrtMultiUplinkPlan::from_roles(
                &[
                    PlannedPortRole {
                        kernel_name: "eth0;reboot".to_owned(),
                        stable_hardware_id: "pci:000".to_owned(),
                        role: PortRole::Wan,
                    },
                    role(1, PortRole::Wan),
                ],
                &MultiUplinkPolicy::Failover {
                    ordered_stable_hardware_ids: vec!["pci:000".to_owned(), "pci:001".to_owned(),],
                },
                health(),
            ),
            Err(MultiUplinkPlanError::UnsafeKernelName(_))
        ));
    }

    #[test]
    fn engine_capacity_is_separate_from_unbounded_product_roles() {
        let roles = (0..=MWAN3_ENGINE_MAX_UPLINKS)
            .map(|index| role(index, PortRole::Wan))
            .collect::<Vec<_>>();
        let ordered = roles
            .iter()
            .map(|role| role.stable_hardware_id.clone())
            .collect::<Vec<_>>();

        assert_eq!(
            OpenWrtMultiUplinkPlan::from_roles(
                &roles,
                &MultiUplinkPolicy::Failover {
                    ordered_stable_hardware_ids: ordered,
                },
                health(),
            ),
            Err(MultiUplinkPlanError::EngineCapacityExceeded(251))
        );
    }
}
