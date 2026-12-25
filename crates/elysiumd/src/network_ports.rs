use crate::contract::PortRole;
use crate::network_uplinks::{SINGLE_UPLINK_EXECUTION_CAPABILITIES, UplinkMode};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedPhysicalPort {
    pub kernel_name: String,
    pub stable_hardware_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalPortHardware {
    pub kernel_name: String,
    pub device_path: String,
    pub pci_address: String,
    pub vendor_id: String,
    pub device_id: String,
    pub driver: String,
}

impl PhysicalPortHardware {
    pub fn stable_hardware_id(&self) -> String {
        stable_hardware_id(
            &self.device_path,
            &self.pci_address,
            &self.vendor_id,
            &self.device_id,
        )
    }

    pub fn detected_port(&self) -> DetectedPhysicalPort {
        DetectedPhysicalPort::new(&self.kernel_name, self.stable_hardware_id())
    }
}

impl DetectedPhysicalPort {
    pub fn new(kernel_name: impl Into<String>, stable_hardware_id: impl Into<String>) -> Self {
        Self {
            kernel_name: kernel_name.into(),
            stable_hardware_id: stable_hardware_id.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleSelection {
    pub stable_hardware_id: String,
    pub role: PortRole,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedPortRole {
    pub kernel_name: String,
    pub stable_hardware_id: String,
    pub role: PortRole,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortPlanError {
    NoPhysicalPorts,
    DuplicateKernelName(String),
    DuplicateStableHardwareId(String),
    DuplicateRoleSelection(String),
    UnknownStableHardwareId(String),
    MissingRoleSelection(String),
    NoWanSelected,
    MultipleWanSelected,
}

impl fmt::Display for PortPlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPhysicalPorts => formatter.write_str("no physical Ethernet ports detected"),
            Self::DuplicateKernelName(name) => {
                write!(formatter, "duplicate kernel interface name '{name}'")
            }
            Self::DuplicateStableHardwareId(id) => {
                write!(formatter, "duplicate stable hardware identity '{id}'")
            }
            Self::DuplicateRoleSelection(id) => {
                write!(formatter, "duplicate role selection for '{id}'")
            }
            Self::UnknownStableHardwareId(id) => {
                write!(
                    formatter,
                    "role selection references unknown hardware '{id}'"
                )
            }
            Self::MissingRoleSelection(id) => {
                write!(formatter, "missing role selection for '{id}'")
            }
            Self::NoWanSelected => {
                formatter.write_str("at least one WAN port must remain selected")
            }
            Self::MultipleWanSelected => {
                formatter.write_str("the current network executor supports exactly one WAN port")
            }
        }
    }
}

impl std::error::Error for PortPlanError {}

pub fn stable_hardware_id(
    device_path: &str,
    pci_address: &str,
    vendor_id: &str,
    device_id: &str,
) -> String {
    format!("{device_path}|{pci_address}|{vendor_id}|{device_id}")
}

pub fn compare_kernel_interface_names(left: &str, right: &str) -> Ordering {
    match (eth_index(left), eth_index(right)) {
        (Some(left_index), Some(right_index)) => {
            left_index.cmp(&right_index).then_with(|| left.cmp(right))
        }
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => left.cmp(right),
    }
}

pub fn default_role_plan(
    detected: &[DetectedPhysicalPort],
) -> Result<Vec<PlannedPortRole>, PortPlanError> {
    validate_detected_ports(detected)?;

    let ordered = ordered_ports(detected);
    let wan_hardware_id = ordered
        .iter()
        .find(|port| port.kernel_name == "eth0")
        .or_else(|| {
            ordered
                .iter()
                .min_by(|left, right| left.stable_hardware_id.cmp(&right.stable_hardware_id))
        })
        .expect("validated non-empty physical port list")
        .stable_hardware_id
        .as_str();

    Ok(ordered
        .into_iter()
        .map(|port| PlannedPortRole {
            role: if port.stable_hardware_id == wan_hardware_id {
                PortRole::Wan
            } else {
                PortRole::Lan
            },
            kernel_name: port.kernel_name.clone(),
            stable_hardware_id: port.stable_hardware_id.clone(),
        })
        .collect())
}

pub fn validate_user_role_plan(
    detected: &[DetectedPhysicalPort],
    selections: &[RoleSelection],
) -> Result<Vec<PlannedPortRole>, PortPlanError> {
    let planned = validate_complete_role_plan(detected, selections)?;
    if !planned.iter().any(|port| port.role == PortRole::Wan) {
        return Err(PortPlanError::NoWanSelected);
    }
    Ok(planned)
}

pub fn validate_single_wan_execution_plan(
    detected: &[DetectedPhysicalPort],
    selections: &[RoleSelection],
) -> Result<Vec<PlannedPortRole>, PortPlanError> {
    let planned = validate_user_role_plan(detected, selections)?;
    let wan_count = planned
        .iter()
        .filter(|port| port.role == PortRole::Wan)
        .count();
    if SINGLE_UPLINK_EXECUTION_CAPABILITIES
        .validate(wan_count, UplinkMode::Single, false)
        .is_err()
    {
        return Err(PortPlanError::MultipleWanSelected);
    }
    Ok(planned)
}

fn validate_complete_role_plan(
    detected: &[DetectedPhysicalPort],
    selections: &[RoleSelection],
) -> Result<Vec<PlannedPortRole>, PortPlanError> {
    validate_detected_ports(detected)?;

    let known_hardware: HashSet<_> = detected
        .iter()
        .map(|port| port.stable_hardware_id.as_str())
        .collect();
    let mut selected_roles = HashMap::new();
    for selection in selections {
        if !known_hardware.contains(selection.stable_hardware_id.as_str()) {
            return Err(PortPlanError::UnknownStableHardwareId(
                selection.stable_hardware_id.clone(),
            ));
        }
        if selected_roles
            .insert(selection.stable_hardware_id.as_str(), selection.role)
            .is_some()
        {
            return Err(PortPlanError::DuplicateRoleSelection(
                selection.stable_hardware_id.clone(),
            ));
        }
    }

    for port in detected {
        if !selected_roles.contains_key(port.stable_hardware_id.as_str()) {
            return Err(PortPlanError::MissingRoleSelection(
                port.stable_hardware_id.clone(),
            ));
        }
    }
    Ok(ordered_ports(detected)
        .into_iter()
        .map(|port| PlannedPortRole {
            role: *selected_roles
                .get(port.stable_hardware_id.as_str())
                .expect("all detected ports have a validated role"),
            kernel_name: port.kernel_name.clone(),
            stable_hardware_id: port.stable_hardware_id.clone(),
        })
        .collect())
}

fn validate_detected_ports(detected: &[DetectedPhysicalPort]) -> Result<(), PortPlanError> {
    if detected.is_empty() {
        return Err(PortPlanError::NoPhysicalPorts);
    }

    let mut kernel_names = HashSet::new();
    let mut hardware_ids = HashSet::new();
    for port in detected {
        if !kernel_names.insert(port.kernel_name.as_str()) {
            return Err(PortPlanError::DuplicateKernelName(port.kernel_name.clone()));
        }
        if !hardware_ids.insert(port.stable_hardware_id.as_str()) {
            return Err(PortPlanError::DuplicateStableHardwareId(
                port.stable_hardware_id.clone(),
            ));
        }
    }
    Ok(())
}

fn ordered_ports(detected: &[DetectedPhysicalPort]) -> Vec<&DetectedPhysicalPort> {
    let mut ordered: Vec<_> = detected.iter().collect();
    ordered.sort_by(|left, right| {
        compare_kernel_interface_names(&left.kernel_name, &right.kernel_name)
            .then_with(|| left.stable_hardware_id.cmp(&right.stable_hardware_id))
    });
    ordered
}

fn eth_index(name: &str) -> Option<u64> {
    let suffix = name.strip_prefix("eth")?;
    (!suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| suffix.parse().ok())
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detected_ports(count: usize) -> Vec<DetectedPhysicalPort> {
        (0..count)
            .rev()
            .map(|index| {
                DetectedPhysicalPort::new(
                    format!("eth{index}"),
                    format!("pci:0000:{:02}:00.0", index + 2),
                )
            })
            .collect()
    }

    #[test]
    fn ethernet_names_use_natural_numeric_order() {
        let mut names = ["eth10", "enp3s0", "eth2", "eth0", "eth1", "eth9"];
        names.sort_by(|left, right| compare_kernel_interface_names(left, right));

        assert_eq!(names, ["eth0", "eth1", "eth2", "eth9", "eth10", "enp3s0"]);
    }

    #[test]
    fn default_and_custom_plans_cover_every_count_from_one_through_ten() {
        for count in 1..=10 {
            let detected = detected_ports(count);
            let default = default_role_plan(&detected).expect("default role plan");

            assert_eq!(default.len(), count);
            assert_eq!(default[0].kernel_name, "eth0");
            assert_eq!(default[0].role, PortRole::Wan);
            assert!(
                default
                    .iter()
                    .skip(1)
                    .all(|port| port.role == PortRole::Lan)
            );

            let chosen_wan = format!("eth{}", count - 1);
            let selections: Vec<_> = default
                .iter()
                .map(|port| RoleSelection {
                    stable_hardware_id: port.stable_hardware_id.clone(),
                    role: if port.kernel_name == chosen_wan {
                        PortRole::Wan
                    } else {
                        PortRole::Lan
                    },
                })
                .collect();
            let custom = validate_user_role_plan(&detected, &selections).expect("custom role plan");

            assert_eq!(custom.len(), count);
            assert_eq!(
                custom
                    .iter()
                    .filter(|port| port.role == PortRole::Wan)
                    .count(),
                1
            );
            assert_eq!(
                custom
                    .iter()
                    .find(|port| port.role == PortRole::Wan)
                    .expect("selected WAN")
                    .kernel_name,
                chosen_wan
            );
        }
    }

    #[test]
    fn role_plans_do_not_introduce_a_product_port_count_limit() {
        for count in [1, 2, 3, 10, 32, 100] {
            let detected = detected_ports(count);
            let default = default_role_plan(&detected).expect("default role plan");
            assert_eq!(default.len(), count);

            let selections = default
                .iter()
                .enumerate()
                .map(|(index, port)| RoleSelection {
                    stable_hardware_id: port.stable_hardware_id.clone(),
                    role: if index % 3 == 0 {
                        PortRole::Wan
                    } else {
                        PortRole::Lan
                    },
                })
                .collect::<Vec<_>>();
            let custom = validate_user_role_plan(&detected, &selections)
                .expect("arbitrary-size custom role plan");

            assert_eq!(custom.len(), count);
            assert_eq!(
                custom
                    .iter()
                    .filter(|port| port.role == PortRole::Wan)
                    .count(),
                count.div_ceil(3)
            );
            assert_eq!(custom[0].kernel_name, "eth0");
            assert_eq!(custom[count - 1].kernel_name, format!("eth{}", count - 1));
        }
    }

    #[test]
    fn fallback_wan_uses_stable_hardware_order_when_eth0_is_absent() {
        let detected = vec![
            DetectedPhysicalPort::new("enp5s0", "pci:0000:05:00.0"),
            DetectedPhysicalPort::new("enp2s0", "pci:0000:02:00.0"),
        ];

        let plan = default_role_plan(&detected).expect("fallback role plan");
        let wan = plan
            .iter()
            .find(|port| port.role == PortRole::Wan)
            .expect("fallback WAN");

        assert_eq!(wan.kernel_name, "enp2s0");
    }

    #[test]
    fn product_plan_requires_every_port_and_at_least_one_wan() {
        let detected = detected_ports(2);
        let missing = vec![RoleSelection {
            stable_hardware_id: detected[0].stable_hardware_id.clone(),
            role: PortRole::Wan,
        }];
        assert!(matches!(
            validate_user_role_plan(&detected, &missing),
            Err(PortPlanError::MissingRoleSelection(_))
        ));

        let no_wan: Vec<_> = detected
            .iter()
            .map(|port| RoleSelection {
                stable_hardware_id: port.stable_hardware_id.clone(),
                role: PortRole::Lan,
            })
            .collect();
        assert_eq!(
            validate_user_role_plan(&detected, &no_wan),
            Err(PortPlanError::NoWanSelected)
        );

        let multiple_wan: Vec<_> = detected
            .iter()
            .map(|port| RoleSelection {
                stable_hardware_id: port.stable_hardware_id.clone(),
                role: PortRole::Wan,
            })
            .collect();
        let product_plan = validate_user_role_plan(&detected, &multiple_wan)
            .expect("the product role model supports multiple WAN ports");
        assert_eq!(
            product_plan
                .iter()
                .filter(|port| port.role == PortRole::Wan)
                .count(),
            2
        );
        assert_eq!(
            validate_single_wan_execution_plan(&detected, &multiple_wan),
            Err(PortPlanError::MultipleWanSelected)
        );
    }

    #[test]
    fn stable_hardware_identity_contains_all_policy_fields() {
        assert_eq!(
            stable_hardware_id(
                "/devices/pci0000:00/0000:02:00.0",
                "0000:02:00.0",
                "0x8086",
                "0x15f3"
            ),
            "/devices/pci0000:00/0000:02:00.0|0000:02:00.0|0x8086|0x15f3"
        );
    }
}
