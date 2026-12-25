use crate::contract::PortRole;
use crate::network_ports::PlannedPortRole;
use std::collections::HashSet;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenWrtNetworkRolePlan {
    pub wan_port: String,
    pub lan_ports: Vec<String>,
    pub unassigned_ports: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenWrtNetworkMutation {
    ClearLanBridgePorts,
    AddLanBridgePort(String),
    SetWanDevice(String),
    SetWan6Device(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenWrtNetworkPlanError {
    NoPorts,
    UnsafeKernelName(String),
    DuplicateKernelName(String),
    NoWan,
    MultipleWan,
    UnsafeUciSectionReference(String),
}

impl fmt::Display for OpenWrtNetworkPlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPorts => formatter.write_str("network role plan contains no physical ports"),
            Self::UnsafeKernelName(name) => {
                write!(formatter, "kernel interface name '{name}' is unsafe")
            }
            Self::DuplicateKernelName(name) => {
                write!(formatter, "kernel interface name '{name}' is duplicated")
            }
            Self::NoWan => formatter.write_str("network role plan contains no WAN port"),
            Self::MultipleWan => {
                formatter.write_str("network role plan contains multiple WAN ports")
            }
            Self::UnsafeUciSectionReference(section) => {
                write!(formatter, "UCI section reference '{section}' is unsafe")
            }
        }
    }
}

impl std::error::Error for OpenWrtNetworkPlanError {}

impl OpenWrtNetworkRolePlan {
    pub fn from_roles(roles: &[PlannedPortRole]) -> Result<Self, OpenWrtNetworkPlanError> {
        if roles.is_empty() {
            return Err(OpenWrtNetworkPlanError::NoPorts);
        }
        let mut names = HashSet::new();
        let mut wan_ports = Vec::new();
        let mut lan_ports = Vec::new();
        let mut unassigned_ports = Vec::new();
        for role in roles {
            if !is_safe_kernel_name(&role.kernel_name) {
                return Err(OpenWrtNetworkPlanError::UnsafeKernelName(
                    role.kernel_name.clone(),
                ));
            }
            if !names.insert(role.kernel_name.as_str()) {
                return Err(OpenWrtNetworkPlanError::DuplicateKernelName(
                    role.kernel_name.clone(),
                ));
            }
            match role.role {
                PortRole::Wan => wan_ports.push(role.kernel_name.clone()),
                PortRole::Lan => lan_ports.push(role.kernel_name.clone()),
                PortRole::Unassigned => unassigned_ports.push(role.kernel_name.clone()),
            }
        }
        let wan_port = match wan_ports.len() {
            0 => return Err(OpenWrtNetworkPlanError::NoWan),
            1 => wan_ports.pop().expect("one WAN port"),
            _ => return Err(OpenWrtNetworkPlanError::MultipleWan),
        };
        Ok(Self {
            wan_port,
            lan_ports,
            unassigned_ports,
        })
    }

    pub fn mutations(&self) -> Vec<OpenWrtNetworkMutation> {
        let mut mutations = Vec::with_capacity(self.lan_ports.len() + 3);
        mutations.push(OpenWrtNetworkMutation::ClearLanBridgePorts);
        mutations.extend(
            self.lan_ports
                .iter()
                .cloned()
                .map(OpenWrtNetworkMutation::AddLanBridgePort),
        );
        mutations.push(OpenWrtNetworkMutation::SetWanDevice(self.wan_port.clone()));
        mutations.push(OpenWrtNetworkMutation::SetWan6Device(self.wan_port.clone()));
        mutations
    }

    pub fn render_uci_batch(
        &self,
        lan_bridge_section: &str,
    ) -> Result<String, OpenWrtNetworkPlanError> {
        let mut batch = self.render_port_changes(lan_bridge_section)?;
        batch.push_str(&format!(
            "set network.wan6.device='{}'\ncommit network\n",
            self.wan_port
        ));
        Ok(batch)
    }

    pub(crate) fn render_port_changes(
        &self,
        lan_bridge_section: &str,
    ) -> Result<String, OpenWrtNetworkPlanError> {
        if !is_safe_uci_section_reference(lan_bridge_section) {
            return Err(OpenWrtNetworkPlanError::UnsafeUciSectionReference(
                lan_bridge_section.to_owned(),
            ));
        }
        let mut lines = Vec::with_capacity(self.lan_ports.len() + 4);
        lines.push(format!("delete network.{lan_bridge_section}.ports"));
        lines.extend(
            self.lan_ports
                .iter()
                .map(|port| format!("add_list network.{lan_bridge_section}.ports='{port}'")),
        );
        lines.push(format!("set network.wan.device='{}'", self.wan_port));
        Ok(format!("{}\n", lines.join("\n")))
    }
}

fn is_safe_kernel_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'))
}

fn is_safe_uci_section_reference(section: &str) -> bool {
    if !section.is_empty()
        && section
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return true;
    }
    let Some(index) = section
        .strip_prefix("@device[")
        .and_then(|value| value.strip_suffix(']'))
    else {
        return false;
    };
    !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn role(kernel_name: &str, role: PortRole) -> PlannedPortRole {
        PlannedPortRole {
            kernel_name: kernel_name.to_owned(),
            stable_hardware_id: format!("hardware:{kernel_name}"),
            role,
        }
    }

    #[test]
    fn every_count_from_one_through_ten_maps_only_role_membership() {
        for count in 1..=10 {
            let roles = (0..count)
                .map(|index| {
                    role(
                        &format!("eth{index}"),
                        if index == count - 1 {
                            PortRole::Wan
                        } else {
                            PortRole::Lan
                        },
                    )
                })
                .collect::<Vec<_>>();
            let plan = OpenWrtNetworkRolePlan::from_roles(&roles).expect("role plan");

            assert_eq!(plan.wan_port, format!("eth{}", count - 1));
            assert_eq!(plan.lan_ports.len(), count - 1);
            assert!(plan.unassigned_ports.is_empty());
            assert_eq!(
                plan.mutations()
                    .iter()
                    .filter(|mutation| matches!(
                        mutation,
                        OpenWrtNetworkMutation::SetWanDevice(_)
                            | OpenWrtNetworkMutation::SetWan6Device(_)
                    ))
                    .count(),
                2
            );
        }
    }

    #[test]
    fn unassigned_ports_are_removed_from_both_lan_and_wan() {
        let plan = OpenWrtNetworkRolePlan::from_roles(&[
            role("eth0", PortRole::Wan),
            role("eth1", PortRole::Lan),
            role("eth2", PortRole::Unassigned),
        ])
        .expect("role plan");

        assert_eq!(plan.lan_ports, ["eth1"]);
        assert_eq!(plan.unassigned_ports, ["eth2"]);
        assert!(
            !plan
                .render_uci_batch("@device[0]")
                .expect("batch")
                .contains("eth2")
        );
    }

    #[test]
    fn rendering_changes_only_bridge_membership_and_wan_devices() {
        let plan = OpenWrtNetworkRolePlan::from_roles(&[
            role("eth0", PortRole::Lan),
            role("eth1", PortRole::Wan),
        ])
        .expect("role plan");

        assert_eq!(
            plan.render_uci_batch("@device[0]").expect("batch"),
            "delete network.@device[0].ports\nadd_list network.@device[0].ports='eth0'\nset network.wan.device='eth1'\nset network.wan6.device='eth1'\ncommit network\n"
        );
    }

    #[test]
    fn invalid_or_ambiguous_input_fails_closed() {
        assert_eq!(
            OpenWrtNetworkRolePlan::from_roles(&[]),
            Err(OpenWrtNetworkPlanError::NoPorts)
        );
        assert!(matches!(
            OpenWrtNetworkRolePlan::from_roles(&[
                role("eth0", PortRole::Wan),
                role("eth0", PortRole::Lan)
            ]),
            Err(OpenWrtNetworkPlanError::DuplicateKernelName(_))
        ));
        assert_eq!(
            OpenWrtNetworkRolePlan::from_roles(&[
                role("eth0", PortRole::Wan),
                role("eth1", PortRole::Wan)
            ]),
            Err(OpenWrtNetworkPlanError::MultipleWan)
        );
        assert!(matches!(
            OpenWrtNetworkRolePlan::from_roles(&[role("eth0;reboot", PortRole::Wan)]),
            Err(OpenWrtNetworkPlanError::UnsafeKernelName(_))
        ));
    }

    #[test]
    fn unsafe_uci_section_reference_is_rejected() {
        let plan =
            OpenWrtNetworkRolePlan::from_roles(&[role("eth0", PortRole::Wan)]).expect("role plan");
        assert!(matches!(
            plan.render_uci_batch("@device[0];reboot"),
            Err(OpenWrtNetworkPlanError::UnsafeUciSectionReference(_))
        ));
        assert!(plan.render_uci_batch("lan_bridge").is_ok());
    }
}
