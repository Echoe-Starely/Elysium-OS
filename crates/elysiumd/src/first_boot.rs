//! Fixed fresh-image network defaults, using the existing hardware role selection.
use crate::{
    contract::{NetworkPortInventory, PortRole},
    network_ports::{DetectedPhysicalPort, RoleSelection},
    network_role_store::NetworkRoleStore,
    provider::RuntimeSource,
};
use std::io;

pub fn network() -> io::Result<String> {
    #[cfg(target_os = "linux")]
    if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::other("first boot requires root"));
    }
    if std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return Err(io::Error::other("first boot requires live hardware"));
    }
    let inventory = RuntimeSource::Openwrt
        .network_port_inventory()
        .map_err(|e| io::Error::other(e.message().to_owned()))?;
    let batch = batch(&inventory)?;
    if inventory.role_state_revision.is_none() {
        let detected: Vec<_> = inventory
            .ports
            .iter()
            .map(|p| DetectedPhysicalPort::new(&p.kernel_name, &p.hardware_id))
            .collect();
        let roles: Vec<_> = inventory
            .ports
            .iter()
            .map(|p| RoleSelection {
                stable_hardware_id: p.hardware_id.clone(),
                role: p.current_role,
            })
            .collect();
        NetworkRoleStore::new("/etc/elysium/network-role-state.d")
            .save(&detected, &roles)
            .map_err(io::Error::other)?;
    }
    Ok(batch)
}

fn batch(inventory: &NetworkPortInventory) -> io::Result<String> {
    let mut wan = None;
    let mut lan = Vec::new();
    for port in &inventory.ports {
        let name = &port.kernel_name;
        if name.is_empty()
            || name.len() > 15
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            return Err(io::Error::other("unsupported first boot interface name"));
        }
        match port.current_role {
            PortRole::Wan => {
                if wan.replace(name).is_some() {
                    return Err(io::Error::other("fresh image requires one WAN"));
                }
            }
            PortRole::Lan => lan.push(name),
            PortRole::Unassigned => (),
        }
    }
    let wan = wan.ok_or_else(|| io::Error::other("fresh image found no WAN"))?;
    let mut value = String::from(
        "delete network.lan\ndelete network.wan\ndelete network.wan6\ndelete network.lan_device\n",
    );
    value.push_str("set network.lan_device=device\nset network.lan_device.name='br-lan'\nset network.lan_device.type='bridge'\n");
    for name in lan {
        value.push_str(&format!("add_list network.lan_device.ports='{name}'\n"));
    }
    value.push_str("set network.lan=interface\nset network.lan.device='br-lan'\nset network.lan.proto='static'\nset network.lan.ipaddr='10.0.11.11'\nset network.lan.netmask='255.255.255.0'\nset network.lan.ip6assign='60'\n");
    value.push_str(&format!("set network.wan=interface\nset network.wan.device='{wan}'\nset network.wan.proto='dhcp'\nset network.wan6=interface\nset network.wan6.device='{wan}'\nset network.wan6.proto='dhcpv6'\ncommit network\n"));
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fresh_batch_uses_selected_roles_and_refuses_unsafe_device_names() {
        let mut inventory = RuntimeSource::Mock.network_port_inventory().unwrap();
        let command = batch(&inventory).unwrap();
        let wan = inventory
            .ports
            .iter()
            .find(|p| p.current_role == PortRole::Wan)
            .unwrap();
        assert!(command.contains(&format!("network.wan.device='{}'", wan.kernel_name)));
        assert!(command.contains("network.lan.ipaddr='10.0.11.11'"));
        inventory.ports[0].kernel_name = "eth0';reboot".into();
        assert!(batch(&inventory).is_err());
    }
}
