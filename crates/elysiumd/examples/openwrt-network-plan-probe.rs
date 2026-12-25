use elysiumd::contract::PortRole;
use elysiumd::network_ports::{DetectedPhysicalPort, RoleSelection, validate_user_role_plan};
use elysiumd::openwrt_network_plan::OpenWrtNetworkRolePlan;
use elysiumd::provider::RuntimeSource;
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProbeOutput {
    schema_version: u8,
    selected_wan: String,
    lan_ports: Vec<String>,
    unassigned_ports: Vec<String>,
    uci_batch: String,
}

fn main() {
    if let Err(message) = run() {
        eprintln!("OpenWrt network plan probe failed: {message}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let mut arguments = std::env::args().skip(1);
    let lan_bridge_section = arguments.next().ok_or_else(usage)?;
    let selected_wan = arguments.next().ok_or_else(usage)?;
    if arguments.next().is_some() {
        return Err(usage());
    }

    let inventory = RuntimeSource::Openwrt
        .network_port_inventory()
        .map_err(|error| error.message().to_owned())?;
    let detected = inventory
        .ports
        .into_iter()
        .map(|port| DetectedPhysicalPort::new(port.kernel_name, port.hardware_id))
        .collect::<Vec<_>>();
    if !detected.iter().any(|port| port.kernel_name == selected_wan) {
        return Err(format!("selected WAN '{selected_wan}' was not detected"));
    }
    let selections = detected
        .iter()
        .map(|port| RoleSelection {
            stable_hardware_id: port.stable_hardware_id.clone(),
            role: if port.kernel_name == selected_wan {
                PortRole::Wan
            } else {
                PortRole::Lan
            },
        })
        .collect::<Vec<_>>();
    let roles =
        validate_user_role_plan(&detected, &selections).map_err(|error| error.to_string())?;
    let plan = OpenWrtNetworkRolePlan::from_roles(&roles).map_err(|error| error.to_string())?;
    let uci_batch = plan
        .render_uci_batch(&lan_bridge_section)
        .map_err(|error| error.to_string())?;
    let output = ProbeOutput {
        schema_version: 1,
        selected_wan: plan.wan_port,
        lan_ports: plan.lan_ports,
        unassigned_ports: plan.unassigned_ports,
        uci_batch,
    };
    serde_json::to_writer(std::io::stdout(), &output)
        .map_err(|error| format!("cannot serialize probe result: {error}"))?;
    println!();
    Ok(())
}

fn usage() -> String {
    "usage: openwrt-network-plan-probe <lan-bridge-section> <wan-kernel-name>".to_owned()
}
