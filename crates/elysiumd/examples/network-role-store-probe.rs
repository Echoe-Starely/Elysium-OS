use elysiumd::contract::PortRole;
use elysiumd::network_ports::{DetectedPhysicalPort, RoleSelection};
use elysiumd::network_role_store::{NetworkRoleStore, StoredRolePlan};
use elysiumd::provider::RuntimeSource;
use serde::Serialize;
use std::path::PathBuf;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProbeOutput {
    schema_version: u8,
    action: String,
    revision: u64,
    roles: Vec<ProbeRole>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProbeRole {
    kernel_name: String,
    stable_hardware_id: String,
    role: PortRole,
}

fn main() {
    if let Err(message) = run() {
        eprintln!("network role store probe failed: {message}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let mut arguments = std::env::args().skip(1);
    let action = arguments.next().ok_or_else(usage)?;
    let directory = PathBuf::from(arguments.next().ok_or_else(usage)?);
    let selected_wan = arguments.next();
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
    let store = NetworkRoleStore::new(directory);
    let stored = match action.as_str() {
        "save" => {
            let selected_wan = selected_wan.ok_or_else(usage)?;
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
            if !detected.iter().any(|port| port.kernel_name == selected_wan) {
                return Err(format!("selected WAN '{selected_wan}' was not detected"));
            }
            store
                .save(&detected, &selections)
                .map_err(|error| error.to_string())?
        }
        "load" => {
            if selected_wan.is_some() {
                return Err(usage());
            }
            store
                .load(&detected)
                .map_err(|error| error.to_string())?
                .ok_or_else(|| "no completed role state generation exists".to_owned())?
        }
        _ => return Err(usage()),
    };
    write_output(&action, stored)
}

fn write_output(action: &str, stored: StoredRolePlan) -> Result<(), String> {
    let output = ProbeOutput {
        schema_version: 1,
        action: action.to_owned(),
        revision: stored.revision,
        roles: stored
            .roles
            .into_iter()
            .map(|role| ProbeRole {
                kernel_name: role.kernel_name,
                stable_hardware_id: role.stable_hardware_id,
                role: role.role,
            })
            .collect(),
    };
    serde_json::to_writer(std::io::stdout(), &output)
        .map_err(|error| format!("cannot serialize probe result: {error}"))?;
    println!();
    Ok(())
}

fn usage() -> String {
    "usage: network-role-store-probe save <state-directory> <wan-kernel-name> | load <state-directory>".to_owned()
}
