use elysiumd::contract::PortRole;
use elysiumd::network_ports::{DetectedPhysicalPort, RoleSelection, validate_user_role_plan};
use elysiumd::openwrt_multi_uplink_candidate::{
    OpenWrtMultiUplinkCandidateRenderer, UplinkConnection, UplinkConnectionProfile,
};
use elysiumd::openwrt_multi_uplink_plan::{
    HealthCheckProfile, MultiUplinkPolicy, OpenWrtMultiUplinkPlan, WeightedUplink,
};
use elysiumd::provider::RuntimeSource;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;

const OUTPUT_ROOT: &str = "/tmp/elysium-multi-uplink-candidate";

#[derive(Clone, Copy)]
enum ProbeMode {
    Failover,
    Balanced,
    Traffic,
    ConnectionRecovery,
    ThreeWan,
}

impl ProbeMode {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "failover" => Ok(Self::Failover),
            "balanced" => Ok(Self::Balanced),
            "traffic" => Ok(Self::Traffic),
            "connection-recovery" => Ok(Self::ConnectionRecovery),
            "three-wan" => Ok(Self::ThreeWan),
            _ => Err(usage()),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Failover => "failover",
            Self::Balanced => "balanced",
            Self::Traffic => "traffic",
            Self::ConnectionRecovery => "connection-recovery",
            Self::ThreeWan => "three-wan",
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CandidateFile {
    path: String,
    bytes: usize,
    sha256: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProbeOutput {
    schema_version: u8,
    test_only: bool,
    mode: &'static str,
    existing_wan_kernel: String,
    existing_wan_interface: &'static str,
    additional_wan_kernel: String,
    additional_wan_interface: String,
    third_wan_kernel: Option<String>,
    third_wan_interface: Option<String>,
    policy: String,
    health_targets: Vec<Ipv4Addr>,
    required_successes: u8,
    files: Vec<CandidateFile>,
}

fn main() {
    if let Err(message) = run() {
        eprintln!("OpenWrt multi-uplink candidate probe failed: {message}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let mut arguments = std::env::args().skip(1);
    let mode = ProbeMode::parse(&arguments.next().ok_or_else(usage)?)?;
    let existing_wan_kernel = arguments.next().ok_or_else(usage)?;
    let additional_wan_kernel = arguments.next().ok_or_else(usage)?;
    let third_wan_kernel = if matches!(mode, ProbeMode::ThreeWan) {
        Some(arguments.next().ok_or_else(usage)?)
    } else {
        None
    };
    let first_health_target = arguments.next();
    let health = if matches!(mode, ProbeMode::ThreeWan) && first_health_target.is_none() {
        HealthCheckProfile {
            targets: vec![
                Ipv4Addr::new(10, 70, 1, 2),
                Ipv4Addr::new(10, 70, 2, 2),
                Ipv4Addr::new(10, 70, 3, 2),
            ],
            required_successes: 1,
        }
    } else if let Some(first) = first_health_target {
        let second = arguments.next().ok_or_else(usage)?;
        let required = arguments.next().ok_or_else(usage)?;
        if arguments.next().is_some() {
            return Err(usage());
        }
        HealthCheckProfile {
            targets: vec![
                first
                    .parse::<Ipv4Addr>()
                    .map_err(|_| "invalid first health target".to_owned())?,
                second
                    .parse::<Ipv4Addr>()
                    .map_err(|_| "invalid second health target".to_owned())?,
            ],
            required_successes: required
                .parse::<u8>()
                .map_err(|_| "invalid health reliability".to_owned())?,
        }
    } else {
        HealthCheckProfile {
            targets: [
                Ipv4Addr::new(1, 0, 0, 1),
                Ipv4Addr::new(1, 1, 1, 1),
                Ipv4Addr::new(208, 67, 222, 222),
                Ipv4Addr::new(208, 67, 220, 220),
            ]
            .to_vec(),
            required_successes: 2,
        }
    };
    if existing_wan_kernel == additional_wan_kernel {
        return Err(usage());
    }
    if third_wan_kernel
        .as_ref()
        .is_some_and(|third| third == &existing_wan_kernel || third == &additional_wan_kernel)
    {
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
    let existing = detected
        .iter()
        .find(|port| port.kernel_name == existing_wan_kernel)
        .ok_or_else(|| format!("existing WAN '{existing_wan_kernel}' was not detected"))?;
    let additional = detected
        .iter()
        .find(|port| port.kernel_name == additional_wan_kernel)
        .ok_or_else(|| format!("additional WAN '{additional_wan_kernel}' was not detected"))?;
    let third = third_wan_kernel
        .as_ref()
        .map(|kernel| {
            detected
                .iter()
                .find(|port| port.kernel_name == *kernel)
                .ok_or_else(|| format!("third WAN '{kernel}' was not detected"))
        })
        .transpose()?;

    let selections = detected
        .iter()
        .map(|port| RoleSelection {
            stable_hardware_id: port.stable_hardware_id.clone(),
            role: if port.kernel_name == existing_wan_kernel
                || port.kernel_name == additional_wan_kernel
                || third_wan_kernel
                    .as_ref()
                    .is_some_and(|kernel| port.kernel_name == *kernel)
            {
                PortRole::Wan
            } else {
                PortRole::Lan
            },
        })
        .collect::<Vec<_>>();
    let roles = validate_user_role_plan(&detected, &selections)
        .map_err(|error| format!("invalid test role plan: {error}"))?;
    let output_health_targets = health.targets.clone();
    let output_required_successes = health.required_successes;
    let policy = match mode {
        ProbeMode::Failover | ProbeMode::ConnectionRecovery => MultiUplinkPolicy::Failover {
            ordered_stable_hardware_ids: vec![
                existing.stable_hardware_id.clone(),
                additional.stable_hardware_id.clone(),
            ],
        },
        ProbeMode::Balanced | ProbeMode::Traffic => MultiUplinkPolicy::LoadBalance {
            uplinks: vec![
                WeightedUplink {
                    stable_hardware_id: existing.stable_hardware_id.clone(),
                    weight: 3,
                },
                WeightedUplink {
                    stable_hardware_id: additional.stable_hardware_id.clone(),
                    weight: 1,
                },
            ],
        },
        ProbeMode::ThreeWan => MultiUplinkPolicy::LoadBalance {
            uplinks: vec![
                WeightedUplink {
                    stable_hardware_id: existing.stable_hardware_id.clone(),
                    weight: 5,
                },
                WeightedUplink {
                    stable_hardware_id: additional.stable_hardware_id.clone(),
                    weight: 3,
                },
                WeightedUplink {
                    stable_hardware_id: third
                        .expect("third WAN resolved")
                        .stable_hardware_id
                        .clone(),
                    weight: 2,
                },
            ],
        },
    };
    let plan = OpenWrtMultiUplinkPlan::from_roles(&roles, &policy, health)
        .map_err(|error| format!("cannot build multi-uplink plan: {error}"))?;
    let additional_connection = match mode {
        ProbeMode::Traffic | ProbeMode::ConnectionRecovery => UplinkConnection::StaticIpv4 {
            address: Ipv4Addr::new(10, 70, 2, 1),
            netmask: Ipv4Addr::new(255, 255, 255, 0),
            gateway: Ipv4Addr::new(10, 70, 2, 2),
            dns_servers: vec![Ipv4Addr::new(10, 70, 2, 2)],
        },
        ProbeMode::Failover | ProbeMode::Balanced => UplinkConnection::Dhcp,
        ProbeMode::ThreeWan => UplinkConnection::Dhcp,
    };
    let mut profiles = vec![
        UplinkConnectionProfile {
            stable_hardware_id: existing.stable_hardware_id.clone(),
            connection: UplinkConnection::ExistingInterface {
                interface_name: "wan".to_owned(),
            },
        },
        UplinkConnectionProfile {
            stable_hardware_id: additional.stable_hardware_id.clone(),
            connection: additional_connection,
        },
    ];
    if let Some(third) = third {
        profiles.push(UplinkConnectionProfile {
            stable_hardware_id: third.stable_hardware_id.clone(),
            connection: UplinkConnection::Dhcp,
        });
    }
    let candidate = OpenWrtMultiUplinkCandidateRenderer::production()
        .render(&plan, &profiles)
        .map_err(|error| error.to_string())?;
    let additional_interface = plan
        .lines
        .iter()
        .find(|line| line.stable_hardware_id == additional.stable_hardware_id)
        .expect("additional WAN is included in the validated plan")
        .network_interface
        .clone();
    let third_interface = third.map(|third| {
        plan.lines
            .iter()
            .find(|line| line.stable_hardware_id == third.stable_hardware_id)
            .expect("third WAN is included in the validated plan")
            .network_interface
            .clone()
    });

    let output_directory = format!("{OUTPUT_ROOT}-{}", mode.as_str());
    fs::create_dir(&output_directory)
        .map_err(|error| format!("cannot create candidate output directory: {error}"))?;
    set_mode(Path::new(&output_directory), 0o700)?;
    let files = [
        ("network", candidate.network),
        ("firewall", candidate.firewall),
        ("mwan3", candidate.mwan3),
    ]
    .into_iter()
    .map(|(name, bytes)| write_candidate(&output_directory, name, &bytes))
    .collect::<Result<Vec<_>, _>>()?;

    serde_json::to_writer(
        std::io::stdout(),
        &ProbeOutput {
            schema_version: 1,
            test_only: true,
            mode: mode.as_str(),
            existing_wan_kernel,
            existing_wan_interface: "wan",
            additional_wan_kernel,
            additional_wan_interface: additional_interface,
            third_wan_kernel,
            third_wan_interface: third_interface,
            policy: plan.policy_name,
            health_targets: output_health_targets,
            required_successes: output_required_successes,
            files,
        },
    )
    .map_err(|error| format!("cannot serialize probe result: {error}"))?;
    println!();
    Ok(())
}

fn write_candidate(directory: &str, name: &str, bytes: &[u8]) -> Result<CandidateFile, String> {
    let path = Path::new(directory).join(name);
    fs::write(&path, bytes).map_err(|error| format!("cannot write {name} candidate: {error}"))?;
    set_mode(&path, 0o600)?;
    Ok(CandidateFile {
        path: path.to_string_lossy().into_owned(),
        bytes: bytes.len(),
        sha256: format!("{:x}", Sha256::digest(bytes)),
    })
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|error| {
        format!(
            "cannot set private permissions on {}: {error}",
            path.display()
        )
    })
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<(), String> {
    Ok(())
}

fn usage() -> String {
    "usage: openwrt-multi-uplink-candidate-probe <failover|balanced|traffic|connection-recovery> <existing-wan-kernel> <additional-wan-kernel> [health-target-one health-target-two required-successes] | three-wan <existing-wan-kernel> <second-wan-kernel> <third-wan-kernel>".to_owned()
}
