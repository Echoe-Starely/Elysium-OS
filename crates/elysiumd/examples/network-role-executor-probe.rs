use elysiumd::network_role_executor::{
    ApplyNetworkRoleCandidate, NetworkRoleExecutor, OpenWrtNetworkSystemAdapter,
};
use elysiumd::network_role_supervisor::{
    SystemNetworkRoleSupervisorRuntime, supervise_network_role_transaction,
};
use elysiumd::network_role_transaction::NetworkRoleTransaction;
use serde::Serialize;
use std::fs;
use std::path::PathBuf;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProbeOutput {
    schema_version: u8,
    action: String,
    transaction_id: String,
    state: String,
    previous_config_sha256: String,
    candidate_config_sha256: String,
    confirmation_deadline_epoch_seconds: Option<u64>,
}

fn main() {
    if let Err(message) = run() {
        eprintln!("network role executor probe failed: {message}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let mut arguments = std::env::args().skip(1);
    let action = arguments.next().ok_or_else(usage)?;
    let state_root = PathBuf::from(arguments.next().ok_or_else(usage)?);
    let mut executor = NetworkRoleExecutor::new(
        state_root.join("journal"),
        state_root.join("snapshots"),
        OpenWrtNetworkSystemAdapter::production(),
    );
    let transaction = match action.as_str() {
        "apply" => {
            let candidate_path = PathBuf::from(arguments.next().ok_or_else(usage)?);
            let transaction_id = arguments.next().ok_or_else(usage)?;
            let confirmation_window_seconds = parse_u64(arguments.next(), "confirmation window")?;
            let now_epoch_seconds = parse_u64(arguments.next(), "current epoch seconds")?;
            ensure_no_more(arguments)?;
            let candidate_config = fs::read(&candidate_path).map_err(|error| {
                format!(
                    "cannot read candidate {}: {error}",
                    candidate_path.display()
                )
            })?;
            executor
                .apply_candidate(ApplyNetworkRoleCandidate {
                    transaction_id: &transaction_id,
                    candidate_config: &candidate_config,
                    confirmation_window_seconds,
                    now_epoch_seconds,
                })
                .map_err(|error| error.to_string())?
        }
        "confirm" => {
            let now_epoch_seconds = parse_u64(arguments.next(), "current epoch seconds")?;
            ensure_no_more(arguments)?;
            executor
                .confirm(now_epoch_seconds)
                .map_err(|error| error.to_string())?
        }
        "evaluate" => {
            let now_epoch_seconds = parse_u64(arguments.next(), "current epoch seconds")?;
            ensure_no_more(arguments)?;
            executor
                .evaluate_deadline(now_epoch_seconds)
                .map_err(|error| error.to_string())?
        }
        "supervise" => {
            let expected_transaction_id = arguments.next().ok_or_else(usage)?;
            ensure_no_more(arguments)?;
            supervise_network_role_transaction(
                &mut executor,
                &expected_transaction_id,
                &mut SystemNetworkRoleSupervisorRuntime,
            )
            .map_err(|error| error.to_string())?
        }
        "status" => {
            ensure_no_more(arguments)?;
            executor.load_current().map_err(|error| error.to_string())?
        }
        _ => return Err(usage()),
    };
    write_output(&action, transaction)
}

fn parse_u64(value: Option<String>, label: &str) -> Result<u64, String> {
    value
        .ok_or_else(usage)?
        .parse()
        .map_err(|_| format!("{label} must be an unsigned integer"))
}

fn ensure_no_more(mut arguments: impl Iterator<Item = String>) -> Result<(), String> {
    if arguments.next().is_some() {
        Err(usage())
    } else {
        Ok(())
    }
}

fn write_output(action: &str, transaction: NetworkRoleTransaction) -> Result<(), String> {
    let output = ProbeOutput {
        schema_version: 1,
        action: action.to_owned(),
        transaction_id: transaction.transaction_id,
        state: format!("{:?}", transaction.state),
        previous_config_sha256: transaction.previous_config_sha256,
        candidate_config_sha256: transaction.candidate_config_sha256,
        confirmation_deadline_epoch_seconds: transaction.confirmation_deadline_epoch_seconds,
    };
    serde_json::to_writer(std::io::stdout(), &output)
        .map_err(|error| format!("cannot serialize probe output: {error}"))?;
    println!();
    Ok(())
}

fn usage() -> String {
    concat!(
        "usage: network-role-executor-probe apply <state-root> <candidate-path> ",
        "<transaction-id> <confirmation-window-seconds> <now-epoch-seconds> | ",
        "confirm <state-root> <now-epoch-seconds> | ",
        "evaluate <state-root> <now-epoch-seconds> | ",
        "supervise <state-root> <expected-transaction-id> | status <state-root>"
    )
    .to_owned()
}
