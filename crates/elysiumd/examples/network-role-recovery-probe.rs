use elysiumd::network_config_snapshot_store::{NetworkConfigSnapshotStore, sha256};
use elysiumd::network_role_recovery::{
    AtomicNetworkConfigFile, NetworkConfigTarget, NetworkRoleRecoveryOutcome,
    recover_incomplete_network_role_transaction,
};
use elysiumd::network_role_transaction::{
    NetworkRoleTransaction, NetworkRoleTransactionAction, NetworkRoleTransactionState,
};
use elysiumd::network_role_transaction_store::NetworkRoleTransactionStore;
use serde::Serialize;
use std::fs;
use std::path::PathBuf;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProbeOutput {
    schema_version: u8,
    action: String,
    transaction_id: Option<String>,
    state: Option<String>,
    previous_config_sha256: Option<String>,
    candidate_config_sha256: Option<String>,
}

fn main() {
    if let Err(message) = run() {
        eprintln!("network role recovery probe failed: {message}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let mut arguments = std::env::args().skip(1);
    let action = arguments.next().ok_or_else(usage)?;
    let state_root = PathBuf::from(arguments.next().ok_or_else(usage)?);
    let journal = NetworkRoleTransactionStore::new(state_root.join("journal"));
    let snapshots = NetworkConfigSnapshotStore::new(state_root.join("snapshots"));

    match action.as_str() {
        "prepare" => {
            let config_path = PathBuf::from(arguments.next().ok_or_else(usage)?);
            let candidate_sha256 = arguments.next().ok_or_else(usage)?;
            let transaction_id = arguments.next().ok_or_else(usage)?;
            let confirmation_window_seconds = parse_u64(arguments.next(), "confirmation window")?;
            ensure_no_more(arguments)?;
            let previous = fs::read(&config_path)
                .map_err(|error| format!("cannot read {}: {error}", config_path.display()))?;
            let previous_sha256 = sha256(&previous);
            snapshots
                .preserve_previous(&previous, &previous_sha256)
                .map_err(|error| error.to_string())?;
            let transaction = NetworkRoleTransaction::prepare(
                transaction_id,
                previous_sha256,
                candidate_sha256,
                confirmation_window_seconds,
            )
            .map_err(|error| error.to_string())?;
            journal
                .start(&transaction)
                .map_err(|error| error.to_string())?;
            write_transaction("prepare", Some(transaction))
        }
        "mark-applied" => {
            let now = parse_u64(arguments.next(), "current epoch seconds")?;
            ensure_no_more(arguments)?;
            let mut transaction = load_transaction(&journal)?;
            transaction
                .mark_candidate_applied(now)
                .map_err(|error| error.to_string())?;
            journal
                .record_transition(&transaction)
                .map_err(|error| error.to_string())?;
            write_transaction("mark-applied", Some(transaction))
        }
        "confirm" => {
            let now = parse_u64(arguments.next(), "current epoch seconds")?;
            ensure_no_more(arguments)?;
            let mut transaction = load_transaction(&journal)?;
            transaction
                .confirm(now)
                .map_err(|error| error.to_string())?;
            journal
                .record_transition(&transaction)
                .map_err(|error| error.to_string())?;
            write_transaction("confirm", Some(transaction))
        }
        "require-rollback" => {
            ensure_no_more(arguments)?;
            let mut transaction = load_transaction(&journal)?;
            if transaction.recover_after_restart() != NetworkRoleTransactionAction::RestorePrevious
            {
                return Err("transaction does not require recovery".to_owned());
            }
            journal
                .record_transition(&transaction)
                .map_err(|error| error.to_string())?;
            write_transaction("require-rollback", Some(transaction))
        }
        "restore-file-only" => {
            let config_path = PathBuf::from(arguments.next().ok_or_else(usage)?);
            ensure_no_more(arguments)?;
            let transaction = load_transaction(&journal)?;
            if transaction.state != NetworkRoleTransactionState::RollbackRequired {
                return Err("restore-file-only requires a rollbackRequired transaction".to_owned());
            }
            let previous = snapshots
                .load_verified(&transaction.previous_config_sha256)
                .map_err(|error| error.to_string())?;
            let mut target = AtomicNetworkConfigFile::new(config_path);
            target
                .replace(&previous)
                .map_err(|error| error.to_string())?;
            let restored = target.read().map_err(|error| error.to_string())?;
            if sha256(&restored) != transaction.previous_config_sha256 {
                return Err(
                    "restored file does not match the previous configuration hash".to_owned(),
                );
            }
            write_transaction("restore-file-only", Some(transaction))
        }
        "recover" => {
            let config_path = PathBuf::from(arguments.next().ok_or_else(usage)?);
            ensure_no_more(arguments)?;
            let outcome = recover_incomplete_network_role_transaction(
                &journal,
                &snapshots,
                &mut AtomicNetworkConfigFile::new(config_path),
            )
            .map_err(|error| error.to_string())?;
            let transaction = journal
                .load_latest()
                .map_err(|error| error.to_string())?
                .map(|stored| stored.transaction);
            let action = match outcome {
                NetworkRoleRecoveryOutcome::NoTransaction => "recover-none",
                NetworkRoleRecoveryOutcome::AlreadyTerminal { .. } => "recover-terminal",
                NetworkRoleRecoveryOutcome::RestoredPrevious { .. } => "recover-restored",
            };
            write_transaction(action, transaction)
        }
        "status" => {
            ensure_no_more(arguments)?;
            let transaction = journal
                .load_latest()
                .map_err(|error| error.to_string())?
                .map(|stored| stored.transaction);
            write_transaction("status", transaction)
        }
        _ => Err(usage()),
    }
}

fn load_transaction(store: &NetworkRoleTransactionStore) -> Result<NetworkRoleTransaction, String> {
    store
        .load_latest()
        .map_err(|error| error.to_string())?
        .map(|stored| stored.transaction)
        .ok_or_else(|| "no network role transaction exists".to_owned())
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

fn write_transaction(
    action: &str,
    transaction: Option<NetworkRoleTransaction>,
) -> Result<(), String> {
    let output = ProbeOutput {
        schema_version: 1,
        action: action.to_owned(),
        transaction_id: transaction
            .as_ref()
            .map(|transaction| transaction.transaction_id.clone()),
        state: transaction
            .as_ref()
            .map(|transaction| format!("{:?}", transaction.state)),
        previous_config_sha256: transaction
            .as_ref()
            .map(|transaction| transaction.previous_config_sha256.clone()),
        candidate_config_sha256: transaction
            .as_ref()
            .map(|transaction| transaction.candidate_config_sha256.clone()),
    };
    serde_json::to_writer(std::io::stdout(), &output)
        .map_err(|error| format!("cannot serialize probe result: {error}"))?;
    println!();
    Ok(())
}

fn usage() -> String {
    concat!(
        "usage: network-role-recovery-probe prepare <state-root> <config-path> ",
        "<candidate-sha256> <transaction-id> <confirmation-window-seconds> | ",
        "mark-applied <state-root> <now-epoch-seconds> | ",
        "confirm <state-root> <now-epoch-seconds> | ",
        "require-rollback <state-root> | ",
        "restore-file-only <state-root> <config-path> | ",
        "recover <state-root> <config-path> | status <state-root>"
    )
    .to_owned()
}
