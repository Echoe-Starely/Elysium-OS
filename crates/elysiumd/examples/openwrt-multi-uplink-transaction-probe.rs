use elysiumd::network_config_snapshot_store::{NetworkConfigSnapshotStore, sha256};
use elysiumd::network_role_executor::{
    ApplyNetworkRoleCandidate, NetworkRoleExecutor, OpenWrtMultiUplinkSystemAdapter,
};
use elysiumd::network_role_recovery::{
    AtomicNetworkConfigFile, NetworkConfigTarget, NetworkRoleRecoveryOutcome,
    recover_incomplete_network_role_transaction,
};
use elysiumd::network_role_transaction::NetworkRoleTransactionState;
use elysiumd::network_role_transaction::{NetworkRoleTransaction, NetworkRoleTransactionAction};
use elysiumd::network_role_transaction_store::NetworkRoleTransactionStore;
use elysiumd::openwrt_multi_uplink_transaction::{
    AtomicOpenWrtMultiUplinkConfig, OpenWrtMultiUplinkConfigBundle,
};
use serde::Serialize;
use std::path::{Path, PathBuf};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProbeOutput {
    schema_version: u8,
    action: String,
    transaction_id: Option<String>,
    state: Option<String>,
    previous_bundle_sha256: Option<String>,
    candidate_bundle_sha256: Option<String>,
    current_bundle_sha256: Option<String>,
}

fn main() {
    if let Err(message) = run() {
        eprintln!("OpenWrt multi-uplink transaction probe failed: {message}");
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
        "executor-apply" => {
            let config_directory = PathBuf::from(arguments.next().ok_or_else(usage)?);
            let candidate_directory = PathBuf::from(arguments.next().ok_or_else(usage)?);
            let transaction_id = arguments.next().ok_or_else(usage)?;
            let confirmation_window_seconds = parse_u64(arguments.next(), "confirmation window")?;
            let now = parse_u64(arguments.next(), "current epoch seconds")?;
            ensure_no_more(arguments)?;
            let candidate = read_bundle(&candidate_directory)?;
            let mut executor = multi_uplink_executor(&state_root, &config_directory, false)?;
            let transaction = executor
                .apply_candidate(ApplyNetworkRoleCandidate {
                    transaction_id: &transaction_id,
                    candidate_config: &candidate,
                    confirmation_window_seconds,
                    now_epoch_seconds: now,
                })
                .map_err(|error| error.to_string())?;
            let current = read_bundle(&config_directory)?;
            write_output("executor-apply", Some(transaction), Some(sha256(&current)))
        }
        "executor-confirm" => {
            let config_directory = PathBuf::from(arguments.next().ok_or_else(usage)?);
            let now = parse_u64(arguments.next(), "current epoch seconds")?;
            ensure_no_more(arguments)?;
            let mut executor = multi_uplink_executor(&state_root, &config_directory, false)?;
            let transaction = executor.confirm(now).map_err(|error| error.to_string())?;
            let current = read_bundle(&config_directory)?;
            write_output(
                "executor-confirm",
                Some(transaction),
                Some(sha256(&current)),
            )
        }
        "executor-undo" => {
            let config_directory = PathBuf::from(arguments.next().ok_or_else(usage)?);
            ensure_no_more(arguments)?;
            let mut executor = multi_uplink_executor(&state_root, &config_directory, false)?;
            let transaction = executor.rollback().map_err(|error| error.to_string())?;
            let current = read_bundle(&config_directory)?;
            write_output("executor-undo", Some(transaction), Some(sha256(&current)))
        }
        "executor-recover" => {
            let config_directory = PathBuf::from(arguments.next().ok_or_else(usage)?);
            ensure_no_more(arguments)?;
            let mut executor = multi_uplink_executor(&state_root, &config_directory, true)?;
            let transaction = executor
                .recover_incomplete()
                .map_err(|error| error.to_string())?;
            let current = read_bundle(&config_directory)?;
            write_output(
                "executor-recover",
                Some(transaction),
                Some(sha256(&current)),
            )
        }
        "prepare" => {
            let config_directory = PathBuf::from(arguments.next().ok_or_else(usage)?);
            let candidate_directory = PathBuf::from(arguments.next().ok_or_else(usage)?);
            let transaction_id = arguments.next().ok_or_else(usage)?;
            let confirmation_window_seconds = parse_u64(arguments.next(), "confirmation window")?;
            ensure_no_more(arguments)?;
            let previous = read_bundle(&config_directory)?;
            let candidate = read_bundle(&candidate_directory)?;
            let previous_sha256 = sha256(&previous);
            let candidate_sha256 = sha256(&candidate);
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
            write_output("prepare", Some(transaction), Some(sha256(&previous)))
        }
        "apply" => {
            let config_directory = PathBuf::from(arguments.next().ok_or_else(usage)?);
            let candidate_directory = PathBuf::from(arguments.next().ok_or_else(usage)?);
            let now = parse_u64(arguments.next(), "current epoch seconds")?;
            ensure_no_more(arguments)?;
            let mut transaction = load_transaction(&journal)?;
            let candidate = read_bundle(&candidate_directory)?;
            let candidate_sha256 = sha256(&candidate);
            if candidate_sha256 != transaction.candidate_config_sha256 {
                return Err("candidate bundle does not match the prepared transaction".to_owned());
            }
            let mut target = AtomicOpenWrtMultiUplinkConfig::new(config_directory);
            target
                .replace(&candidate)
                .map_err(|error| error.to_string())?;
            let current = target.read().map_err(|error| error.to_string())?;
            if sha256(&current) != candidate_sha256 {
                return Err(
                    "applied multi-uplink bundle hash does not match the candidate".to_owned(),
                );
            }
            if !matches!(
                transaction
                    .mark_candidate_applied(now)
                    .map_err(|error| error.to_string())?,
                NetworkRoleTransactionAction::AwaitConfirmation { .. }
            ) {
                return Err("transaction did not enter its confirmation window".to_owned());
            }
            journal
                .record_transition(&transaction)
                .map_err(|error| error.to_string())?;
            write_output("apply", Some(transaction), Some(candidate_sha256))
        }
        "confirm" => {
            let now = parse_u64(arguments.next(), "current epoch seconds")?;
            ensure_no_more(arguments)?;
            let mut transaction = load_transaction(&journal)?;
            if transaction
                .confirm(now)
                .map_err(|error| error.to_string())?
                != NetworkRoleTransactionAction::CommitCandidate
            {
                return Err("transaction did not commit the candidate".to_owned());
            }
            journal
                .record_transition(&transaction)
                .map_err(|error| error.to_string())?;
            write_output("confirm", Some(transaction), None)
        }
        "undo" => {
            let config_directory = PathBuf::from(arguments.next().ok_or_else(usage)?);
            ensure_no_more(arguments)?;
            let mut transaction = load_transaction(&journal)?;
            if transaction
                .request_rollback()
                .map_err(|error| error.to_string())?
                != NetworkRoleTransactionAction::RestorePrevious
            {
                return Err("transaction did not request restoration".to_owned());
            }
            journal
                .record_transition(&transaction)
                .map_err(|error| error.to_string())?;
            recover_and_write("undo", &journal, &snapshots, &config_directory)
        }
        "require-rollback" => {
            ensure_no_more(arguments)?;
            let mut transaction = load_transaction(&journal)?;
            if transaction.recover_after_restart() != NetworkRoleTransactionAction::RestorePrevious
            {
                return Err("transaction does not require restoration".to_owned());
            }
            journal
                .record_transition(&transaction)
                .map_err(|error| error.to_string())?;
            write_output("require-rollback", Some(transaction), None)
        }
        "restore-file-only" => {
            let config_directory = PathBuf::from(arguments.next().ok_or_else(usage)?);
            let config_name = arguments.next().ok_or_else(usage)?;
            ensure_no_more(arguments)?;
            let transaction = load_transaction(&journal)?;
            if transaction.state != NetworkRoleTransactionState::RollbackRequired {
                return Err("restore-file-only requires a rollbackRequired transaction".to_owned());
            }
            let previous = load_previous_bundle(&snapshots, &transaction)?;
            let bytes = match config_name.as_str() {
                "network" => previous.network,
                "firewall" => previous.firewall,
                "mwan3" => previous.mwan3,
                _ => {
                    return Err("configuration name must be network, firewall, or mwan3".to_owned());
                }
            };
            NetworkConfigTarget::replace(
                &mut AtomicNetworkConfigFile::new(config_directory.join(&config_name)),
                &bytes,
            )
            .map_err(|error| error.to_string())?;
            write_output("restore-file-only", Some(transaction), None)
        }
        "restore-bundle-only" => {
            let config_directory = PathBuf::from(arguments.next().ok_or_else(usage)?);
            ensure_no_more(arguments)?;
            let transaction = load_transaction(&journal)?;
            if transaction.state != NetworkRoleTransactionState::RollbackRequired {
                return Err(
                    "restore-bundle-only requires a rollbackRequired transaction".to_owned(),
                );
            }
            let previous = snapshots
                .load_verified(&transaction.previous_config_sha256)
                .map_err(|error| error.to_string())?;
            let mut target = AtomicOpenWrtMultiUplinkConfig::new(config_directory);
            target
                .replace(&previous)
                .map_err(|error| error.to_string())?;
            let current = target.read().map_err(|error| error.to_string())?;
            if sha256(&current) != transaction.previous_config_sha256 {
                return Err("restored bundle does not match the previous configuration".to_owned());
            }
            write_output(
                "restore-bundle-only",
                Some(transaction),
                Some(sha256(&current)),
            )
        }
        "recover" => {
            let config_directory = PathBuf::from(arguments.next().ok_or_else(usage)?);
            ensure_no_more(arguments)?;
            recover_and_write("recover", &journal, &snapshots, &config_directory)
        }
        "status" => {
            let config_directory = arguments.next().map(PathBuf::from);
            ensure_no_more(arguments)?;
            let transaction = journal
                .load_latest()
                .map_err(|error| error.to_string())?
                .map(|stored| stored.transaction);
            let current = config_directory
                .as_deref()
                .map(read_bundle)
                .transpose()?
                .map(|bundle| sha256(&bundle));
            write_output("status", transaction, current)
        }
        _ => Err(usage()),
    }
}

fn recover_and_write(
    action: &str,
    journal: &NetworkRoleTransactionStore,
    snapshots: &NetworkConfigSnapshotStore,
    config_directory: &Path,
) -> Result<(), String> {
    let mut target = AtomicOpenWrtMultiUplinkConfig::new(config_directory);
    let outcome = recover_incomplete_network_role_transaction(journal, snapshots, &mut target)
        .map_err(|error| error.to_string())?;
    if !matches!(
        outcome,
        NetworkRoleRecoveryOutcome::RestoredPrevious { .. }
            | NetworkRoleRecoveryOutcome::AlreadyTerminal { .. }
    ) {
        return Err("no multi-uplink transaction was available for recovery".to_owned());
    }
    let current = target.read().map_err(|error| error.to_string())?;
    let transaction = load_transaction(journal)?;
    write_output(action, Some(transaction), Some(sha256(&current)))
}

fn read_bundle(directory: &Path) -> Result<Vec<u8>, String> {
    OpenWrtMultiUplinkConfigBundle::read_from_directory(directory)
        .map(|bundle| bundle.encode())
        .map_err(|error| error.to_string())
}

fn multi_uplink_executor(
    state_root: &Path,
    config_directory: &Path,
    startup_recovery: bool,
) -> Result<NetworkRoleExecutor<OpenWrtMultiUplinkSystemAdapter>, String> {
    if config_directory != Path::new("/etc/config") {
        return Err("the production multi-uplink executor only targets /etc/config".to_owned());
    }
    let adapter = if startup_recovery {
        OpenWrtMultiUplinkSystemAdapter::startup_recovery()
    } else {
        OpenWrtMultiUplinkSystemAdapter::production()
    };
    Ok(NetworkRoleExecutor::new(
        state_root.join("journal"),
        state_root.join("snapshots"),
        adapter,
    ))
}

fn load_previous_bundle(
    snapshots: &NetworkConfigSnapshotStore,
    transaction: &NetworkRoleTransaction,
) -> Result<OpenWrtMultiUplinkConfigBundle, String> {
    let encoded = snapshots
        .load_verified(&transaction.previous_config_sha256)
        .map_err(|error| error.to_string())?;
    OpenWrtMultiUplinkConfigBundle::decode(&encoded).map_err(|error| error.to_string())
}

fn load_transaction(store: &NetworkRoleTransactionStore) -> Result<NetworkRoleTransaction, String> {
    store
        .load_latest()
        .map_err(|error| error.to_string())?
        .map(|stored| stored.transaction)
        .ok_or_else(|| "no multi-uplink transaction exists".to_owned())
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

fn write_output(
    action: &str,
    transaction: Option<NetworkRoleTransaction>,
    current_bundle_sha256: Option<String>,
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
        previous_bundle_sha256: transaction
            .as_ref()
            .map(|transaction| transaction.previous_config_sha256.clone()),
        candidate_bundle_sha256: transaction
            .as_ref()
            .map(|transaction| transaction.candidate_config_sha256.clone()),
        current_bundle_sha256,
    };
    serde_json::to_writer(std::io::stdout(), &output)
        .map_err(|error| format!("cannot serialize probe result: {error}"))?;
    println!();
    Ok(())
}

fn usage() -> String {
    concat!(
        "usage: openwrt-multi-uplink-transaction-probe ",
        "executor-apply <state-root> <config-directory> <candidate-directory> <transaction-id> <confirmation-window-seconds> <now-epoch-seconds> | ",
        "executor-confirm <state-root> <config-directory> <now-epoch-seconds> | ",
        "executor-undo <state-root> <config-directory> | ",
        "executor-recover <state-root> <config-directory> | ",
        "prepare <state-root> <config-directory> <candidate-directory> <transaction-id> <confirmation-window-seconds> | ",
        "apply <state-root> <config-directory> <candidate-directory> <now-epoch-seconds> | ",
        "confirm <state-root> <now-epoch-seconds> | ",
        "undo <state-root> <config-directory> | ",
        "require-rollback <state-root> | ",
        "restore-file-only <state-root> <config-directory> <network|firewall|mwan3> | ",
        "restore-bundle-only <state-root> <config-directory> | ",
        "recover <state-root> <config-directory> | ",
        "status <state-root> [config-directory]"
    )
    .to_owned()
}
