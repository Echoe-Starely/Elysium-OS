use crate::network_config_snapshot_store::{
    NetworkConfigSnapshotStore, NetworkConfigSnapshotStoreError, sha256,
};
use crate::network_role_transaction::{
    NetworkRoleTransactionAction, NetworkRoleTransactionError, NetworkRoleTransactionState,
};
use crate::network_role_transaction_store::{
    NetworkRoleTransactionStore, NetworkRoleTransactionStoreError,
};
use std::fmt;
#[cfg(unix)]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkRoleRecoveryOutcome {
    NoTransaction,
    AlreadyTerminal {
        transaction_id: String,
        state: NetworkRoleTransactionState,
    },
    RestoredPrevious {
        transaction_id: String,
        restored_sha256: String,
    },
}

#[derive(Debug)]
pub enum NetworkRoleRecoveryError {
    Journal(NetworkRoleTransactionStoreError),
    Snapshot(NetworkConfigSnapshotStoreError),
    Transaction(NetworkRoleTransactionError),
    Target(io::Error),
    RestoredHashMismatch { expected: String, actual: String },
    InvalidRecoveryState(NetworkRoleTransactionState),
}

impl fmt::Display for NetworkRoleRecoveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Journal(error) => write!(formatter, "network recovery journal failed: {error}"),
            Self::Snapshot(error) => write!(formatter, "network recovery snapshot failed: {error}"),
            Self::Transaction(error) => {
                write!(formatter, "network recovery transaction failed: {error}")
            }
            Self::Target(error) => {
                write!(formatter, "network configuration restore failed: {error}")
            }
            Self::RestoredHashMismatch { expected, actual } => write!(
                formatter,
                "restored network configuration hash mismatch: expected {expected}, found {actual}"
            ),
            Self::InvalidRecoveryState(state) => {
                write!(
                    formatter,
                    "network transaction cannot recover from {state:?}"
                )
            }
        }
    }
}

impl std::error::Error for NetworkRoleRecoveryError {}

impl From<NetworkRoleTransactionStoreError> for NetworkRoleRecoveryError {
    fn from(error: NetworkRoleTransactionStoreError) -> Self {
        Self::Journal(error)
    }
}

impl From<NetworkConfigSnapshotStoreError> for NetworkRoleRecoveryError {
    fn from(error: NetworkConfigSnapshotStoreError) -> Self {
        Self::Snapshot(error)
    }
}

impl From<NetworkRoleTransactionError> for NetworkRoleRecoveryError {
    fn from(error: NetworkRoleTransactionError) -> Self {
        Self::Transaction(error)
    }
}

pub trait NetworkConfigTarget {
    fn replace(&mut self, bytes: &[u8]) -> io::Result<()>;
    fn read(&self) -> io::Result<Vec<u8>>;
}

#[derive(Debug, Clone)]
pub struct AtomicNetworkConfigFile {
    path: PathBuf,
}

impl AtomicNetworkConfigFile {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl NetworkConfigTarget for AtomicNetworkConfigFile {
    fn replace(&mut self, bytes: &[u8]) -> io::Result<()> {
        let parent = self.path.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "network configuration path has no parent directory",
            )
        })?;
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let temporary_path = parent.join(format!(
            ".elysium-network-restore-{}-{nonce}.tmp",
            std::process::id()
        ));
        let result = replace_file(&self.path, &temporary_path, bytes);
        if result.is_err() {
            let _ = fs::remove_file(&temporary_path);
        }
        result?;
        sync_directory(parent)
    }

    fn read(&self) -> io::Result<Vec<u8>> {
        fs::read(&self.path)
    }
}

pub fn recover_incomplete_network_role_transaction(
    journal: &NetworkRoleTransactionStore,
    snapshots: &NetworkConfigSnapshotStore,
    target: &mut impl NetworkConfigTarget,
) -> Result<NetworkRoleRecoveryOutcome, NetworkRoleRecoveryError> {
    let Some(stored) = journal.load_latest()? else {
        return Ok(NetworkRoleRecoveryOutcome::NoTransaction);
    };
    let previous_state = stored.transaction.state;
    let mut transaction = stored.transaction;
    if matches!(
        transaction.state,
        NetworkRoleTransactionState::Committed | NetworkRoleTransactionState::RolledBack
    ) {
        return Ok(NetworkRoleRecoveryOutcome::AlreadyTerminal {
            transaction_id: transaction.transaction_id,
            state: transaction.state,
        });
    }

    if transaction.recover_after_restart() != NetworkRoleTransactionAction::RestorePrevious {
        return Err(NetworkRoleRecoveryError::InvalidRecoveryState(
            transaction.state,
        ));
    }
    if previous_state != NetworkRoleTransactionState::RollbackRequired {
        journal.record_transition(&transaction)?;
    }

    let previous = snapshots.load_verified(&transaction.previous_config_sha256)?;
    target
        .replace(&previous)
        .map_err(NetworkRoleRecoveryError::Target)?;
    let actual = sha256(&target.read().map_err(NetworkRoleRecoveryError::Target)?);
    if actual != transaction.previous_config_sha256 {
        return Err(NetworkRoleRecoveryError::RestoredHashMismatch {
            expected: transaction.previous_config_sha256,
            actual,
        });
    }

    transaction.mark_rollback_complete()?;
    journal.record_transition(&transaction)?;
    Ok(NetworkRoleRecoveryOutcome::RestoredPrevious {
        transaction_id: transaction.transaction_id,
        restored_sha256: actual,
    })
}

fn replace_file(path: &Path, temporary_path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    let mut temporary = options.open(temporary_path)?;
    #[cfg(unix)]
    if let Ok(metadata) = fs::metadata(path) {
        temporary.set_permissions(fs::Permissions::from_mode(
            metadata.permissions().mode() & 0o777,
        ))?;
    }
    temporary.write_all(bytes)?;
    temporary.sync_all()?;
    #[cfg(windows)]
    fs::remove_file(path)?;
    fs::rename(temporary_path, path)
}

#[cfg(unix)]
fn sync_directory(directory: &Path) -> io::Result<()> {
    File::open(directory)?.sync_all()
}

#[cfg(not(unix))]
fn sync_directory(_directory: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_role_transaction::NetworkRoleTransaction;

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(label: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "elysium-network-recovery-{label}-{}-{nonce}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create test directory");
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct Fixture {
        directory: TestDirectory,
        journal: NetworkRoleTransactionStore,
        snapshots: NetworkConfigSnapshotStore,
        target_path: PathBuf,
        previous: Vec<u8>,
        candidate: Vec<u8>,
    }

    impl Fixture {
        fn new(label: &str) -> Self {
            let directory = TestDirectory::new(label);
            let journal = NetworkRoleTransactionStore::new(directory.0.join("journal"));
            let snapshots = NetworkConfigSnapshotStore::new(directory.0.join("snapshots"));
            let target_path = directory.0.join("network");
            let previous = b"previous confirmed network configuration\n".to_vec();
            let candidate = b"unconfirmed candidate network configuration\n".to_vec();
            fs::write(&target_path, &candidate).expect("write candidate");
            Self {
                directory,
                journal,
                snapshots,
                target_path,
                previous,
                candidate,
            }
        }

        fn transaction(&self) -> NetworkRoleTransaction {
            NetworkRoleTransaction::prepare(
                "tx-1",
                sha256(&self.previous),
                sha256(&self.candidate),
                60,
            )
            .expect("prepare transaction")
        }

        fn preserve_previous(&self) {
            self.snapshots
                .preserve_previous(&self.previous, &sha256(&self.previous))
                .expect("preserve previous");
        }

        fn target(&self) -> AtomicNetworkConfigFile {
            AtomicNetworkConfigFile::new(&self.target_path)
        }
    }

    #[test]
    fn restart_restores_prepared_transaction_and_finishes_journal() {
        let fixture = Fixture::new("prepared");
        fixture.preserve_previous();
        fixture
            .journal
            .start(&fixture.transaction())
            .expect("start transaction");

        let outcome = recover_incomplete_network_role_transaction(
            &fixture.journal,
            &fixture.snapshots,
            &mut fixture.target(),
        )
        .expect("recover");

        assert!(matches!(
            outcome,
            NetworkRoleRecoveryOutcome::RestoredPrevious { .. }
        ));
        assert_eq!(
            fs::read(&fixture.target_path).expect("read target"),
            fixture.previous
        );
        assert_eq!(
            fixture
                .journal
                .load_latest()
                .expect("load journal")
                .expect("journal entry")
                .transaction
                .state,
            NetworkRoleTransactionState::RolledBack
        );
        assert!(fixture.directory.0.exists());
    }

    #[test]
    fn restart_restores_awaiting_confirmation_transaction() {
        let fixture = Fixture::new("awaiting");
        fixture.preserve_previous();
        let mut transaction = fixture.transaction();
        fixture.journal.start(&transaction).expect("start");
        transaction
            .mark_candidate_applied(100)
            .expect("mark applied");
        fixture
            .journal
            .record_transition(&transaction)
            .expect("record awaiting");

        recover_incomplete_network_role_transaction(
            &fixture.journal,
            &fixture.snapshots,
            &mut fixture.target(),
        )
        .expect("recover");

        assert_eq!(
            fs::read(&fixture.target_path).expect("read target"),
            fixture.previous
        );
    }

    #[test]
    fn interrupted_restore_is_idempotently_retried() {
        let fixture = Fixture::new("retry");
        fixture.preserve_previous();
        let transaction = fixture.transaction();
        fixture.journal.start(&transaction).expect("start");
        let mut rollback_required = transaction;
        rollback_required.recover_after_restart();
        fixture
            .journal
            .record_transition(&rollback_required)
            .expect("record rollback required");
        fs::write(&fixture.target_path, &fixture.previous)
            .expect("simulate completed file restore");

        recover_incomplete_network_role_transaction(
            &fixture.journal,
            &fixture.snapshots,
            &mut fixture.target(),
        )
        .expect("retry recovery");

        assert_eq!(
            fixture
                .journal
                .load_latest()
                .expect("load journal")
                .expect("journal entry")
                .transaction
                .state,
            NetworkRoleTransactionState::RolledBack
        );
    }

    #[test]
    fn missing_snapshot_fails_closed_after_persisting_recovery_intent() {
        let fixture = Fixture::new("missing");
        fixture
            .journal
            .start(&fixture.transaction())
            .expect("start transaction");

        assert!(matches!(
            recover_incomplete_network_role_transaction(
                &fixture.journal,
                &fixture.snapshots,
                &mut fixture.target(),
            ),
            Err(NetworkRoleRecoveryError::Snapshot(_))
        ));
        assert_eq!(
            fs::read(&fixture.target_path).expect("read target"),
            fixture.candidate
        );
        assert_eq!(
            fixture
                .journal
                .load_latest()
                .expect("load journal")
                .expect("journal entry")
                .transaction
                .state,
            NetworkRoleTransactionState::RollbackRequired
        );
    }

    #[test]
    fn committed_transaction_is_never_rolled_back() {
        let fixture = Fixture::new("committed");
        fixture.preserve_previous();
        let mut transaction = fixture.transaction();
        fixture.journal.start(&transaction).expect("start");
        transaction
            .mark_candidate_applied(100)
            .expect("mark applied");
        fixture
            .journal
            .record_transition(&transaction)
            .expect("record awaiting");
        transaction.confirm(120).expect("confirm");
        fixture
            .journal
            .record_transition(&transaction)
            .expect("record committed");

        let outcome = recover_incomplete_network_role_transaction(
            &fixture.journal,
            &fixture.snapshots,
            &mut fixture.target(),
        )
        .expect("inspect committed transaction");

        assert!(matches!(
            outcome,
            NetworkRoleRecoveryOutcome::AlreadyTerminal {
                state: NetworkRoleTransactionState::Committed,
                ..
            }
        ));
        assert_eq!(
            fs::read(&fixture.target_path).expect("read target"),
            fixture.candidate
        );
    }
}
