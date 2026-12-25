use crate::network_role_transaction::{
    NetworkRoleTransaction, NetworkRoleTransactionError, NetworkRoleTransactionState,
};
use serde::{Deserialize, Serialize};
use std::fmt;
#[cfg(unix)]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const JOURNAL_SCHEMA_VERSION: u8 = 1;
const FILE_PREFIX: &str = "network-transaction-";
const FILE_SUFFIX: &str = ".json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredNetworkRoleTransaction {
    pub journal_revision: u64,
    pub transaction: NetworkRoleTransaction,
}

#[derive(Debug)]
pub enum NetworkRoleTransactionStoreError {
    Io(io::Error),
    InvalidTransaction(NetworkRoleTransactionError),
    InvalidState(String),
    ActiveTransaction(String),
    NoTransaction,
    ImmutableFieldChanged(&'static str),
    IllegalTransition {
        from: NetworkRoleTransactionState,
        to: NetworkRoleTransactionState,
    },
}

impl fmt::Display for NetworkRoleTransactionStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "network transaction journal I/O failed: {error}"),
            Self::InvalidTransaction(error) => {
                write!(formatter, "network transaction is invalid: {error}")
            }
            Self::InvalidState(message) => {
                write!(
                    formatter,
                    "network transaction journal is invalid: {message}"
                )
            }
            Self::ActiveTransaction(id) => {
                write!(formatter, "network transaction '{id}' is still active")
            }
            Self::NoTransaction => formatter.write_str("no network transaction is recorded"),
            Self::ImmutableFieldChanged(field) => {
                write!(
                    formatter,
                    "network transaction field '{field}' cannot change"
                )
            }
            Self::IllegalTransition { from, to } => {
                write!(
                    formatter,
                    "illegal network transaction transition {from:?} -> {to:?}"
                )
            }
        }
    }
}

impl std::error::Error for NetworkRoleTransactionStoreError {}

impl From<io::Error> for NetworkRoleTransactionStoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<NetworkRoleTransactionError> for NetworkRoleTransactionStoreError {
    fn from(error: NetworkRoleTransactionError) -> Self {
        Self::InvalidTransaction(error)
    }
}

#[derive(Debug, Clone)]
pub struct NetworkRoleTransactionStore {
    directory: PathBuf,
}

impl NetworkRoleTransactionStore {
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
        }
    }

    pub fn load_latest(
        &self,
    ) -> Result<Option<StoredNetworkRoleTransaction>, NetworkRoleTransactionStoreError> {
        let Some((journal_revision, path)) = self.latest_generation()? else {
            return Ok(None);
        };
        let bytes = fs::read(&path)?;
        let persisted: PersistedJournalEntry = serde_json::from_slice(&bytes).map_err(|error| {
            NetworkRoleTransactionStoreError::InvalidState(format!("{}: {error}", path.display()))
        })?;
        if persisted.schema_version != JOURNAL_SCHEMA_VERSION {
            return Err(NetworkRoleTransactionStoreError::InvalidState(format!(
                "unsupported schema version {}",
                persisted.schema_version
            )));
        }
        if persisted.journal_revision != journal_revision {
            return Err(NetworkRoleTransactionStoreError::InvalidState(format!(
                "revision {} does not match filename revision {journal_revision}",
                persisted.journal_revision
            )));
        }
        persisted.transaction.validate_snapshot()?;
        Ok(Some(StoredNetworkRoleTransaction {
            journal_revision,
            transaction: persisted.transaction,
        }))
    }

    pub fn start(
        &self,
        transaction: &NetworkRoleTransaction,
    ) -> Result<StoredNetworkRoleTransaction, NetworkRoleTransactionStoreError> {
        transaction.validate_snapshot()?;
        if transaction.state != NetworkRoleTransactionState::Prepared {
            return Err(NetworkRoleTransactionStoreError::IllegalTransition {
                from: transaction.state,
                to: NetworkRoleTransactionState::Prepared,
            });
        }
        if let Some(latest) = self.load_latest()?
            && !is_terminal(latest.transaction.state)
        {
            return Err(NetworkRoleTransactionStoreError::ActiveTransaction(
                latest.transaction.transaction_id,
            ));
        }
        self.append(transaction)
    }

    pub fn record_transition(
        &self,
        transaction: &NetworkRoleTransaction,
    ) -> Result<StoredNetworkRoleTransaction, NetworkRoleTransactionStoreError> {
        transaction.validate_snapshot()?;
        let latest = self
            .load_latest()?
            .ok_or(NetworkRoleTransactionStoreError::NoTransaction)?;
        ensure_immutable_fields(&latest.transaction, transaction)?;
        if !is_allowed_transition(latest.transaction.state, transaction.state) {
            return Err(NetworkRoleTransactionStoreError::IllegalTransition {
                from: latest.transaction.state,
                to: transaction.state,
            });
        }
        self.append(transaction)
    }

    fn append(
        &self,
        transaction: &NetworkRoleTransaction,
    ) -> Result<StoredNetworkRoleTransaction, NetworkRoleTransactionStoreError> {
        fs::create_dir_all(&self.directory)?;
        let journal_revision = self
            .latest_generation()?
            .map_or(1, |(revision, _)| revision.saturating_add(1));
        if journal_revision == u64::MAX {
            return Err(NetworkRoleTransactionStoreError::InvalidState(
                "journal revision limit reached".to_owned(),
            ));
        }
        let persisted = PersistedJournalEntry {
            schema_version: JOURNAL_SCHEMA_VERSION,
            journal_revision,
            transaction: transaction.clone(),
        };
        let mut bytes = serde_json::to_vec_pretty(&persisted).map_err(|error| {
            NetworkRoleTransactionStoreError::InvalidState(format!(
                "cannot serialize journal entry: {error}"
            ))
        })?;
        bytes.push(b'\n');
        let final_path = self.directory.join(generation_filename(journal_revision));
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let temporary_path = self.directory.join(format!(
            ".network-transaction-{journal_revision:020}-{}-{nonce}.tmp",
            std::process::id()
        ));
        let write_result = write_generation(&temporary_path, &final_path, &bytes);
        if write_result.is_err() {
            let _ = fs::remove_file(&temporary_path);
        }
        write_result?;
        sync_directory(&self.directory)?;
        Ok(StoredNetworkRoleTransaction {
            journal_revision,
            transaction: transaction.clone(),
        })
    }

    fn latest_generation(
        &self,
    ) -> Result<Option<(u64, PathBuf)>, NetworkRoleTransactionStoreError> {
        let entries = match fs::read_dir(&self.directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let mut latest: Option<(u64, PathBuf)> = None;
        for entry in entries {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(revision) = parse_generation_filename(&name) else {
                continue;
            };
            if latest
                .as_ref()
                .is_none_or(|(current, _)| revision > *current)
            {
                latest = Some((revision, entry.path()));
            }
        }
        Ok(latest)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PersistedJournalEntry {
    schema_version: u8,
    journal_revision: u64,
    transaction: NetworkRoleTransaction,
}

fn ensure_immutable_fields(
    previous: &NetworkRoleTransaction,
    next: &NetworkRoleTransaction,
) -> Result<(), NetworkRoleTransactionStoreError> {
    for (field, matches) in [
        (
            "transactionId",
            previous.transaction_id == next.transaction_id,
        ),
        (
            "previousConfigSha256",
            previous.previous_config_sha256 == next.previous_config_sha256,
        ),
        (
            "candidateConfigSha256",
            previous.candidate_config_sha256 == next.candidate_config_sha256,
        ),
        (
            "confirmationWindowSeconds",
            previous.confirmation_window_seconds == next.confirmation_window_seconds,
        ),
    ] {
        if !matches {
            return Err(NetworkRoleTransactionStoreError::ImmutableFieldChanged(
                field,
            ));
        }
    }
    Ok(())
}

fn is_allowed_transition(
    from: NetworkRoleTransactionState,
    to: NetworkRoleTransactionState,
) -> bool {
    matches!(
        (from, to),
        (
            NetworkRoleTransactionState::Prepared,
            NetworkRoleTransactionState::AwaitingConfirmation
                | NetworkRoleTransactionState::RollbackRequired
        ) | (
            NetworkRoleTransactionState::AwaitingConfirmation,
            NetworkRoleTransactionState::Committed | NetworkRoleTransactionState::RollbackRequired
        ) | (
            NetworkRoleTransactionState::RollbackRequired,
            NetworkRoleTransactionState::RolledBack
        )
    )
}

fn is_terminal(state: NetworkRoleTransactionState) -> bool {
    matches!(
        state,
        NetworkRoleTransactionState::Committed | NetworkRoleTransactionState::RolledBack
    )
}

fn generation_filename(revision: u64) -> String {
    format!("{FILE_PREFIX}{revision:020}{FILE_SUFFIX}")
}

fn parse_generation_filename(name: &str) -> Option<u64> {
    name.strip_prefix(FILE_PREFIX)?
        .strip_suffix(FILE_SUFFIX)?
        .parse()
        .ok()
}

fn write_generation(temporary_path: &Path, final_path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut temporary = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temporary_path)?;
    temporary.write_all(bytes)?;
    temporary.sync_all()?;
    fs::hard_link(temporary_path, final_path)?;
    fs::remove_file(temporary_path)?;
    Ok(())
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

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(label: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "elysium-network-transaction-{label}-{}-{nonce}",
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

    fn transaction(id: &str) -> NetworkRoleTransaction {
        NetworkRoleTransaction::prepare(id, "a".repeat(64), "b".repeat(64), 60)
            .expect("prepare transaction")
    }

    #[test]
    fn persists_every_state_before_and_after_confirmation() {
        let directory = TestDirectory::new("commit");
        let store = NetworkRoleTransactionStore::new(&directory.0);
        let mut transaction = transaction("tx-1");
        assert_eq!(
            store.start(&transaction).expect("start").journal_revision,
            1
        );

        transaction
            .mark_candidate_applied(100)
            .expect("mark applied");
        assert_eq!(
            store
                .record_transition(&transaction)
                .expect("record awaiting")
                .journal_revision,
            2
        );
        transaction.confirm(120).expect("confirm");
        store
            .record_transition(&transaction)
            .expect("record committed");

        let restored = NetworkRoleTransactionStore::new(&directory.0)
            .load_latest()
            .expect("load latest")
            .expect("journal entry");
        assert_eq!(restored.journal_revision, 3);
        assert_eq!(
            restored.transaction.state,
            NetworkRoleTransactionState::Committed
        );
        assert!(
            fs::read_dir(&directory.0)
                .expect("read journal")
                .all(|entry| !entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".tmp"))
        );
    }

    #[test]
    fn restart_recovery_is_persisted_before_rollback_completion() {
        let directory = TestDirectory::new("restart");
        let store = NetworkRoleTransactionStore::new(&directory.0);
        let mut transaction = transaction("tx-1");
        store.start(&transaction).expect("start");
        transaction
            .mark_candidate_applied(100)
            .expect("mark applied");
        store
            .record_transition(&transaction)
            .expect("record awaiting");

        let mut recovered = NetworkRoleTransactionStore::new(&directory.0)
            .load_latest()
            .expect("load latest")
            .expect("journal entry")
            .transaction;
        recovered.recover_after_restart();
        store
            .record_transition(&recovered)
            .expect("record rollback required");
        recovered
            .mark_rollback_complete()
            .expect("complete rollback");
        let stored = store
            .record_transition(&recovered)
            .expect("record rolled back");
        assert_eq!(stored.journal_revision, 4);
        assert_eq!(
            stored.transaction.state,
            NetworkRoleTransactionState::RolledBack
        );
    }

    #[test]
    fn active_transaction_blocks_a_new_transaction() {
        let directory = TestDirectory::new("active");
        let store = NetworkRoleTransactionStore::new(&directory.0);
        store.start(&transaction("tx-1")).expect("start first");

        assert!(matches!(
            store.start(&transaction("tx-2")),
            Err(NetworkRoleTransactionStoreError::ActiveTransaction(id)) if id == "tx-1"
        ));
    }

    #[test]
    fn immutable_fields_and_skipped_states_are_rejected() {
        let directory = TestDirectory::new("illegal");
        let store = NetworkRoleTransactionStore::new(&directory.0);
        let transaction = transaction("tx-1");
        store.start(&transaction).expect("start");

        let mut changed = transaction.clone();
        changed.candidate_config_sha256 = "c".repeat(64);
        changed
            .mark_candidate_applied(100)
            .expect("mark changed applied");
        assert!(matches!(
            store.record_transition(&changed),
            Err(NetworkRoleTransactionStoreError::ImmutableFieldChanged(
                "candidateConfigSha256"
            ))
        ));

        let mut skipped = transaction;
        skipped.state = NetworkRoleTransactionState::Committed;
        skipped.confirmation_deadline_epoch_seconds = Some(160);
        assert!(matches!(
            store.record_transition(&skipped),
            Err(NetworkRoleTransactionStoreError::IllegalTransition {
                from: NetworkRoleTransactionState::Prepared,
                to: NetworkRoleTransactionState::Committed
            })
        ));
    }

    #[test]
    fn incomplete_temporary_entry_is_ignored_and_corrupt_latest_fails_closed() {
        let directory = TestDirectory::new("interruption");
        fs::write(
            directory.0.join(".network-transaction-interrupted.tmp"),
            b"{",
        )
        .expect("write temporary entry");
        let store = NetworkRoleTransactionStore::new(&directory.0);
        assert!(store.load_latest().expect("ignore temporary").is_none());

        store.start(&transaction("tx-1")).expect("start");
        fs::write(directory.0.join(generation_filename(2)), b"{")
            .expect("write corrupt generation");
        assert!(matches!(
            store.load_latest(),
            Err(NetworkRoleTransactionStoreError::InvalidState(_))
        ));
    }
}
