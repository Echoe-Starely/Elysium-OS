use crate::network_config_snapshot_store::{
    NetworkConfigSnapshotStore, NetworkConfigSnapshotStoreError, sha256,
};
use crate::network_role_recovery::{AtomicNetworkConfigFile, NetworkConfigTarget};
use crate::network_role_transaction::{
    NetworkRoleTransaction, NetworkRoleTransactionAction, NetworkRoleTransactionError,
    NetworkRoleTransactionState,
};
use crate::network_role_transaction_store::{
    NetworkRoleTransactionStore, NetworkRoleTransactionStoreError,
};
use crate::openwrt_home_network_transaction::{
    AtomicOpenWrtHomeNetworkConfig, OpenWrtHomeNetworkConfigBundle,
};
use crate::openwrt_multi_uplink_transaction::{
    AtomicOpenWrtMultiUplinkConfig, OpenWrtMultiUplinkConfigBundle,
};
use crate::openwrt_network_access_transaction::{
    AtomicOpenWrtNetworkAccessConfig, OpenWrtNetworkAccessConfigBundle,
};
use std::fmt;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[path = "openwrt_shared_session.rs"]
mod shared_session;

pub const MAX_NETWORK_CONFIG_BYTES: usize = 1024 * 1024;

pub trait NetworkRoleSystemAdapter {
    fn check_mutation_ready(&self) -> io::Result<()> {
        Ok(())
    }
    fn read_network_config(&self) -> io::Result<Vec<u8>>;
    fn replace_network_config(&mut self, bytes: &[u8]) -> io::Result<()>;
    fn reload_network(&mut self) -> io::Result<()>;
}

#[derive(Debug, Clone)]
pub struct OpenWrtNetworkSystemAdapter {
    config_path: PathBuf,
    reload_program: PathBuf,
}

impl OpenWrtNetworkSystemAdapter {
    pub fn production() -> Self {
        Self {
            config_path: PathBuf::from("/etc/config/network"),
            reload_program: PathBuf::from("/etc/init.d/network"),
        }
    }

    #[cfg(all(test, unix))]
    fn for_test(config_path: impl Into<PathBuf>, reload_program: impl Into<PathBuf>) -> Self {
        Self {
            config_path: config_path.into(),
            reload_program: reload_program.into(),
        }
    }
}

impl NetworkRoleSystemAdapter for OpenWrtNetworkSystemAdapter {
    fn check_mutation_ready(&self) -> io::Result<()> {
        crate::openwrt_uci::require_committed_network(
            self.config_path
                .parent()
                .unwrap_or(std::path::Path::new("")),
        )
    }
    fn read_network_config(&self) -> io::Result<Vec<u8>> {
        fs::read(&self.config_path)
    }

    fn replace_network_config(&mut self, bytes: &[u8]) -> io::Result<()> {
        AtomicNetworkConfigFile::new(&self.config_path).replace(bytes)
    }

    fn reload_network(&mut self) -> io::Result<()> {
        let status = Command::new(&self.reload_program)
            .arg("reload")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "network reload exited with {status}"
            )))
        }
    }
}

#[derive(Debug, Clone)]
pub struct OpenWrtMultiUplinkSystemAdapter {
    shared: Option<shared_session::Change>,
    config_directory: PathBuf,
    firewall_check_program: PathBuf,
    network_service_program: PathBuf,
    firewall_service_program: PathBuf,
    mwan3_service_program: PathBuf,
    reload_services: bool,
}

impl OpenWrtMultiUplinkSystemAdapter {
    pub fn production() -> Self {
        Self {
            shared: None,
            config_directory: PathBuf::from("/etc/config"),
            firewall_check_program: PathBuf::from("/sbin/fw4"),
            network_service_program: PathBuf::from("/etc/init.d/network"),
            firewall_service_program: PathBuf::from("/etc/init.d/firewall"),
            mwan3_service_program: PathBuf::from("/etc/init.d/mwan3"),
            reload_services: true,
        }
    }

    pub fn startup_recovery() -> Self {
        Self {
            reload_services: false,
            ..Self::production()
        }
    }

    #[cfg(all(test, unix))]
    fn for_test(
        config_directory: impl Into<PathBuf>,
        firewall_check_program: impl Into<PathBuf>,
        network_service_program: impl Into<PathBuf>,
        firewall_service_program: impl Into<PathBuf>,
        mwan3_service_program: impl Into<PathBuf>,
        reload_services: bool,
    ) -> Self {
        Self {
            shared: None,
            config_directory: config_directory.into(),
            firewall_check_program: firewall_check_program.into(),
            network_service_program: network_service_program.into(),
            firewall_service_program: firewall_service_program.into(),
            mwan3_service_program: mwan3_service_program.into(),
            reload_services,
        }
    }

    fn run_fixed(program: &PathBuf, argument: &'static str) -> io::Result<()> {
        let status = Command::new(program)
            .arg(argument)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "{} {argument} exited with {status}",
                program.display()
            )))
        }
    }
}

impl NetworkRoleSystemAdapter for OpenWrtMultiUplinkSystemAdapter {
    fn check_mutation_ready(&self) -> io::Result<()> {
        crate::openwrt_uci::require_committed_network(&self.config_directory)
    }
    fn read_network_config(&self) -> io::Result<Vec<u8>> {
        OpenWrtMultiUplinkConfigBundle::read_from_directory(&self.config_directory)
            .map(|bundle| bundle.encode())
    }

    fn replace_network_config(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.reload_services && self.config_directory == std::path::Path::new("/etc/config") {
            let before = fs::read(self.config_directory.join("network"))?;
            let after = OpenWrtMultiUplinkConfigBundle::decode(bytes)?;
            self.shared = shared_session::change(&before, &after.network)?;
        }
        NetworkConfigTarget::replace(
            &mut AtomicOpenWrtMultiUplinkConfig::new(&self.config_directory),
            bytes,
        )
    }

    fn reload_network(&mut self) -> io::Result<()> {
        if !self.reload_services {
            return Ok(());
        }
        Self::run_fixed(&self.firewall_check_program, "check")?;
        let defer_policy = matches!(self.shared, Some(shared_session::Change::Add));
        if let Some(change) = self.shared.take() {
            change.apply()?;
        } else {
            Self::run_fixed(&self.network_service_program, "reload")?;
        }
        Self::run_fixed(&self.firewall_service_program, "reload")?;
        if defer_policy {
            // Never send any client traffic through an unverified sibling.
            // The caller will activate the policy after both links work.
            return Ok(());
        }
        // Re-evaluate the restored configuration on undo as well. Restarting
        // mwan3 on the factory example would activate an unrelated policy.
        let config = std::fs::read_to_string(self.config_directory.join("mwan3"))?;
        let active = crate::openwrt_multi_uplink_candidate::parse_uci_sections(&config)
            .iter()
            .any(|s| s.kind == "rule" && s.name == "ely_default_v4" && s.is_managed());
        Self::run_fixed(
            &self.mwan3_service_program,
            if active { "restart" } else { "stop" },
        )
    }
}

#[derive(Debug, Clone)]
pub struct OpenWrtHomeNetworkSystemAdapter {
    config_directory: PathBuf,
    network_service_program: PathBuf,
    dns_service_program: PathBuf,
    ipv6_service_program: PathBuf,
    reload_services: bool,
}

impl OpenWrtHomeNetworkSystemAdapter {
    pub fn production() -> Self {
        Self {
            config_directory: PathBuf::from("/etc/config"),
            network_service_program: PathBuf::from("/etc/init.d/network"),
            dns_service_program: PathBuf::from("/etc/init.d/dnsmasq"),
            ipv6_service_program: PathBuf::from("/etc/init.d/odhcpd"),
            reload_services: true,
        }
    }

    pub fn startup_recovery() -> Self {
        Self {
            reload_services: false,
            ..Self::production()
        }
    }

    fn reload(program: &PathBuf) -> io::Result<()> {
        let status = Command::new(program)
            .arg("reload")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "{} reload exited with {status}",
                program.display()
            )))
        }
    }
}

impl NetworkRoleSystemAdapter for OpenWrtHomeNetworkSystemAdapter {
    fn check_mutation_ready(&self) -> io::Result<()> {
        crate::openwrt_uci::require_committed_network(&self.config_directory)
    }
    fn read_network_config(&self) -> io::Result<Vec<u8>> {
        OpenWrtHomeNetworkConfigBundle::read_from_directory(&self.config_directory)
            .map(|bundle| bundle.encode())
    }

    fn replace_network_config(&mut self, bytes: &[u8]) -> io::Result<()> {
        NetworkConfigTarget::replace(
            &mut AtomicOpenWrtHomeNetworkConfig::new(&self.config_directory),
            bytes,
        )
    }

    fn reload_network(&mut self) -> io::Result<()> {
        if !self.reload_services {
            return Ok(());
        }
        Self::reload(&self.network_service_program)?;
        Self::reload(&self.dns_service_program)?;
        Self::reload(&self.ipv6_service_program)
    }
}

#[derive(Debug, Clone)]
pub struct OpenWrtNetworkAccessSystemAdapter {
    config_directory: PathBuf,
    firewall_check_program: PathBuf,
    network_service_program: PathBuf,
    firewall_service_program: PathBuf,
    ddns_service_program: PathBuf,
    reload_services: bool,
}

impl OpenWrtNetworkAccessSystemAdapter {
    pub fn production() -> Self {
        Self {
            config_directory: PathBuf::from("/etc/config"),
            firewall_check_program: PathBuf::from("/sbin/fw4"),
            network_service_program: PathBuf::from("/etc/init.d/network"),
            firewall_service_program: PathBuf::from("/etc/init.d/firewall"),
            ddns_service_program: PathBuf::from("/etc/init.d/ddns"),
            reload_services: true,
        }
    }

    pub fn startup_recovery() -> Self {
        Self {
            reload_services: false,
            ..Self::production()
        }
    }

    fn run(program: &PathBuf, argument: &'static str) -> io::Result<()> {
        let status = Command::new(program)
            .arg(argument)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "{} {argument} exited with {status}",
                program.display()
            )))
        }
    }
}

impl NetworkRoleSystemAdapter for OpenWrtNetworkAccessSystemAdapter {
    fn check_mutation_ready(&self) -> io::Result<()> {
        crate::openwrt_uci::require_committed_network(&self.config_directory)
    }
    fn read_network_config(&self) -> io::Result<Vec<u8>> {
        OpenWrtNetworkAccessConfigBundle::read_from_directory(&self.config_directory)
            .map(|bundle| bundle.encode())
    }

    fn replace_network_config(&mut self, bytes: &[u8]) -> io::Result<()> {
        NetworkConfigTarget::replace(
            &mut AtomicOpenWrtNetworkAccessConfig::new(&self.config_directory),
            bytes,
        )
    }

    fn reload_network(&mut self) -> io::Result<()> {
        if !self.reload_services {
            return Ok(());
        }
        Self::run(&self.firewall_check_program, "check")?;
        Self::run(&self.network_service_program, "reload")?;
        Self::run(&self.firewall_service_program, "reload")?;
        if self.ddns_service_program.exists() {
            Self::run(&self.ddns_service_program, "restart")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct ApplyNetworkRoleCandidate<'a> {
    pub transaction_id: &'a str,
    pub candidate_config: &'a [u8],
    pub confirmation_window_seconds: u64,
    pub now_epoch_seconds: u64,
}

#[derive(Debug)]
pub enum NetworkRoleExecutorError {
    InvalidConfigSize {
        label: &'static str,
        bytes: usize,
    },
    Transaction(NetworkRoleTransactionError),
    Journal(NetworkRoleTransactionStoreError),
    Snapshot(NetworkConfigSnapshotStoreError),
    System {
        operation: &'static str,
        source: io::Error,
    },
    ApplyFailedButRolledBack {
        operation: &'static str,
        message: String,
    },
    ApplyAndRollbackFailed {
        operation: &'static str,
        apply_message: String,
        rollback_message: String,
    },
    UnexpectedAction(NetworkRoleTransactionAction),
}

impl fmt::Display for NetworkRoleExecutorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfigSize { label, bytes } => write!(
                formatter,
                "{label} network configuration size {bytes} is outside 1..={MAX_NETWORK_CONFIG_BYTES} bytes"
            ),
            Self::Transaction(error) => write!(formatter, "network transaction failed: {error}"),
            Self::Journal(error) => {
                write!(formatter, "network transaction journal failed: {error}")
            }
            Self::Snapshot(error) => {
                write!(formatter, "network configuration snapshot failed: {error}")
            }
            Self::System { operation, source } => {
                write!(
                    formatter,
                    "network system operation '{operation}' failed: {source}"
                )
            }
            Self::ApplyFailedButRolledBack { operation, message } => write!(
                formatter,
                "candidate operation '{operation}' failed and the previous configuration was restored: {message}"
            ),
            Self::ApplyAndRollbackFailed {
                operation,
                apply_message,
                rollback_message,
            } => write!(
                formatter,
                "candidate operation '{operation}' failed ({apply_message}) and rollback remains incomplete ({rollback_message})"
            ),
            Self::UnexpectedAction(action) => {
                write!(
                    formatter,
                    "network transaction returned unexpected action {action:?}"
                )
            }
        }
    }
}

impl std::error::Error for NetworkRoleExecutorError {}

impl From<NetworkRoleTransactionError> for NetworkRoleExecutorError {
    fn from(error: NetworkRoleTransactionError) -> Self {
        Self::Transaction(error)
    }
}

impl From<NetworkRoleTransactionStoreError> for NetworkRoleExecutorError {
    fn from(error: NetworkRoleTransactionStoreError) -> Self {
        Self::Journal(error)
    }
}

impl From<NetworkConfigSnapshotStoreError> for NetworkRoleExecutorError {
    fn from(error: NetworkConfigSnapshotStoreError) -> Self {
        Self::Snapshot(error)
    }
}

pub struct NetworkRoleExecutor<A> {
    journal: NetworkRoleTransactionStore,
    snapshots: NetworkConfigSnapshotStore,
    system: A,
}

impl<A: NetworkRoleSystemAdapter> NetworkRoleExecutor<A> {
    pub fn new(
        journal_directory: impl Into<PathBuf>,
        snapshot_directory: impl Into<PathBuf>,
        system: A,
    ) -> Self {
        Self {
            journal: NetworkRoleTransactionStore::new(journal_directory),
            snapshots: NetworkConfigSnapshotStore::new(snapshot_directory),
            system,
        }
    }

    pub fn apply_candidate(
        &mut self,
        request: ApplyNetworkRoleCandidate<'_>,
    ) -> Result<NetworkRoleTransaction, NetworkRoleExecutorError> {
        self.system
            .check_mutation_ready()
            .map_err(|source| NetworkRoleExecutorError::System {
                operation: "check pending network configuration",
                source,
            })?;
        validate_config_size("candidate", request.candidate_config)?;
        let previous_config = self.system.read_network_config().map_err(|source| {
            NetworkRoleExecutorError::System {
                operation: "read previous configuration",
                source,
            }
        })?;
        validate_config_size("previous", &previous_config)?;
        let previous_sha256 = sha256(&previous_config);
        let candidate_sha256 = sha256(request.candidate_config);
        let mut transaction = NetworkRoleTransaction::prepare(
            request.transaction_id,
            &previous_sha256,
            &candidate_sha256,
            request.confirmation_window_seconds,
        )?;

        self.snapshots
            .preserve_previous(&previous_config, &previous_sha256)?;
        self.journal.start(&transaction)?;

        if let Err(error) = self.system.replace_network_config(request.candidate_config) {
            return self.fail_apply_and_restore(
                transaction,
                "replace candidate configuration",
                error,
            );
        }
        if let Err(error) = self.system.reload_network() {
            return self.fail_apply_and_restore(transaction, "reload candidate network", error);
        }

        let action = transaction.mark_candidate_applied(request.now_epoch_seconds)?;
        if !matches!(
            action,
            NetworkRoleTransactionAction::AwaitConfirmation { .. }
        ) {
            return Err(NetworkRoleExecutorError::UnexpectedAction(action));
        }
        self.journal.record_transition(&transaction)?;
        Ok(transaction)
    }

    pub fn confirm(
        &mut self,
        now_epoch_seconds: u64,
    ) -> Result<NetworkRoleTransaction, NetworkRoleExecutorError> {
        let mut transaction = self.load_current()?;
        match transaction.confirm(now_epoch_seconds)? {
            NetworkRoleTransactionAction::CommitCandidate => {
                self.journal.record_transition(&transaction)?;
                Ok(transaction)
            }
            NetworkRoleTransactionAction::RestorePrevious => {
                self.journal.record_transition(&transaction)?;
                self.restore_previous(transaction)
            }
            action => Err(NetworkRoleExecutorError::UnexpectedAction(action)),
        }
    }

    pub fn evaluate_deadline(
        &mut self,
        now_epoch_seconds: u64,
    ) -> Result<NetworkRoleTransaction, NetworkRoleExecutorError> {
        let mut transaction = self.load_current()?;
        match transaction.evaluate_deadline(now_epoch_seconds)? {
            NetworkRoleTransactionAction::AwaitConfirmation { .. } => Ok(transaction),
            NetworkRoleTransactionAction::RestorePrevious => {
                self.journal.record_transition(&transaction)?;
                self.restore_previous(transaction)
            }
            action => Err(NetworkRoleExecutorError::UnexpectedAction(action)),
        }
    }

    pub fn rollback(&mut self) -> Result<NetworkRoleTransaction, NetworkRoleExecutorError> {
        let mut transaction = self.load_current()?;
        match transaction.request_rollback()? {
            NetworkRoleTransactionAction::RestorePrevious => {
                self.journal.record_transition(&transaction)?;
                self.restore_previous(transaction)
            }
            action => Err(NetworkRoleExecutorError::UnexpectedAction(action)),
        }
    }

    pub fn load_current(&self) -> Result<NetworkRoleTransaction, NetworkRoleExecutorError> {
        self.journal
            .load_latest()?
            .map(|stored| stored.transaction)
            .ok_or({
                NetworkRoleExecutorError::Journal(NetworkRoleTransactionStoreError::NoTransaction)
            })
    }

    pub fn recover_incomplete(
        &mut self,
    ) -> Result<NetworkRoleTransaction, NetworkRoleExecutorError> {
        let mut transaction = self.load_current()?;
        let previous_state = transaction.state;
        match transaction.recover_after_restart() {
            NetworkRoleTransactionAction::RestorePrevious => {
                if previous_state != NetworkRoleTransactionState::RollbackRequired {
                    self.journal.record_transition(&transaction)?;
                }
                self.restore_previous(transaction)
            }
            NetworkRoleTransactionAction::None => Ok(transaction),
            action => Err(NetworkRoleExecutorError::UnexpectedAction(action)),
        }
    }

    fn fail_apply_and_restore(
        &mut self,
        mut transaction: NetworkRoleTransaction,
        operation: &'static str,
        apply_error: io::Error,
    ) -> Result<NetworkRoleTransaction, NetworkRoleExecutorError> {
        transaction.recover_after_restart();
        if let Err(error) = self.journal.record_transition(&transaction) {
            return Err(NetworkRoleExecutorError::ApplyAndRollbackFailed {
                operation,
                apply_message: apply_error.to_string(),
                rollback_message: error.to_string(),
            });
        }
        match self.restore_previous(transaction) {
            Ok(_) => Err(NetworkRoleExecutorError::ApplyFailedButRolledBack {
                operation,
                message: apply_error.to_string(),
            }),
            Err(rollback_error) => Err(NetworkRoleExecutorError::ApplyAndRollbackFailed {
                operation,
                apply_message: apply_error.to_string(),
                rollback_message: rollback_error.to_string(),
            }),
        }
    }

    fn restore_previous(
        &mut self,
        mut transaction: NetworkRoleTransaction,
    ) -> Result<NetworkRoleTransaction, NetworkRoleExecutorError> {
        if transaction.state != NetworkRoleTransactionState::RollbackRequired {
            return Err(NetworkRoleExecutorError::UnexpectedAction(
                transaction.next_action(),
            ));
        }
        let previous = self
            .snapshots
            .load_verified(&transaction.previous_config_sha256)?;
        self.system
            .replace_network_config(&previous)
            .map_err(|source| NetworkRoleExecutorError::System {
                operation: "restore previous configuration",
                source,
            })?;
        self.system
            .reload_network()
            .map_err(|source| NetworkRoleExecutorError::System {
                operation: "reload restored network",
                source,
            })?;
        let restored = self.system.read_network_config().map_err(|source| {
            NetworkRoleExecutorError::System {
                operation: "verify restored configuration",
                source,
            }
        })?;
        let actual = sha256(&restored);
        if actual != transaction.previous_config_sha256 {
            return Err(NetworkRoleExecutorError::Snapshot(
                NetworkConfigSnapshotStoreError::HashMismatch {
                    expected: transaction.previous_config_sha256,
                    actual,
                },
            ));
        }
        transaction.mark_rollback_complete()?;
        self.journal.record_transition(&transaction)?;
        Ok(transaction)
    }
}

fn validate_config_size(label: &'static str, bytes: &[u8]) -> Result<(), NetworkRoleExecutorError> {
    if bytes.is_empty() || bytes.len() > MAX_NETWORK_CONFIG_BYTES {
        Err(NetworkRoleExecutorError::InvalidConfigSize {
            label,
            bytes: bytes.len(),
        })
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(label: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "elysium-network-executor-{label}-{}-{nonce}",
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

    #[derive(Debug)]
    struct FakeSystem {
        config: Vec<u8>,
        reload_results: VecDeque<io::Result<()>>,
        replacements: Vec<Vec<u8>>,
        reloads: usize,
    }

    impl FakeSystem {
        fn healthy(config: &[u8]) -> Self {
            Self {
                config: config.to_vec(),
                reload_results: VecDeque::new(),
                replacements: Vec::new(),
                reloads: 0,
            }
        }

        fn with_reload_results(config: &[u8], results: Vec<io::Result<()>>) -> Self {
            Self {
                config: config.to_vec(),
                reload_results: results.into(),
                replacements: Vec::new(),
                reloads: 0,
            }
        }
    }

    impl NetworkRoleSystemAdapter for FakeSystem {
        fn read_network_config(&self) -> io::Result<Vec<u8>> {
            Ok(self.config.clone())
        }

        fn replace_network_config(&mut self, bytes: &[u8]) -> io::Result<()> {
            self.config = bytes.to_vec();
            self.replacements.push(bytes.to_vec());
            Ok(())
        }

        fn reload_network(&mut self) -> io::Result<()> {
            self.reloads += 1;
            self.reload_results.pop_front().unwrap_or(Ok(()))
        }
    }

    fn executor(
        label: &str,
        system: FakeSystem,
    ) -> (TestDirectory, NetworkRoleExecutor<FakeSystem>) {
        let directory = TestDirectory::new(label);
        let executor = NetworkRoleExecutor::new(
            directory.0.join("journal"),
            directory.0.join("snapshots"),
            system,
        );
        (directory, executor)
    }

    fn request<'a>(id: &'a str, candidate: &'a [u8], now: u64) -> ApplyNetworkRoleCandidate<'a> {
        ApplyNetworkRoleCandidate {
            transaction_id: id,
            candidate_config: candidate,
            confirmation_window_seconds: 60,
            now_epoch_seconds: now,
        }
    }

    #[test]
    fn pending_external_changes_are_rejected_before_snapshots_or_system_access() {
        struct PendingSystem;
        impl NetworkRoleSystemAdapter for PendingSystem {
            fn check_mutation_ready(&self) -> io::Result<()> {
                Err(io::Error::new(io::ErrorKind::WouldBlock, "pending changes"))
            }
            fn read_network_config(&self) -> io::Result<Vec<u8>> {
                panic!("pending changes must be checked before reading configuration")
            }
            fn replace_network_config(&mut self, _bytes: &[u8]) -> io::Result<()> {
                panic!("pending changes must never write configuration")
            }
            fn reload_network(&mut self) -> io::Result<()> {
                panic!("pending changes must never reload services")
            }
        }
        let directory = TestDirectory::new("pending-external");
        let mut executor = NetworkRoleExecutor::new(
            directory.0.join("journal"),
            directory.0.join("snapshots"),
            PendingSystem,
        );
        assert!(matches!(
            executor.apply_candidate(request("tx-pending", b"candidate", 100)),
            Err(NetworkRoleExecutorError::System {
                operation: "check pending network configuration",
                source,
            }) if source.kind() == io::ErrorKind::WouldBlock
        ));
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 0);
    }

    #[test]
    fn applies_then_confirms_candidate_in_order() {
        let (_directory, mut executor) = executor("commit", FakeSystem::healthy(b"previous"));
        let awaiting = executor
            .apply_candidate(request("tx-1", b"candidate", 100))
            .expect("apply candidate");
        assert_eq!(
            awaiting.state,
            NetworkRoleTransactionState::AwaitingConfirmation
        );
        assert_eq!(executor.system.config, b"candidate");
        assert_eq!(executor.system.reloads, 1);

        let committed = executor.confirm(120).expect("confirm candidate");
        assert_eq!(committed.state, NetworkRoleTransactionState::Committed);
        assert_eq!(executor.system.config, b"candidate");
        assert_eq!(executor.system.reloads, 1);
    }

    #[test]
    fn deadline_restores_previous_config_and_reloads() {
        let (_directory, mut executor) = executor("timeout", FakeSystem::healthy(b"previous"));
        executor
            .apply_candidate(request("tx-1", b"candidate", 100))
            .expect("apply candidate");

        let rolled_back = executor.evaluate_deadline(161).expect("evaluate timeout");

        assert_eq!(rolled_back.state, NetworkRoleTransactionState::RolledBack);
        assert_eq!(executor.system.config, b"previous");
        assert_eq!(executor.system.reloads, 2);
        assert_eq!(
            executor.system.replacements,
            vec![b"candidate".to_vec(), b"previous".to_vec()]
        );
    }

    #[test]
    fn explicit_undo_restores_previous_config_immediately() {
        let (_directory, mut executor) = executor("undo", FakeSystem::healthy(b"previous"));
        executor
            .apply_candidate(request("tx-undo", b"candidate", 100))
            .expect("apply candidate");

        let rolled_back = executor.rollback().expect("undo candidate");

        assert_eq!(rolled_back.state, NetworkRoleTransactionState::RolledBack);
        assert_eq!(executor.system.config, b"previous");
        assert_eq!(executor.system.reloads, 2);
    }

    #[test]
    fn late_confirmation_restores_previous_config() {
        let (_directory, mut executor) = executor("late", FakeSystem::healthy(b"previous"));
        executor
            .apply_candidate(request("tx-1", b"candidate", 100))
            .expect("apply candidate");

        let rolled_back = executor.confirm(161).expect("late confirmation");

        assert_eq!(rolled_back.state, NetworkRoleTransactionState::RolledBack);
        assert_eq!(executor.system.config, b"previous");
    }

    #[test]
    fn failed_candidate_reload_restores_and_reports_failure() {
        let reload_failure = io::Error::other("candidate reload failed");
        let system =
            FakeSystem::with_reload_results(b"previous", vec![Err(reload_failure), Ok(())]);
        let (_directory, mut executor) = executor("reload-failure", system);

        assert!(matches!(
            executor.apply_candidate(request("tx-1", b"candidate", 100)),
            Err(NetworkRoleExecutorError::ApplyFailedButRolledBack {
                operation: "reload candidate network",
                ..
            })
        ));
        assert_eq!(executor.system.config, b"previous");
        assert_eq!(executor.system.reloads, 2);
        assert_eq!(
            executor.load_current().expect("load transaction").state,
            NetworkRoleTransactionState::RolledBack
        );
    }

    #[test]
    fn failed_rollback_reload_leaves_recovery_required() {
        let system = FakeSystem::with_reload_results(
            b"previous",
            vec![
                Err(io::Error::other("candidate reload failed")),
                Err(io::Error::other("rollback reload failed")),
            ],
        );
        let (_directory, mut executor) = executor("rollback-failure", system);

        assert!(matches!(
            executor.apply_candidate(request("tx-1", b"candidate", 100)),
            Err(NetworkRoleExecutorError::ApplyAndRollbackFailed { .. })
        ));
        assert_eq!(executor.system.config, b"previous");
        assert_eq!(
            executor.load_current().expect("load transaction").state,
            NetworkRoleTransactionState::RollbackRequired
        );
    }

    #[test]
    fn incomplete_transaction_is_recovered_and_terminal_transaction_is_unchanged() {
        let (_directory, mut executor) = executor("recover", FakeSystem::healthy(b"previous"));
        executor
            .apply_candidate(request("tx-1", b"candidate", 100))
            .expect("apply candidate");

        let rolled_back = executor.recover_incomplete().expect("recover incomplete");
        assert_eq!(rolled_back.state, NetworkRoleTransactionState::RolledBack);
        assert_eq!(executor.system.config, b"previous");
        assert_eq!(executor.system.reloads, 2);

        let terminal = executor.recover_incomplete().expect("read terminal");
        assert_eq!(terminal.state, NetworkRoleTransactionState::RolledBack);
        assert_eq!(executor.system.reloads, 2);
    }

    #[test]
    fn rejects_empty_oversized_and_noop_candidates_before_writing() {
        let (_directory, mut empty) = executor("empty", FakeSystem::healthy(b"previous"));
        assert!(matches!(
            empty.apply_candidate(request("tx-1", b"", 100)),
            Err(NetworkRoleExecutorError::InvalidConfigSize {
                label: "candidate",
                bytes: 0
            })
        ));

        let (_directory, mut oversized) = executor("oversized", FakeSystem::healthy(b"previous"));
        let too_large = vec![b'x'; MAX_NETWORK_CONFIG_BYTES + 1];
        assert!(matches!(
            oversized.apply_candidate(request("tx-1", &too_large, 100)),
            Err(NetworkRoleExecutorError::InvalidConfigSize {
                label: "candidate",
                ..
            })
        ));

        let (_directory, mut noop) = executor("noop", FakeSystem::healthy(b"same"));
        assert!(matches!(
            noop.apply_candidate(request("tx-1", b"same", 100)),
            Err(NetworkRoleExecutorError::Transaction(
                NetworkRoleTransactionError::IdenticalConfigurations
            ))
        ));
        assert!(noop.system.replacements.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn production_adapter_invokes_only_fixed_reload_program_and_argument() {
        use std::os::unix::fs::PermissionsExt;

        let directory = TestDirectory::new("adapter");
        let config_path = directory.0.join("network");
        let reload_program = directory.0.join("network-init");
        let marker = directory.0.join("reload-arguments");
        fs::write(&config_path, b"previous").expect("write config");
        fs::write(
            &reload_program,
            format!("#!/bin/sh\nprintf '%s' \"$*\" > '{}'\n", marker.display()),
        )
        .expect("write reload fixture");
        fs::set_permissions(&reload_program, fs::Permissions::from_mode(0o700))
            .expect("make executable");
        let mut adapter = OpenWrtNetworkSystemAdapter::for_test(&config_path, &reload_program);

        adapter
            .replace_network_config(b"candidate")
            .expect("replace config");
        adapter.reload_network().expect("reload network");

        assert_eq!(fs::read(&config_path).expect("read config"), b"candidate");
        assert_eq!(fs::read_to_string(marker).expect("read marker"), "reload");
    }

    #[cfg(unix)]
    #[test]
    fn multi_uplink_adapter_replaces_bundle_and_invokes_only_fixed_operations() {
        use std::os::unix::fs::PermissionsExt;

        let directory = TestDirectory::new("multi-uplink-adapter");
        let config_directory = directory.0.join("config");
        fs::create_dir(&config_directory).expect("create config directory");
        for (name, bytes) in [
            ("network", b"old network".as_slice()),
            ("firewall", b"old firewall".as_slice()),
            ("mwan3", b"old mwan3".as_slice()),
        ] {
            fs::write(config_directory.join(name), bytes).expect("write config");
        }
        let marker = directory.0.join("operations");
        let programs = ["fw4", "network", "firewall", "mwan3"].map(|name| directory.0.join(name));
        for (index, program) in programs.iter().enumerate() {
            fs::write(
                program,
                format!(
                    "#!/bin/sh\nprintf '%s:%s\\n' '{}' \"$*\" >> '{}'\n",
                    ["fw4", "network", "firewall", "mwan3"][index],
                    marker.display()
                ),
            )
            .expect("write operation fixture");
            fs::set_permissions(program, fs::Permissions::from_mode(0o700))
                .expect("make operation fixture executable");
        }
        let mut adapter = OpenWrtMultiUplinkSystemAdapter::for_test(
            &config_directory,
            &programs[0],
            &programs[1],
            &programs[2],
            &programs[3],
            true,
        );
        let candidate = OpenWrtMultiUplinkConfigBundle::new(
            b"new network".to_vec(),
            b"new firewall".to_vec(),
            b"config rule 'ely_default_v4'\n option elysium_managed '1'\n".to_vec(),
        )
        .expect("candidate bundle")
        .encode();

        adapter
            .replace_network_config(&candidate)
            .expect("replace bundle");
        assert_eq!(
            adapter.read_network_config().expect("read bundle"),
            candidate
        );
        adapter
            .reload_network()
            .expect("reload multi-uplink bundle");

        assert_eq!(
            fs::read_to_string(&marker).expect("read operations"),
            "fw4:check\nnetwork:reload\nfirewall:reload\nmwan3:restart\n"
        );
        fs::write(
            config_directory.join("mwan3"),
            b"config rule 'default_rule_v4'\n",
        )
        .unwrap();
        adapter
            .reload_network()
            .expect("restore original single WAN");
        assert!(
            fs::read_to_string(marker)
                .unwrap()
                .ends_with("mwan3:stop\n")
        );
    }
}
