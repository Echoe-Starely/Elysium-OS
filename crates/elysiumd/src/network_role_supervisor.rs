use crate::network_role_executor::{
    NetworkRoleExecutor, NetworkRoleExecutorError, NetworkRoleSystemAdapter,
};
use crate::network_role_transaction::{NetworkRoleTransaction, NetworkRoleTransactionState};
use std::fmt;
use std::io;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const SUPERVISOR_POLL_INTERVAL: Duration = Duration::from_secs(1);

pub trait NetworkRoleSupervisorRuntime {
    fn now_epoch_seconds(&mut self) -> io::Result<u64>;
    fn sleep(&mut self, duration: Duration);
}

#[derive(Debug, Default)]
pub struct SystemNetworkRoleSupervisorRuntime;

impl NetworkRoleSupervisorRuntime for SystemNetworkRoleSupervisorRuntime {
    fn now_epoch_seconds(&mut self) -> io::Result<u64> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .map_err(|error| {
                io::Error::other(format!("system clock is before Unix epoch: {error}"))
            })
    }

    fn sleep(&mut self, duration: Duration) {
        thread::sleep(duration);
    }
}

#[derive(Debug)]
pub enum NetworkRoleSupervisorError {
    EmptyExpectedTransactionId,
    TransactionReplaced { expected: String, actual: String },
    Clock(io::Error),
    Executor(NetworkRoleExecutorError),
    MissingDeadline,
}

impl fmt::Display for NetworkRoleSupervisorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyExpectedTransactionId => {
                formatter.write_str("expected transaction ID must not be empty")
            }
            Self::TransactionReplaced { expected, actual } => write!(
                formatter,
                "network transaction changed while supervising: expected '{expected}', found '{actual}'"
            ),
            Self::Clock(error) => write!(formatter, "network supervisor clock failed: {error}"),
            Self::Executor(error) => {
                write!(formatter, "network supervisor executor failed: {error}")
            }
            Self::MissingDeadline => {
                formatter.write_str("awaiting network transaction has no confirmation deadline")
            }
        }
    }
}

impl std::error::Error for NetworkRoleSupervisorError {}

impl From<NetworkRoleExecutorError> for NetworkRoleSupervisorError {
    fn from(error: NetworkRoleExecutorError) -> Self {
        Self::Executor(error)
    }
}

pub fn supervise_network_role_transaction<A, R>(
    executor: &mut NetworkRoleExecutor<A>,
    expected_transaction_id: &str,
    runtime: &mut R,
) -> Result<NetworkRoleTransaction, NetworkRoleSupervisorError>
where
    A: NetworkRoleSystemAdapter,
    R: NetworkRoleSupervisorRuntime,
{
    if expected_transaction_id.trim().is_empty() {
        return Err(NetworkRoleSupervisorError::EmptyExpectedTransactionId);
    }

    let initial = load_expected(executor, expected_transaction_id)?;
    let mut remaining_budget_seconds = match initial.state {
        NetworkRoleTransactionState::AwaitingConfirmation => {
            let deadline = initial
                .confirmation_deadline_epoch_seconds
                .ok_or(NetworkRoleSupervisorError::MissingDeadline)?;
            let now = runtime
                .now_epoch_seconds()
                .map_err(NetworkRoleSupervisorError::Clock)?;
            deadline
                .saturating_sub(now)
                .saturating_add(1)
                .min(initial.confirmation_window_seconds.saturating_add(1))
        }
        NetworkRoleTransactionState::Prepared | NetworkRoleTransactionState::RollbackRequired => {
            return executor.recover_incomplete().map_err(Into::into);
        }
        NetworkRoleTransactionState::Committed | NetworkRoleTransactionState::RolledBack => {
            return Ok(initial);
        }
    };

    loop {
        let transaction = load_expected(executor, expected_transaction_id)?;
        match transaction.state {
            NetworkRoleTransactionState::Committed | NetworkRoleTransactionState::RolledBack => {
                return Ok(transaction);
            }
            NetworkRoleTransactionState::Prepared
            | NetworkRoleTransactionState::RollbackRequired => {
                return executor.recover_incomplete().map_err(Into::into);
            }
            NetworkRoleTransactionState::AwaitingConfirmation => {
                let deadline = transaction
                    .confirmation_deadline_epoch_seconds
                    .ok_or(NetworkRoleSupervisorError::MissingDeadline)?;
                let now = runtime
                    .now_epoch_seconds()
                    .map_err(NetworkRoleSupervisorError::Clock)?;
                if now > deadline || remaining_budget_seconds == 0 {
                    let forced_expired_time = deadline.saturating_add(1);
                    return match executor.evaluate_deadline(now.max(forced_expired_time)) {
                        Ok(transaction) => Ok(transaction),
                        Err(error) => {
                            let latest = load_expected(executor, expected_transaction_id)?;
                            if matches!(
                                latest.state,
                                NetworkRoleTransactionState::Committed
                                    | NetworkRoleTransactionState::RolledBack
                            ) {
                                Ok(latest)
                            } else {
                                Err(error.into())
                            }
                        }
                    };
                }
            }
        }

        runtime.sleep(SUPERVISOR_POLL_INTERVAL);
        remaining_budget_seconds = remaining_budget_seconds.saturating_sub(1);
    }
}

fn load_expected<A: NetworkRoleSystemAdapter>(
    executor: &NetworkRoleExecutor<A>,
    expected_transaction_id: &str,
) -> Result<NetworkRoleTransaction, NetworkRoleSupervisorError> {
    let transaction = executor.load_current()?;
    if transaction.transaction_id != expected_transaction_id {
        return Err(NetworkRoleSupervisorError::TransactionReplaced {
            expected: expected_transaction_id.to_owned(),
            actual: transaction.transaction_id,
        });
    }
    Ok(transaction)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_role_executor::{ApplyNetworkRoleCandidate, NetworkRoleSystemAdapter};
    use std::cell::Cell;
    use std::fs;
    use std::path::PathBuf;
    use std::rc::Rc;

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(label: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "elysium-network-supervisor-{label}-{}-{nonce}",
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

    #[derive(Clone)]
    struct FileSystemAdapter {
        path: PathBuf,
        reloads: Rc<Cell<usize>>,
    }

    impl NetworkRoleSystemAdapter for FileSystemAdapter {
        fn read_network_config(&self) -> io::Result<Vec<u8>> {
            fs::read(&self.path)
        }

        fn replace_network_config(&mut self, bytes: &[u8]) -> io::Result<()> {
            fs::write(&self.path, bytes)
        }

        fn reload_network(&mut self) -> io::Result<()> {
            self.reloads.set(self.reloads.get() + 1);
            Ok(())
        }
    }

    struct AdvancingRuntime {
        now: u64,
        sleeps: usize,
        on_first_sleep: Option<Box<dyn FnMut()>>,
    }

    struct ConfirmingDeadlineRuntime {
        now_calls: usize,
        confirm: Box<dyn FnMut()>,
    }

    impl NetworkRoleSupervisorRuntime for ConfirmingDeadlineRuntime {
        fn now_epoch_seconds(&mut self) -> io::Result<u64> {
            self.now_calls += 1;
            if self.now_calls == 2 {
                (self.confirm)();
                Ok(111)
            } else {
                Ok(100)
            }
        }

        fn sleep(&mut self, _duration: Duration) {}
    }

    impl NetworkRoleSupervisorRuntime for AdvancingRuntime {
        fn now_epoch_seconds(&mut self) -> io::Result<u64> {
            Ok(self.now)
        }

        fn sleep(&mut self, duration: Duration) {
            self.sleeps += 1;
            self.now = self.now.saturating_add(duration.as_secs());
            if self.sleeps == 1
                && let Some(callback) = &mut self.on_first_sleep
            {
                callback();
            }
        }
    }

    fn executor(
        directory: &TestDirectory,
    ) -> (NetworkRoleExecutor<FileSystemAdapter>, Rc<Cell<usize>>) {
        let config_path = directory.0.join("network");
        fs::write(&config_path, b"previous").expect("write previous config");
        let reloads = Rc::new(Cell::new(0));
        let adapter = FileSystemAdapter {
            path: config_path,
            reloads: reloads.clone(),
        };
        (
            NetworkRoleExecutor::new(
                directory.0.join("journal"),
                directory.0.join("snapshots"),
                adapter,
            ),
            reloads,
        )
    }

    fn apply(executor: &mut NetworkRoleExecutor<FileSystemAdapter>, id: &str) {
        executor
            .apply_candidate(ApplyNetworkRoleCandidate {
                transaction_id: id,
                candidate_config: b"candidate",
                confirmation_window_seconds: 10,
                now_epoch_seconds: 100,
            })
            .expect("apply candidate");
    }

    #[test]
    fn rolls_back_without_a_client_after_the_deadline() {
        let directory = TestDirectory::new("timeout");
        let (mut executor, reloads) = executor(&directory);
        apply(&mut executor, "tx-timeout");
        let mut runtime = AdvancingRuntime {
            now: 100,
            sleeps: 0,
            on_first_sleep: None,
        };

        let result = supervise_network_role_transaction(&mut executor, "tx-timeout", &mut runtime)
            .expect("supervise timeout");

        assert_eq!(result.state, NetworkRoleTransactionState::RolledBack);
        assert_eq!(fs::read(directory.0.join("network")).unwrap(), b"previous");
        assert_eq!(runtime.sleeps, 11);
        assert_eq!(reloads.get(), 2);
    }

    #[test]
    fn exits_after_an_independent_process_confirms() {
        let directory = TestDirectory::new("confirm");
        let (mut supervised, reloads) = executor(&directory);
        apply(&mut supervised, "tx-confirm");
        let journal = directory.0.join("journal");
        let snapshots = directory.0.join("snapshots");
        let config_path = directory.0.join("network");
        let confirm_reloads = reloads.clone();
        let mut runtime = AdvancingRuntime {
            now: 100,
            sleeps: 0,
            on_first_sleep: Some(Box::new(move || {
                let adapter = FileSystemAdapter {
                    path: config_path.clone(),
                    reloads: confirm_reloads.clone(),
                };
                let mut confirmer =
                    NetworkRoleExecutor::new(journal.clone(), snapshots.clone(), adapter);
                confirmer.confirm(101).expect("confirm independently");
            })),
        };

        let result =
            supervise_network_role_transaction(&mut supervised, "tx-confirm", &mut runtime)
                .expect("supervise confirmation");

        assert_eq!(result.state, NetworkRoleTransactionState::Committed);
        assert_eq!(fs::read(directory.0.join("network")).unwrap(), b"candidate");
        assert_eq!(runtime.sleeps, 1);
        assert_eq!(reloads.get(), 1);
    }

    #[test]
    fn bounded_budget_rolls_back_even_if_wall_clock_stops() {
        let directory = TestDirectory::new("clock-stall");
        let (mut executor, _) = executor(&directory);
        apply(&mut executor, "tx-clock");
        let mut runtime = AdvancingRuntime {
            now: 0,
            sleeps: 0,
            on_first_sleep: None,
        };

        let result = supervise_network_role_transaction(&mut executor, "tx-clock", &mut runtime)
            .expect("supervise stalled clock");

        assert_eq!(result.state, NetworkRoleTransactionState::RolledBack);
        assert_eq!(runtime.sleeps, 11);
    }

    #[test]
    fn old_supervisor_cannot_control_a_new_transaction() {
        let directory = TestDirectory::new("replacement");
        let (mut executor, _) = executor(&directory);
        apply(&mut executor, "tx-old");
        executor.confirm(101).expect("commit old transaction");
        executor
            .apply_candidate(ApplyNetworkRoleCandidate {
                transaction_id: "tx-new",
                candidate_config: b"next candidate",
                confirmation_window_seconds: 10,
                now_epoch_seconds: 200,
            })
            .expect("apply new transaction");
        let mut runtime = AdvancingRuntime {
            now: 200,
            sleeps: 0,
            on_first_sleep: None,
        };

        assert!(matches!(
            supervise_network_role_transaction(&mut executor, "tx-old", &mut runtime),
            Err(NetworkRoleSupervisorError::TransactionReplaced { actual, .. }) if actual == "tx-new"
        ));
        assert_eq!(
            executor.load_current().expect("load new transaction").state,
            NetworkRoleTransactionState::AwaitingConfirmation
        );
        assert_eq!(runtime.sleeps, 0);
    }

    #[test]
    fn confirmation_winning_the_deadline_race_is_observed_as_committed() {
        let directory = TestDirectory::new("deadline-race");
        let (mut supervised, reloads) = executor(&directory);
        apply(&mut supervised, "tx-race");
        let journal = directory.0.join("journal");
        let snapshots = directory.0.join("snapshots");
        let config_path = directory.0.join("network");
        let mut runtime = ConfirmingDeadlineRuntime {
            now_calls: 0,
            confirm: Box::new(move || {
                let adapter = FileSystemAdapter {
                    path: config_path.clone(),
                    reloads: reloads.clone(),
                };
                let mut confirmer =
                    NetworkRoleExecutor::new(journal.clone(), snapshots.clone(), adapter);
                confirmer.confirm(110).expect("confirm at deadline");
            }),
        };

        let result = supervise_network_role_transaction(&mut supervised, "tx-race", &mut runtime)
            .expect("observe winning confirmation");

        assert_eq!(result.state, NetworkRoleTransactionState::Committed);
        assert_eq!(fs::read(directory.0.join("network")).unwrap(), b"candidate");
    }
}
