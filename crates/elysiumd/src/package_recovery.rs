//! Startup journal reconciliation and authenticated, read-only recovery status.
//! This gate never invokes APK, reconstructs files, or resumes a transaction.
use serde::Serialize;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryStatus {
    pub schema_version: u8,
    pub status: &'static str,
    pub transactions: usize,
    pub cancelled: usize,
    pub succeeded: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub rolled_back: usize,
    pub recovery_required: usize,
    pub incomplete: usize,
    pub read_only: bool,
    pub can_execute: bool,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

pub trait RecoveryProvider: Send + Sync {
    fn status(&self) -> Result<RecoveryStatus, &'static str>;
    fn operation_history(&self) -> Result<OperationHistory, &'static str> {
        Err("package_recovery_unconfigured")
    }
    fn release_status(&self) -> Result<ReleaseStatus, &'static str> {
        Err("package_release_unconfigured")
    }
    fn task_status(&self, id: &str) -> Result<Option<PackageTaskStatus>, &'static str> {
        let history = self.operation_history()?;
        Ok(history
            .operations
            .into_iter()
            .find(|operation| operation.id == id)
            .map(|operation| PackageTaskStatus::from_record(operation.id, operation.state)))
    }
    fn task_list(&self) -> Result<PackageTaskList, &'static str> {
        PackageTaskList::observe(None, self.operation_history())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
enum TaskState {
    #[cfg(target_os = "linux")]
    Running,
    Succeeded,
    RolledBack,
    Unconfirmed,
    Cancelled,
    RecoveryRequired,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
enum TaskSource {
    #[cfg(target_os = "linux")]
    Queue,
    Journal,
}

/// The journal describes durable outcomes. Only the original live queue can
/// say a task is running. Neither source exposes internal recovery inputs.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageTaskStatus {
    schema_version: u8,
    task_id: String,
    state: TaskState,
    source: TaskSource,
    read_only: bool,
    can_execute: bool,
}

impl PackageTaskStatus {
    fn new(task_id: String, state: TaskState, source: TaskSource) -> Self {
        Self {
            schema_version: 1,
            task_id,
            state,
            source,
            read_only: true,
            can_execute: false,
        }
    }

    fn from_record(task_id: String, state: crate::package_transaction::State) -> Self {
        use crate::package_transaction::State;
        let state = match state {
            State::Succeeded => TaskState::Succeeded,
            State::RolledBack => TaskState::RolledBack,
            State::Cancelled => TaskState::Cancelled,
            State::RecoveryRequired => TaskState::RecoveryRequired,
            State::Prepared | State::Applying => TaskState::Unconfirmed,
        };
        Self::new(task_id, state, TaskSource::Journal)
    }
}

/// Null is unavailable, whereas an empty array is a verified empty window.
/// Separate sources avoid turning a locked/corrupt journal into a clean history.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct TaskWindow {
    capacity: usize,
    tasks: Option<Vec<PackageTaskStatus>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageTaskList {
    schema_version: u8,
    read_only: bool,
    can_execute: bool,
    queue: TaskWindow,
    journal: TaskWindow,
}

impl PackageTaskList {
    fn observe(
        queue: Option<Vec<PackageTaskStatus>>,
        history: Result<OperationHistory, &'static str>,
    ) -> Result<Self, &'static str> {
        let journal = history.ok().map(|history| {
            history
                .operations
                .into_iter()
                .map(|operation| PackageTaskStatus::from_record(operation.id, operation.state))
                .collect::<Vec<_>>()
        });
        for (tasks, capacity) in [(&queue, 16), (&journal, 256)] {
            if let Some(tasks) = tasks {
                let mut ids = std::collections::BTreeSet::new();
                if tasks.len() > capacity
                    || tasks.iter().any(|task| {
                        !crate::package_plan_review::valid_id(&task.task_id)
                            || !ids.insert(&task.task_id)
                    })
                {
                    return Err("package_tasks_unavailable");
                }
            }
        }
        if queue.is_none() && journal.is_none() {
            return Err("package_tasks_unavailable");
        }
        Ok(Self {
            schema_version: 1,
            read_only: true,
            can_execute: false,
            queue: TaskWindow {
                capacity: 16,
                tasks: queue,
            },
            journal: TaskWindow {
                capacity: 256,
                tasks: journal,
            },
        })
    }
}

/// Use the original queue in the dispatcher's process. Its read never waits
/// for candidate completion or takes the worker's transaction locks.
#[cfg(target_os = "linux")]
pub struct TaskStatusProvider {
    queue: std::sync::Arc<crate::package_task_queue::Queue>,
    recovery: std::sync::Arc<dyn RecoveryProvider>,
}

#[cfg(target_os = "linux")]
impl TaskStatusProvider {
    pub fn new(
        queue: std::sync::Arc<crate::package_task_queue::Queue>,
        recovery: std::sync::Arc<dyn RecoveryProvider>,
    ) -> Self {
        Self { queue, recovery }
    }
}

#[cfg(target_os = "linux")]
impl RecoveryProvider for TaskStatusProvider {
    fn status(&self) -> Result<RecoveryStatus, &'static str> {
        self.recovery.status()
    }
    fn operation_history(&self) -> Result<OperationHistory, &'static str> {
        self.recovery.operation_history()
    }
    fn release_status(&self) -> Result<ReleaseStatus, &'static str> {
        self.recovery.release_status()
    }

    fn task_list(&self) -> Result<PackageTaskList, &'static str> {
        use crate::package_task_queue::TaskStatus;
        let snapshots = self
            .queue
            .recent()
            .map_err(|_| "package_tasks_unavailable")?;
        let tasks = snapshots
            .into_iter()
            .map(|snapshot| {
                let state = match snapshot.state {
                    TaskStatus::Running => TaskState::Running,
                    TaskStatus::Succeeded => TaskState::Succeeded,
                    TaskStatus::RolledBack => TaskState::RolledBack,
                    TaskStatus::Unconfirmed => TaskState::Unconfirmed,
                };
                PackageTaskStatus::new(snapshot.task_id, state, TaskSource::Queue)
            })
            .collect();
        // A journal read uses the original nonblocking lock. Do not reconcile,
        // retry or replace queue observations with potentially stale history.
        PackageTaskList::observe(Some(tasks), self.recovery.operation_history())
    }

    fn task_status(&self, id: &str) -> Result<Option<PackageTaskStatus>, &'static str> {
        use crate::package_task_queue::TaskStatus;
        let Some(snapshot) = self
            .queue
            .status(id)
            .map_err(|_| "package_task_unavailable")?
        else {
            return self.recovery.task_status(id);
        };
        let state = match snapshot.state {
            TaskStatus::Running => TaskState::Running,
            TaskStatus::Succeeded => TaskState::Succeeded,
            TaskStatus::RolledBack => TaskState::RolledBack,
            TaskStatus::Unconfirmed => {
                if let Ok(Some(status)) = self.recovery.task_status(id)
                    && status.state != TaskState::Unconfirmed
                {
                    return Ok(Some(status));
                }
                TaskState::Unconfirmed
            }
        };
        Ok(Some(PackageTaskStatus::new(
            snapshot.task_id,
            state,
            TaskSource::Queue,
        )))
    }
}

/// Durable version selection. This does not infer process health or finalize APK history.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseStatus {
    pub schema_version: u8,
    pub active_release: String,
    pub pending_release: Option<String>,
    pub read_only: bool,
    pub can_execute: bool,
}

/// Validated durable bookkeeping for the console, without execution authority.
/// Records have no timestamps; their order never represents recency or progress.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OperationHistory {
    pub schema_version: u8,
    pub read_only: bool,
    pub can_execute: bool,
    pub operations: Vec<Operation>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Operation {
    pub id: String,
    pub action: crate::package_preflight::Action,
    pub package: String,
    pub state: crate::package_transaction::State,
    pub change_count: usize,
    pub target_change: Option<TargetChange>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetChange {
    pub action: crate::package_transaction::ChangeAction,
    pub from_version: Option<String>,
    pub to_version: Option<String>,
}

#[cfg(target_os = "linux")]
impl Operation {
    fn from_record(id: String, record: &crate::package_transaction::Record) -> Self {
        let target_change = record
            .plan
            .changes
            .iter()
            .find(|change| change.package == record.plan.package)
            .map(|change| TargetChange {
                action: change.action,
                from_version: change.from_version.clone(),
                to_version: change.to_version.clone(),
            });
        Self {
            id,
            action: record.plan.action,
            package: record.plan.package.clone(),
            state: record.state,
            change_count: record.plan.changes.len(),
            target_change,
        }
    }
}

pub struct DisabledRecovery;
impl RecoveryProvider for DisabledRecovery {
    fn status(&self) -> Result<RecoveryStatus, &'static str> {
        Err("package_recovery_unconfigured")
    }
}

#[cfg(target_os = "linux")]
pub struct StartupRecovery {
    coordinator: std::sync::Mutex<crate::package_coordinator::Coordinator>,
    workload_recovery: bool,
}

/// Submission mode releases the startup lock before any worker can launch.
/// Queries reacquire it briefly and never reconcile or stop an active task.
#[cfg(target_os = "linux")]
pub struct ReopeningRecovery {
    path: std::path::PathBuf,
    root: std::fs::File,
    workload_recovery: bool,
}

#[cfg(target_os = "linux")]
impl ReopeningRecovery {
    pub fn from_startup(startup: StartupRecovery, path: &std::path::Path) -> std::io::Result<Self> {
        let root = crate::package_candidate_resources::open_directory(path)?;
        startup
            .coordinator
            .lock()
            .map_err(|_| std::io::Error::other("recovery unavailable"))?
            .verify_root(&root)?;
        Ok(Self {
            path: path.into(),
            root,
            workload_recovery: startup.workload_recovery,
        })
    }

    fn snapshot(&self) -> Result<StartupRecovery, &'static str> {
        let coordinator = crate::package_coordinator::Coordinator::open(&self.path)
            .map_err(|_| "package_recovery_unavailable")?;
        coordinator
            .verify_root(&self.root)
            .map_err(|_| "package_recovery_unavailable")?;
        Ok(StartupRecovery {
            coordinator: std::sync::Mutex::new(coordinator),
            workload_recovery: self.workload_recovery,
        })
    }
}

#[cfg(target_os = "linux")]
impl RecoveryProvider for ReopeningRecovery {
    fn status(&self) -> Result<RecoveryStatus, &'static str> {
        self.snapshot()?.status()
    }

    fn operation_history(&self) -> Result<OperationHistory, &'static str> {
        self.snapshot()?.operation_history()
    }
}

#[cfg(target_os = "linux")]
impl StartupRecovery {
    /// Only opens a provisioned persistent root. Missing or corrupt history is
    /// not recreated. Retain this object for the entire service lifetime.
    pub fn open(path: &std::path::Path) -> std::io::Result<Self> {
        Self::open_inner(path, false)
    }
    /// Explicit service configuration only. Stops only verified owned workloads
    /// before listening; authenticated status remains strictly observational.
    pub fn open_with_workloads(path: &std::path::Path) -> std::io::Result<Self> {
        Self::open_inner(path, true)
    }
    fn open_inner(path: &std::path::Path, workload_recovery: bool) -> std::io::Result<Self> {
        let mut coordinator = crate::package_coordinator::Coordinator::open(path)?;
        // The volatile cgroup root is recreated after boot only under explicit
        // configuration and after the persistent journal root has been verified.
        let _workload_root = if workload_recovery {
            Some(crate::package_workload::provision_root()?)
        } else {
            None
        };
        if workload_recovery {
            coordinator.reconcile_kernel_workloads()?;
        } else {
            coordinator.reconcile()?;
        }
        Ok(Self {
            coordinator: std::sync::Mutex::new(coordinator),
            workload_recovery,
        })
    }
}

#[cfg(target_os = "linux")]
pub struct ReleaseStatusProvider {
    recovery: std::sync::Arc<dyn RecoveryProvider>,
    observer: crate::package_activation::Observer,
}

#[cfg(target_os = "linux")]
impl ReleaseStatusProvider {
    /// Trusted service selection only. Release reads work independently of
    /// journal provisioning, and retain the selected original directory.
    pub fn open(
        root: &std::path::Path,
        recovery: std::sync::Arc<dyn RecoveryProvider>,
    ) -> std::io::Result<Self> {
        Ok(Self {
            recovery,
            observer: crate::package_activation::Observer::open(root)?,
        })
    }
}

#[cfg(target_os = "linux")]
impl RecoveryProvider for ReleaseStatusProvider {
    fn release_status(&self) -> Result<ReleaseStatus, &'static str> {
        self.observer
            .status()
            .map_err(|_| "package_release_unavailable")
    }

    fn status(&self) -> Result<RecoveryStatus, &'static str> {
        self.recovery.status()
    }

    fn operation_history(&self) -> Result<OperationHistory, &'static str> {
        self.recovery.operation_history()
    }

    fn task_status(&self, id: &str) -> Result<Option<PackageTaskStatus>, &'static str> {
        self.recovery.task_status(id)
    }
    fn task_list(&self) -> Result<PackageTaskList, &'static str> {
        self.recovery.task_list()
    }
}

#[cfg(target_os = "linux")]
impl RecoveryProvider for StartupRecovery {
    fn operation_history(&self) -> Result<OperationHistory, &'static str> {
        let coordinator = self
            .coordinator
            .lock()
            .map_err(|_| "package_recovery_unavailable")?;
        // Reuse the same complete history and optional quiescence proofs as the
        // aggregate endpoint. Never read a lone latest JSON or skip bad entries.
        let operations = if self.workload_recovery {
            coordinator.inspect_quiescent_projected(Operation::from_record)
        } else {
            coordinator.inspect_projected(Operation::from_record)
        }
        .map_err(|_| "package_recovery_unavailable")?;
        Ok(OperationHistory {
            schema_version: 1,
            read_only: true,
            can_execute: false,
            operations,
        })
    }

    fn status(&self) -> Result<RecoveryStatus, &'static str> {
        use crate::package_transaction::State;
        let coordinator = self
            .coordinator
            .lock()
            .map_err(|_| "package_recovery_unavailable")?;
        let records = if self.workload_recovery {
            coordinator.inspect_quiescent_workloads()
        } else {
            coordinator.inspect()
        }
        .map_err(|_| "package_recovery_unavailable")?;
        let mut report = RecoveryStatus {
            schema_version: 1,
            status: "noOutstandingTransactions",
            transactions: records.len(),
            cancelled: 0,
            succeeded: 0,
            rolled_back: 0,
            recovery_required: 0,
            incomplete: 0,
            read_only: true,
            can_execute: false,
        };
        for (_, state) in records {
            match state {
                State::Cancelled => report.cancelled += 1,
                State::Succeeded => report.succeeded += 1,
                State::RolledBack => report.rolled_back += 1,
                State::RecoveryRequired => report.recovery_required += 1,
                State::Prepared | State::Applying => report.incomplete += 1,
            }
        }
        if report.recovery_required > 0 || report.incomplete > 0 {
            report.status = "recoveryRequired";
        }
        Ok(report)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{
        package_coordinator::Coordinator,
        package_preflight::Action,
        package_transaction::{ChangeAction, Plan, PlannedChange, State},
        package_transaction_store::Store,
    };
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    #[test]
    fn task_list_distinguishes_verified_empty_history_from_locked_or_corrupt_history() {
        let f = Fixture::new();
        drop(Coordinator::initialize(&f.root()).unwrap());
        let provider =
            ReopeningRecovery::from_startup(StartupRecovery::open(&f.root()).unwrap(), &f.root())
                .unwrap();
        let empty = serde_json::to_value(provider.task_list().unwrap()).unwrap();
        assert!(empty["queue"]["tasks"].is_null());
        assert_eq!(empty["journal"]["tasks"], serde_json::json!([]));
        let value = plan("a");
        let id = format!("tx-{}", value.digest());
        let path = f.root().join(&id);
        drop(Store::create(&path, value).unwrap());
        let writer = Coordinator::open(&f.root()).unwrap();
        assert!(provider.task_list().is_err());
        drop(writer);
        let list = serde_json::to_value(provider.task_list().unwrap()).unwrap();
        assert_eq!(list["journal"]["tasks"][0]["taskId"], id);
        assert_eq!(list["journal"]["tasks"][0]["state"], "unconfirmed");
        assert_eq!(list["journal"]["tasks"][0]["source"], "journal");
        assert_eq!(Store::open(&path).unwrap().latest().state, State::Prepared);
        fs::write(path.join("001.json"), b"broken").unwrap();
        assert!(provider.task_list().is_err());
    }

    #[test]
    fn release_status_works_without_a_configured_recovery_journal() {
        let fixture = Fixture::new();
        let activation = crate::package_activation::Activation::open(&fixture.0).unwrap();
        activation.initialize("v1").unwrap();
        let provider =
            ReleaseStatusProvider::open(&fixture.0, std::sync::Arc::new(DisabledRecovery)).unwrap();
        assert_eq!(provider.release_status().unwrap().active_release, "v1");
        assert_eq!(
            provider.status().err(),
            Some("package_recovery_unconfigured")
        );
        assert_eq!(
            provider.operation_history().err(),
            Some("package_recovery_unconfigured")
        );
    }

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let base = std::env::var_os("ELYSIUM_BACKUP_TEST_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let path = base.join(format!(
                "recovery-startup-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
        fn root(&self) -> PathBuf {
            self.0.join("transactions")
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn plan(marker: &str) -> Plan {
        Plan {
            action: Action::Install,
            package: "test-package".into(),
            before_fingerprint: marker.repeat(64),
            changes: vec![PlannedChange {
                action: ChangeAction::Install,
                package: "test-package".into(),
                from_version: None,
                to_version: Some("1-r1".into()),
            }],
        }
    }
    #[test]
    fn reopening_releases_idle_lock_preserves_prepared_and_rejects_replaced_root() {
        let f = Fixture::new();
        drop(Coordinator::initialize(&f.root()).unwrap());
        let startup = StartupRecovery::open(&f.root()).unwrap();
        let provider = ReopeningRecovery::from_startup(startup, &f.root()).unwrap();
        let writer = Coordinator::open(&f.root()).unwrap();
        assert!(provider.status().is_err());
        drop(writer);
        assert_eq!(provider.status().unwrap().transactions, 0);
        let plan = plan("a");
        let journal = f.root().join(format!("tx-{}", plan.digest()));
        drop(Store::create(&journal, plan).unwrap());
        assert_eq!(provider.status().unwrap().incomplete, 1);
        assert_eq!(
            provider.operation_history().unwrap().operations[0].state,
            State::Prepared
        );
        assert_eq!(
            Store::open(&journal).unwrap().latest().state,
            State::Prepared
        );
        fs::rename(f.root(), f.0.join("original-root")).unwrap();
        drop(Coordinator::initialize(&f.root()).unwrap());
        assert!(provider.status().is_err());
    }

    #[test]
    fn startup_cancels_prepared_blocks_applying_and_holds_exclusive_root() {
        let f = Fixture::new();
        drop(Coordinator::initialize(&f.root()).unwrap());
        for (marker, applying) in [("a", false), ("b", true)] {
            let plan = plan(marker);
            let mut store = Store::create(
                &f.root().join(format!("tx-{}", plan.digest())),
                plan.clone(),
            )
            .unwrap();
            if applying {
                store.record_applying(&plan.before_fingerprint).unwrap();
            }
        }
        let gate = StartupRecovery::open(&f.root()).unwrap();
        let report = gate.status().unwrap();
        assert_eq!(
            (
                report.transactions,
                report.cancelled,
                report.recovery_required,
                report.incomplete
            ),
            (2, 1, 1, 0)
        );
        assert_eq!(report.status, "recoveryRequired");
        assert!(!report.can_execute);
        assert!(StartupRecovery::open(&f.root()).is_err());
        let path = f.root().join(format!("tx-{}", plan("b").digest()));
        let before = fs::read_dir(&path).unwrap().count();
        gate.status().unwrap();
        let history = gate.operation_history().unwrap();
        assert_eq!(history.operations.len(), 2);
        assert!(history.read_only && !history.can_execute);
        assert!(history.operations.iter().all(|operation| {
            operation.package == "test-package"
                && operation.change_count == 1
                && operation
                    .target_change
                    .as_ref()
                    .unwrap()
                    .to_version
                    .as_deref()
                    == Some("1-r1")
        }));
        assert_eq!(
            history
                .operations
                .iter()
                .filter(|op| op.state == State::Cancelled)
                .count(),
            1
        );
        assert_eq!(
            history
                .operations
                .iter()
                .filter(|op| op.state == State::RecoveryRequired)
                .count(),
            1
        );
        let encoded = serde_json::to_value(history).unwrap();
        assert_eq!(fs::read_dir(&path).unwrap().count(), before);
        drop(gate);
        let reopened = StartupRecovery::open(&f.root()).unwrap();
        assert_eq!(reopened.status().unwrap().recovery_required, 1);
        assert_eq!(
            serde_json::to_value(reopened.operation_history().unwrap()).unwrap(),
            encoded
        );
        assert_eq!(fs::read_dir(&path).unwrap().count(), before);
    }
    #[test]
    fn corrupt_history_prevents_any_startup_transition_and_reads_fail_closed() {
        let f = Fixture::new();
        drop(Coordinator::initialize(&f.root()).unwrap());
        let plan = plan("c");
        let path = f.root().join(format!("tx-{}", plan.digest()));
        drop(Store::create(&path, plan).unwrap());
        fs::write(f.root().join("unfinished"), b"partial").unwrap();
        assert!(StartupRecovery::open(&f.root()).is_err());
        assert_eq!(Store::open(&path).unwrap().latest().state, State::Prepared);
        fs::remove_file(f.root().join("unfinished")).unwrap();
        let gate = StartupRecovery::open(&f.root()).unwrap();
        fs::write(path.join("001.json"), b"corrupt").unwrap();
        assert_eq!(gate.status().err(), Some("package_recovery_unavailable"));
        assert_eq!(
            gate.operation_history().err(),
            Some("package_recovery_unavailable")
        );
    }
    #[test]
    fn startup_never_recreates_missing_roots_or_follows_links() {
        let f = Fixture::new();
        assert!(StartupRecovery::open(&f.root()).is_err());
        assert!(!f.root().exists());
        drop(Coordinator::initialize(&f.root()).unwrap());
        symlink(f.root(), f.0.join("alias")).unwrap();
        assert!(StartupRecovery::open(&f.0.join("alias")).is_err());
        let gate = StartupRecovery::open(&f.root()).unwrap();
        let report = gate.status().unwrap();
        assert_eq!(report.status, "noOutstandingTransactions");
        assert_eq!(report.transactions, 0);
        assert!(!report.can_execute);
        assert!(gate.operation_history().unwrap().operations.is_empty());
    }

    #[test]
    fn operation_history_preserves_completed_upgrade_and_absent_target_changes() {
        let f = Fixture::new();
        drop(Coordinator::initialize(&f.root()).unwrap());
        let mut upgrade = plan("d");
        upgrade.action = Action::Upgrade;
        upgrade.changes[0].action = ChangeAction::Upgrade;
        upgrade.changes[0].from_version = Some("1-r1".into());
        upgrade.changes[0].to_version = Some("2@vendor".into());
        let id = format!("tx-{}", upgrade.digest());
        let mut store = Store::create(&f.root().join(&id), upgrade.clone()).unwrap();
        store.record_applying(&upgrade.before_fingerprint).unwrap();
        store.record_verified_success("e".repeat(64)).unwrap();
        drop(store);

        let mut indirect = plan("f");
        indirect.package = "requested-package".into();
        let indirect_id = format!("tx-{}", indirect.digest());
        drop(Store::create(&f.root().join(&indirect_id), indirect).unwrap());
        let gate = StartupRecovery::open(&f.root()).unwrap();
        let history = gate.operation_history().unwrap();
        let completed = history.operations.iter().find(|op| op.id == id).unwrap();
        assert_eq!(completed.state, State::Succeeded);
        assert_eq!(completed.action, Action::Upgrade);
        let change = completed.target_change.as_ref().unwrap();
        assert_eq!(change.from_version.as_deref(), Some("1-r1"));
        assert_eq!(change.to_version.as_deref(), Some("2@vendor"));
        let indirect = history
            .operations
            .iter()
            .find(|op| op.id == indirect_id)
            .unwrap();
        assert_eq!(indirect.package, "requested-package");
        assert_eq!(indirect.state, State::Cancelled);
        assert!(indirect.target_change.is_none());

        // A damaged predecessor invalidates the whole list, including otherwise
        // intact operations. Reading never repairs or drops the bad operation.
        fs::write(f.root().join(id).join("001.json"), b"corrupt predecessor").unwrap();
        assert_eq!(
            gate.operation_history().err(),
            Some("package_recovery_unavailable")
        );
    }
}
