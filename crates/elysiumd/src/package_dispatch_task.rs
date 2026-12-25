//! Single-use trusted tasks sharing reviewed preparation and candidate execution.
//! The host supplies service adapters; no HTTP route accepts paths or commands.
use crate::{
    auth::{PackageDispatch, SecureRandom, SystemSecureRandom},
    package_activation::{Activation, Service as Adapter},
    package_candidate_runtime::Runtime,
    package_candidate_service::{DispatchSelection, Service},
    package_dispatch_execution::{self as execution, Report, Selection},
    package_dispatch_transport::DeliveryError,
    package_preflight::{Action, Intent},
    package_transaction::{Record, State},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io,
    marker::PhantomData,
    path::{Path, PathBuf},
    rc::Rc,
};

fn invalid(message: &str) -> io::Error {
    io::Error::other(message)
}

fn context() -> io::Result<()> {
    if unsafe { libc::getuid() } != 0
        || unsafe { libc::geteuid() } != 0
        || std::fs::read_dir("/proc/self/task")?.count() != 1
    {
        return Err(invalid(
            "dedicated single-thread root task process required",
        ));
    }
    Ok(())
}

/// Captured code and configured directory identities, without authorization.
/// This object is neither transferable to another thread nor serializable.
pub struct Task {
    runtime: Runtime,
    code: String,
    root: PathBuf,
    selected: DispatchSelection,
    execution: Selection,
    nonce: String,
    owner: u32,
    _thread: PhantomData<Rc<()>>,
}

/// Created only by consuming the original live package.write grant. Once work
/// begins, any error is unconfirmed and requires journal inspection, not retry.
pub struct PendingTask {
    task: Task,
    intent: Intent,
    plan_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum TaskState {
    CandidateReady,
    Succeeded,
    RolledBack,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Terminal {
    pub state: State,
    pub revision: u8,
    pub record_sha256: String,
    pub after_fingerprint: String,
}

/// Output only. Neither this receipt nor its candidate diagnostics can be
/// deserialized into a task, an admission grant or an exported release.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskReceipt {
    schema_version: u8,
    task_id: String,
    plan_id: String,
    intent: Intent,
    state: TaskState,
    candidate: Report,
    transaction: Option<Terminal>,
    transaction_finalized: bool,
    read_only: bool,
    can_execute: bool,
}

impl Task {
    /// Trusted host configuration only. Capture and all filesystem work happen
    /// outside the authentication mutex, before bounded launch initiation.
    pub fn capture(
        source: &File,
        expected: &str,
        root: &Path,
        cache: &Path,
        staging_parent: &Path,
    ) -> io::Result<Self> {
        context()?;
        let selected = Service::open(root)?.pin_dispatch()?;
        let execution = Selection::capture(cache, staging_parent)?;
        let runtime = Runtime::capture(source, expected, expected)?;
        let mut nonce = [0u8; 32];
        SystemSecureRandom.fill(&mut nonce)?;
        Ok(Self {
            runtime,
            code: expected.into(),
            root: root.into(),
            selected,
            execution,
            nonce: nonce.iter().map(|n| format!("{n:02x}")).collect(),
            owner: std::process::id(),
            _thread: PhantomData,
        })
    }

    /// Inside the original auth lock this only copies bounded intent/id fields.
    /// Logout, revoked capability or expiration before initiation is refused.
    pub fn initiate(self, grant: PackageDispatch<'_>) -> Result<PendingTask, DeliveryError> {
        self.validate_context().map_err(DeliveryError::Transport)?;
        grant
            .dispatch(|intent, id| PendingTask {
                task: self,
                intent: Intent {
                    action: intent.action,
                    package: intent.package.clone(),
                },
                plan_id: id.into(),
            })
            .map_err(DeliveryError::Authorization)
    }

    fn validate_context(&self) -> io::Result<()> {
        context()?;
        if self.owner != std::process::id() {
            return Err(invalid("task belongs to another process"));
        }
        Ok(())
    }
}

impl PendingTask {
    /// Candidate-only completion uses the same engine as the existing isolated
    /// receiver for installation, upgrade and removal. It never means installed.
    pub fn complete_isolated(self) -> Result<TaskReceipt, DeliveryError> {
        self.run(None::<(&Activation, &mut NoAdapter)>)
    }

    /// Only the compiled signed rpcd upgrade can enter this active path. The
    /// original coordinator and journal stay locked through verified finalization.
    pub fn complete_rpcd(
        self,
        activation: &Activation,
        adapter: &mut impl Adapter,
    ) -> Result<TaskReceipt, DeliveryError> {
        self.run(Some((activation, adapter)))
    }

    fn run(
        self,
        activation: Option<(&Activation, &mut impl Adapter)>,
    ) -> Result<TaskReceipt, DeliveryError> {
        let PendingTask {
            task,
            intent,
            plan_id,
        } = self;
        let run = || {
            task.validate_context()?;
            if activation.is_some()
                && (intent.action != Action::Upgrade || intent.package != "rpcd")
            {
                return Err(invalid("active task supports only the signed rpcd upgrade"));
            }
            task.execution.validate()?;
            let mut service = Service::open_for_dispatch(&task.root, &task.selected.fingerprint)?;
            let session = service.prepare_reviewed(
                Intent {
                    action: intent.action,
                    package: intent.package.clone(),
                },
                &plan_id,
            )?;
            let (candidate, transaction) = if let Some((activation, adapter)) = activation {
                let (candidate, release) = execution::execute_rpcd(
                    session,
                    task.runtime,
                    task.execution,
                    &task.nonce,
                    &plan_id,
                    &task.code,
                )?;
                let terminal = service.activate_rpcd(&release, activation, adapter)?;
                (candidate, Some(terminal))
            } else {
                (
                    execution::execute(
                        session,
                        task.runtime,
                        task.execution,
                        &task.nonce,
                        &plan_id,
                        &task.code,
                    )?,
                    None,
                )
            };
            receipt(plan_id, intent, candidate, transaction)
        };
        run().map_err(DeliveryError::Unconfirmed)
    }
}

// Never instantiated or invoked; makes candidate-only completion use the same
// generic task engine without manufacturing an active adapter.
struct NoAdapter;
impl Adapter for NoAdapter {
    fn stop(&mut self) -> io::Result<()> {
        unreachable!()
    }
    fn start(&mut self, _: &str) -> io::Result<()> {
        unreachable!()
    }
    fn check_health(&mut self, _: &str) -> io::Result<()> {
        unreachable!()
    }
}

fn receipt(
    plan_id: String,
    intent: Intent,
    candidate: Report,
    transaction: Option<Record>,
) -> io::Result<TaskReceipt> {
    let (state, transaction) = if let Some(record) = transaction {
        if plan_id != format!("tx-{}", record.plan.digest())
            || !candidate.matches_transaction(&record)
            || record.plan.action != intent.action
            || record.plan.package != intent.package
        {
            return Err(invalid("task result differs from the original transaction"));
        }
        let state = match record.state {
            State::Succeeded => TaskState::Succeeded,
            State::RolledBack => TaskState::RolledBack,
            _ => return Err(invalid("task has no verified terminal state")),
        };
        let terminal = Terminal::from_record(record)?;
        (state, Some(terminal))
    } else {
        (TaskState::CandidateReady, None)
    };
    Ok(TaskReceipt {
        schema_version: 1,
        task_id: plan_id.clone(),
        plan_id,
        intent,
        state,
        candidate,
        transaction_finalized: transaction.is_some(),
        transaction,
        read_only: true,
        can_execute: false,
    })
}

impl Terminal {
    pub(crate) fn from_record(record: Record) -> io::Result<Self> {
        Ok(Self {
            state: record.state,
            revision: record.revision,
            record_sha256: record.digest(),
            after_fingerprint: record
                .after_fingerprint
                .ok_or_else(|| invalid("terminal fingerprint missing"))?,
        })
    }

    pub(crate) fn matches(&self, record: &Record) -> bool {
        self.state == record.state
            && self.revision == record.revision
            && self.record_sha256 == record.digest()
            && Some(&self.after_fingerprint) == record.after_fingerprint.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package_transaction::{BackupBinding, ServiceObservationBinding, WorkloadBinding};

    fn applying() -> Record {
        let plan = serde_json::from_value(serde_json::json!({"action":"upgrade","package":"rpcd","beforeFingerprint":"a".repeat(64),
            "changes":[{"action":"upgrade","package":"rpcd","fromVersion":"1-r1","toVersion":"2-r1"}]})).unwrap();
        let first = Record::prepared(plan).unwrap();
        let id = first.plan.digest();
        first
            .bind_backup(BackupBinding {
                manifest_sha256: "b".repeat(64),
                plan_sha256: id.clone(),
                scope: "candidateFilesOnly".into(),
                service_observation: Some(ServiceObservationBinding {
                    file_sha256: "c".repeat(64),
                    plan_sha256: id.clone(),
                    bytes: 100,
                    scope: "persistentProcdObservationOnly".into(),
                }),
            })
            .unwrap()
            .applying_with_workload(WorkloadBinding {
                schema_version: 1,
                plan_sha256: id,
                run_id: "d".repeat(64),
                boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
                cgroup_device: 1,
                cgroup_inode: 2,
            })
            .unwrap()
    }
    fn candidate(record: &Record) -> Report {
        serde_json::from_value(serde_json::json!({"workload":record.workload,"admittedRecordSha256":record.digest(),
            "runtimeSha256":"e".repeat(64),"runtimeDevice":1,"runtimeInode":2,"kernelQuiescent":true,"payloadStopped":true,
            "candidateUnmounted":true,"recoveryUnmounted":true,"installedChanges":0,"upgradedChanges":1,"transactionFinalized":false,"canExecute":false})).unwrap()
    }
    fn output(original: &Record, terminal: Option<Record>) -> io::Result<TaskReceipt> {
        receipt(
            format!("tx-{}", original.plan.digest()),
            Intent {
                action: Action::Upgrade,
                package: "rpcd".into(),
            },
            candidate(original),
            terminal,
        )
    }
    #[test]
    fn candidate_completion_never_claims_active_installation_and_terminals_keep_durable_identity() {
        let applying = applying();
        let candidate = output(&applying, None).unwrap();
        assert_eq!(candidate.state, TaskState::CandidateReady);
        assert!(!candidate.transaction_finalized);
        assert_eq!(candidate.task_id, candidate.plan_id);
        assert!(output(&applying, Some(applying.clone())).is_err());
        let recovery = applying.next(State::RecoveryRequired, None).unwrap();
        assert!(output(&applying, Some(recovery.clone())).is_err());
        for (state, fingerprint, expected) in [
            (State::Succeeded, "f".repeat(64), TaskState::Succeeded),
            (
                State::RolledBack,
                applying.plan.before_fingerprint.clone(),
                TaskState::RolledBack,
            ),
        ] {
            let terminal = recovery.next(state, Some(fingerprint)).unwrap();
            let result = output(&applying, Some(terminal.clone())).unwrap();
            assert_eq!(result.state, expected);
            assert!(result.transaction_finalized && result.read_only && !result.can_execute);
            assert_eq!(result.transaction.unwrap().record_sha256, terminal.digest());
        }
    }
    #[test]
    fn worker_receipt_cannot_replace_a_different_admission_or_recovery_record() {
        let applying = applying();
        let candidate = candidate(&applying);
        let terminal = applying
            .next(State::Succeeded, Some("f".repeat(64)))
            .unwrap();
        let summary = Terminal::from_record(terminal.clone()).unwrap();
        assert!(candidate.matches_direct_terminal(&terminal));
        assert!(summary.matches(&terminal));

        let mut other_admission = terminal;
        other_admission.previous_digest = Some("e".repeat(64));
        assert!(!candidate.matches_direct_terminal(&other_admission));
        assert!(!summary.matches(&other_admission));

        let recovery = applying.next(State::RecoveryRequired, None).unwrap();
        let recovered = recovery
            .next(State::RolledBack, Some(applying.plan.before_fingerprint))
            .unwrap();
        assert!(!candidate.matches_direct_terminal(&recovered));
        assert!(!summary.matches(&recovered));
    }

    #[test]
    fn another_task_or_workload_cannot_supply_a_successful_result() {
        let applying = applying();
        let terminal = applying
            .next(State::Succeeded, Some("f".repeat(64)))
            .unwrap();
        let mut foreign = terminal.clone();
        foreign.workload.as_mut().unwrap().run_id = "e".repeat(64);
        assert!(output(&applying, Some(foreign)).is_err());
        assert!(
            receipt(
                format!("tx-{}", "f".repeat(64)),
                Intent {
                    action: Action::Upgrade,
                    package: "rpcd".into()
                },
                candidate(&applying),
                Some(terminal.clone())
            )
            .is_err()
        );
        assert!(
            receipt(
                format!("tx-{}", applying.plan.digest()),
                Intent {
                    action: Action::Remove,
                    package: "rpcd".into()
                },
                candidate(&applying),
                Some(terminal)
            )
            .is_err()
        );
    }
}
