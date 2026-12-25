//! Journal-bound inputs for private reconstruction, not active-system recovery.
//! Retains all three locks and cannot change or clear the transaction state.
use crate::{
    package_backup::{Backup, Receipt as BackupReceipt},
    package_service_state::{
        Comparison, Snapshot,
        store::{Binding, Stored},
    },
    package_transaction::State,
    package_transaction_store::Store,
};
use serde::Serialize;
use std::{io, path::Path};

pub struct RecoveryInputs<'a> {
    journal: &'a mut Store,
    quiescence: Option<&'a crate::package_workload::Quiescent>,
    record_digest: String,
    backup: Backup,
    services: Stored,
    poisoned: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Receipt {
    pub scope: &'static str,
    pub record_sha256: String,
    pub backup: BackupReceipt,
    pub service_observation: Binding,
    pub can_execute: bool,
}

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

impl<'a> RecoveryInputs<'a> {
    pub(crate) fn open(journal: &'a mut Store, backup: &Path, services: &Path) -> io::Result<Self> {
        Self::open_inner(journal, None, backup, services)
    }
    pub(crate) fn open_quiescent(
        journal: &'a mut Store,
        proof: &'a crate::package_workload::Quiescent,
        backup: &Path,
        services: &Path,
    ) -> io::Result<Self> {
        Self::open_inner(journal, Some(proof), backup, services)
    }
    fn open_inner(
        journal: &'a mut Store,
        quiescence: Option<&'a crate::package_workload::Quiescent>,
        backup: &Path,
        services: &Path,
    ) -> io::Result<Self> {
        let record = journal.verified_latest()?;
        if record.state != State::RecoveryRequired
            || record.workload.is_some() != quiescence.is_some()
        {
            return Err(invalid("journal does not require recovery"));
        }
        if let Some(proof) = quiescence {
            proof.verify(&record)?;
        }
        let binding = record
            .backup
            .as_ref()
            .ok_or_else(|| invalid("file baseline missing"))?;
        let service = binding
            .service_observation
            .as_ref()
            .ok_or_else(|| invalid("service baseline missing"))?;
        let backup = Backup::open(backup, &binding.manifest_sha256, &binding.plan_sha256)
            .map_err(invalid)?;
        let services =
            Stored::open(services, &service.file_sha256, &service.plan_sha256).map_err(invalid)?;
        if services.binding().bytes != service.bytes {
            return Err(invalid("service baseline size mismatch"));
        }
        let mut inputs = Self {
            journal,
            quiescence,
            record_digest: record.digest(),
            backup,
            services,
            poisoned: false,
        };
        inputs.validate()?;
        Ok(inputs)
    }

    /// Cooperative locks do not prevent unrelated privileged writes; re-read
    /// history and both baseline contents on each use. Failure ends this scope.
    fn validate(&mut self) -> io::Result<()> {
        if self.poisoned {
            return Err(invalid("recovery inputs require reopen"));
        }
        let result = (|| {
            let record = self.journal.verified_latest()?;
            if record.state != State::RecoveryRequired
                || record.workload.is_some() != self.quiescence.is_some()
                || record.digest() != self.record_digest
            {
                return Err(invalid("recovery journal changed"));
            }
            if let Some(proof) = self.quiescence {
                proof.verify(&record)?;
            }
            self.backup.verified_receipt().map_err(invalid)?;
            self.services.validate().map_err(invalid)
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    pub fn receipt(&mut self) -> io::Result<Receipt> {
        self.validate()?;
        Ok(Receipt {
            scope: "journalBoundPrivateReconstructionOnly",
            record_sha256: self.record_digest.clone(),
            backup: self.backup.receipt(),
            service_observation: self.services.binding(),
            can_execute: false,
        })
    }

    /// Only creates a fresh private destination. Never overwrites an existing
    /// root; a failed/partial destination is retained for diagnosis, not removed.
    pub fn reconstruct(&mut self, destination: &Path) -> io::Result<BackupReceipt> {
        self.validate()?;
        let receipt = self
            .backup
            .reconstruct(destination)
            .map_err(invalid)
            .inspect_err(|_| self.poisoned = true)?;
        self.validate()?;
        Ok(receipt)
    }

    /// An observation comparison is not a health check or a replay definition.
    pub fn compare_services(&mut self, observed: &Snapshot) -> io::Result<Comparison> {
        self.validate()?;
        let comparison = self
            .services
            .snapshot()
            .map_err(invalid)?
            .compare(observed)
            .map_err(invalid)?;
        self.validate()?;
        Ok(comparison)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        package_preflight::Action,
        package_transaction::{ChangeAction, Plan, PlannedChange},
    };
    use std::{
        fs::{self, File},
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };
    struct Fixture {
        root: PathBuf,
        plan: Plan,
    }
    impl Fixture {
        fn new(state: State, services: bool) -> Self {
            let base = std::env::var_os("ELYSIUM_BACKUP_TEST_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let root = base.join(format!(
                "recovery-inputs-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            let plan = Plan {
                action: Action::Install,
                package: "sample".into(),
                before_fingerprint: "a".repeat(64),
                changes: vec![PlannedChange {
                    action: ChangeAction::Install,
                    package: "sample".into(),
                    from_version: None,
                    to_version: Some("1-r0".into()),
                }],
            };
            let source = root.join("source");
            fs::create_dir(&source).unwrap();
            fs::write(source.join("data"), b"original").unwrap();
            let backup = Backup::capture(
                &File::open(source).unwrap(),
                &root.join("backup"),
                plan.digest(),
                ["data".into()].into(),
            )
            .unwrap();
            let observed = Snapshot::parse(&plan.digest(), b"{}").unwrap();
            let stored = Stored::create(&root.join("services"), &observed).unwrap();
            let mut journal = Store::create(&root.join("journal"), plan.clone()).unwrap();
            journal
                .bind_recovery(&backup, services.then_some(&stored))
                .unwrap();
            match state {
                State::Prepared => (),
                State::Cancelled => {
                    journal.reconcile_interruption().unwrap();
                }
                _ => {
                    journal.record_applying(&plan.before_fingerprint).unwrap();
                    if state == State::RecoveryRequired {
                        journal.reconcile_interruption().unwrap();
                    }
                    if state == State::Succeeded {
                        journal.record_verified_success("b".repeat(64)).unwrap();
                    }
                }
            }
            Self { root, plan }
        }
        fn journal(&self) -> Store {
            Store::open(&self.root.join("journal")).unwrap()
        }
        fn inputs<'a>(&self, store: &'a mut Store) -> io::Result<RecoveryInputs<'a>> {
            store.recovery_inputs(&self.root.join("backup"), &self.root.join("services"))
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn joint_reconstruction_holds_locks_preserves_gate_and_refuses_overwrite() {
        let f = Fixture::new(State::RecoveryRequired, true);
        let mut journal = f.journal();
        let digest = journal.latest().digest();
        let mut inputs = f.inputs(&mut journal).unwrap();
        let receipt = inputs.receipt().unwrap();
        assert_eq!(receipt.record_sha256, digest);
        assert!(!receipt.can_execute);
        assert!(Store::open(&f.root.join("journal")).is_err());
        assert!(
            Stored::open(
                &f.root.join("services"),
                &receipt.service_observation.file_sha256,
                &f.plan.digest()
            )
            .is_err()
        );
        let observed = Snapshot::parse(&f.plan.digest(), b"{}").unwrap();
        let compared = inputs.compare_services(&observed).unwrap();
        assert!(compared.matches_except_process_ids);
        assert!(!compared.health_verified);
        let destination = f.root.join("restored");
        inputs.reconstruct(&destination).unwrap();
        assert_eq!(fs::read(destination.join("data")).unwrap(), b"original");
        assert!(inputs.reconstruct(&destination).is_err());
        assert!(inputs.receipt().is_err());
        drop(inputs);
        assert_eq!(journal.latest().digest(), digest);
        assert_eq!(journal.latest().revision, 4);
        assert!(journal.record_applying(&f.plan.before_fingerprint).is_err());
        assert_eq!(fs::read(destination.join("data")).unwrap(), b"original");
    }

    #[test]
    fn incomplete_or_nonrecovery_records_cannot_open_reconstruction_scope() {
        for state in [
            State::Prepared,
            State::Applying,
            State::Cancelled,
            State::Succeeded,
        ] {
            let f = Fixture::new(state, true);
            let mut journal = f.journal();
            let digest = journal.latest().digest();
            assert!(f.inputs(&mut journal).is_err());
            assert_eq!(journal.latest().digest(), digest);
        }
        let f = Fixture::new(State::RecoveryRequired, false);
        assert!(f.inputs(&mut f.journal()).is_err());
    }

    #[test]
    fn changed_inputs_after_open_reject_before_any_destination_write() {
        for path in [
            "services/service-state.json",
            "backup/00000.bin",
            "journal/004.json",
        ] {
            let f = Fixture::new(State::RecoveryRequired, true);
            let mut journal = f.journal();
            let mut inputs = f.inputs(&mut journal).unwrap();
            let original = fs::read(f.root.join(path)).unwrap();
            fs::write(f.root.join(path), b"corrupt").unwrap();
            let dest = f.root.join("restored");
            assert!(inputs.reconstruct(&dest).is_err());
            assert!(!dest.exists());
            fs::write(f.root.join(path), original).unwrap();
            assert!(inputs.reconstruct(&dest).is_err());
            assert!(!dest.exists());
        }
    }

    #[test]
    fn substituted_observation_and_corrupt_journal_rejected_on_open() {
        let f = Fixture::new(State::RecoveryRequired, true);
        let mut journal = f.journal();
        let other = Stored::create(
            &f.root.join("other"),
            &Snapshot::parse(&f.plan.digest(), br#"{"added":{}}"#).unwrap(),
        )
        .unwrap();
        drop(other);
        assert!(
            journal
                .recovery_inputs(&f.root.join("backup"), &f.root.join("other"))
                .is_err()
        );
        let inputs = f.inputs(&mut journal).unwrap();
        drop(inputs);
        fs::write(f.root.join("journal/004.json"), b"corrupt").unwrap();
        assert!(f.inputs(&mut journal).is_err());
    }

    #[test]
    fn coordinator_retains_global_lock_and_entire_history_without_clearing_recovery() {
        use crate::package_coordinator::Coordinator;
        let f = Fixture::new(State::RecoveryRequired, true);
        let root = f.root.join("coordinator");
        let mut coordinator = Coordinator::initialize(&root).unwrap();
        let id = format!("tx-{}", f.plan.digest());
        fs::rename(f.root.join("journal"), root.join(&id)).unwrap();
        let before = coordinator.inspect().unwrap();
        let receipt = coordinator
            .with_recovery_inputs(
                &id,
                &f.root.join("backup"),
                &f.root.join("services"),
                |inputs| {
                    assert!(Coordinator::open(&root).is_err());
                    assert!(Store::open(&root.join(&id)).is_err());
                    inputs.reconstruct(&f.root.join("coordinated"))?;
                    inputs.receipt()
                },
            )
            .unwrap();
        assert!(!receipt.can_execute);
        assert_eq!(coordinator.inspect().unwrap(), before);
        assert_eq!(
            fs::read(f.root.join("coordinated/data")).unwrap(),
            b"original"
        );
        assert!(coordinator.begin(f.plan.clone()).is_err());
    }

    #[test]
    fn coordinator_checks_unrelated_histories_before_and_after_callback() {
        use crate::package_coordinator::Coordinator;
        for damage in [
            "unreconciled",
            "corrupt-before",
            "corrupt-after",
            "extra-after",
            "replace-after",
        ] {
            let f = Fixture::new(State::RecoveryRequired, true);
            let root = f.root.join("coordinator");
            let mut coordinator = Coordinator::initialize(&root).unwrap();
            let id = format!("tx-{}", f.plan.digest());
            fs::rename(f.root.join("journal"), root.join(&id)).unwrap();
            let mut other = f.plan.clone();
            other.before_fingerprint = "c".repeat(64);
            let sibling = root.join(format!("tx-{}", other.digest()));
            let mut journal = Store::create(&sibling, other).unwrap();
            if damage != "unreconciled" {
                journal.reconcile_interruption().unwrap();
            }
            drop(journal);
            if damage == "corrupt-before" {
                fs::write(sibling.join("002.json"), b"corrupt").unwrap();
            }
            let mut invoked = false;
            let result = coordinator.with_recovery_inputs(
                &id,
                &f.root.join("backup"),
                &f.root.join("services"),
                |inputs| {
                    invoked = true;
                    if damage == "corrupt-after" {
                        fs::write(sibling.join("002.json"), b"corrupt")?;
                    }
                    if damage == "extra-after" {
                        fs::write(root.join("unexpected"), b"partial")?;
                    }
                    if damage == "replace-after" {
                        fs::rename(&sibling, f.root.join("old-sibling"))?;
                        fs::create_dir(&sibling)?;
                        fs::set_permissions(&sibling, fs::Permissions::from_mode(0o700))?;
                    }
                    inputs.receipt()
                },
            );
            assert!(result.is_err());
            assert_eq!(invoked, damage.ends_with("after"));
            assert!(coordinator.inspect().is_err());
            assert_eq!(
                Store::open(&root.join(&id)).unwrap().latest().state,
                State::RecoveryRequired
            );
        }
    }
}
