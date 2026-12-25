//! Cooperative service-wide preparation lock and durable admission checks.
//! Trusted candidate scopes retain locks; no active-system writer or HTTP authority.
use crate::{
    package_backup::Backup,
    package_native_lock::NativeApkLock,
    package_transaction::{Plan, Record, State, fingerprint},
    package_transaction_store::{Store, directory},
};
use std::{
    fs::{self, File},
    io,
    os::fd::AsRawFd,
    path::Path,
};

pub struct Coordinator {
    root: File,
    active: Option<(String, Store)>,
    poisoned: bool,
}

/// A preparation scope retains both locks, in coordinator -> native APK order.
/// Dropping it releases the native lock but leaves Prepared history for explicit
/// cancellation/restart reconciliation. Only this fresh scope can enter the
/// prepared candidate callback; reopening history never recreates this scope.
pub struct Preparation<'a> {
    coordinator: &'a mut Coordinator,
    native: NativeApkLock,
}

impl Preparation<'_> {
    /// Observe the original held transaction, never a caller-selected path or
    /// a reopened/receipt-derived journal. The outer preparation poisons itself
    /// on any failure and keeps its native/global locks and partial evidence.
    pub(crate) fn journal_demand(
        &mut self,
    ) -> io::Result<crate::package_transaction_budget::Demand> {
        self.validate()?;
        let (name, store) = self
            .coordinator
            .active
            .as_mut()
            .ok_or_else(|| invalid("missing preparation"))?;
        store.verify_location(&self.coordinator.root, name)?;
        store.remaining_demand()
    }

    /// Product preparation only. A failed phase cannot be retried through this
    /// live scope, even if no journal binding was published. Preserve all files
    /// and Prepared history for explicit reconciliation after reopening.
    pub(crate) fn prepare_resources<T>(
        &mut self,
        operation: impl FnOnce(&mut Self, &Plan) -> io::Result<T>,
    ) -> io::Result<T> {
        let plan = self.validated_plan()?;
        let result = operation(self, &plan).and_then(|value| {
            self.validate()?;
            Ok(value)
        });
        result.inspect_err(|_| self.coordinator.poisoned = true)
    }

    /// Observation for fixed service orchestration, while the original locks remain held.
    pub(crate) fn validated_plan(&mut self) -> io::Result<Plan> {
        self.validate()?;
        Ok(self
            .coordinator
            .current()
            .ok_or_else(|| invalid("missing preparation"))?
            .plan
            .clone())
    }
    pub fn validate(&mut self) -> io::Result<()> {
        let result = (|| {
            if self.coordinator.poisoned {
                return Err(invalid("preparation requires reopen"));
            }
            self.native.validate()?;
            let observed = crate::package_preflight::state().map_err(invalid)?;
            self.native.validate()?;
            let record = self
                .coordinator
                .current()
                .ok_or_else(|| invalid("missing preparation"))?;
            if record.state != State::Prepared || record.plan.before_fingerprint != observed {
                return Err(invalid("package state changed during preparation"));
            }
            Ok(())
        })();
        if result.is_err() {
            self.coordinator.poisoned = true;
        }
        result
    }

    pub fn bind_backup(&mut self, backup: &Backup) -> io::Result<()> {
        self.validate()?;
        self.coordinator.bind_backup(backup)?;
        self.validate()
    }

    pub fn bind_recovery(
        &mut self,
        backup: &Backup,
        services: &crate::package_service_state::store::Stored,
    ) -> io::Result<()> {
        self.validate()?;
        self.coordinator.bind_recovery(backup, services)?;
        self.validate()
    }

    /// Consume a fresh preparation while retaining the original APK lock, all
    /// journal locks and both recovery baselines through trusted candidate work.
    /// The caller must separately establish its private sandbox, resource limits,
    /// artifact trust and descendant cleanup. This grants no live-root authority.
    /// Success leaves Applying: candidate completion is not system activation.
    pub fn with_isolated_candidate<T>(
        mut self,
        backup_path: &Path,
        services_path: &Path,
        operation: impl FnOnce(&Plan) -> io::Result<T>,
    ) -> io::Result<T> {
        self.validate()?;
        let native = &self.native;
        self.coordinator.with_fresh_candidate(
            backup_path,
            services_path,
            |plan| {
                native.validate()?;
                let state = crate::package_preflight::state().map_err(invalid)?;
                native.validate()?;
                if state != plan.before_fingerprint {
                    return Err(invalid(
                        "outer package state changed during isolated candidate",
                    ));
                }
                Ok(())
            },
            operation,
        )
    }

    /// Consume the original preparation into kernel-owned candidate work.
    /// Keeps native/global/history/baseline locks throughout admission, callback
    /// and recursive stop. This is not an artifact, sandbox or activation permit.
    pub fn with_owned_candidate<T>(
        mut self,
        backup_path: &Path,
        services_path: &Path,
        operation: impl FnOnce(&Plan, &mut crate::package_workload::Candidate<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        self.with_owned_candidate_retained(backup_path, services_path, operation)
    }
    // Fixed service cleanup still needs the original native lock after stop.
    // Reuse is refused by the original Prepared state check after admission.
    pub(crate) fn with_owned_candidate_retained<T>(
        &mut self,
        backup_path: &Path,
        services_path: &Path,
        operation: impl FnOnce(&Plan, &mut crate::package_workload::Candidate<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        self.validate()?;
        let native = &self.native;
        self.coordinator.with_candidate_mode(
            backup_path,
            services_path,
            true,
            |plan| {
                native.validate()?;
                let state = crate::package_preflight::state().map_err(invalid)?;
                native.validate()?;
                if state != plan.before_fingerprint {
                    return Err(invalid(
                        "outer package state changed during owned candidate",
                    ));
                }
                Ok(())
            },
            |plan, candidate| operation(plan, candidate.expect("owned callback scope")),
        )
    }

    pub(crate) fn finish_mount_scope<T>(
        &mut self,
        plan: &Plan,
        result: io::Result<T>,
    ) -> io::Result<T> {
        let checked = (|| {
            self.native.validate()?;
            let observed = crate::package_preflight::state().map_err(invalid)?;
            self.native.validate()?;
            if observed != plan.before_fingerprint {
                return Err(invalid("package state changed during mount cleanup"));
            }
            self.mount_quiescence()?;
            result
        })();
        checked.inspect_err(|_| self.coordinator.poisoned = true)
    }
    /// Retain a kernel-derived frozen/empty proof through mount cleanup. Before
    /// admission, only the original Prepared record without a workload is safe.
    pub(crate) fn mount_quiescence(
        &mut self,
    ) -> io::Result<Option<crate::package_workload::Quiescent>> {
        self.native.validate()?;
        let (id, store) = self
            .coordinator
            .active
            .as_mut()
            .ok_or_else(|| invalid("original mount preparation missing"))?;
        store.verify_location(&self.coordinator.root, id)?;
        let record = store.verified_latest()?;
        mount_cleanup_proof(&record)
    }

    pub(crate) fn activation_record(&mut self) -> io::Result<Record> {
        self.mount_quiescence()?
            .ok_or_else(|| invalid("activation requires an original owned workload"))?;
        self.coordinator
            .active
            .as_mut()
            .ok_or_else(|| invalid("original activation preparation missing"))?
            .1
            .verified_latest()
    }

    pub(crate) fn bind_file_publication(
        &mut self,
        admitted: &Record,
        publication: &crate::package_file_publication::Publication,
    ) -> io::Result<()> {
        let result = (|| {
            self.native.validate()?;
            let (id, store) = self
                .coordinator
                .active
                .as_mut()
                .ok_or_else(|| invalid("original file publication journal missing"))?;
            store.verify_location(&self.coordinator.root, id)?;
            store.bind_file_publication(admitted, publication)?;
            store.verify_location(&self.coordinator.root, id)?;
            self.native.validate()
        })();
        result.inspect_err(|_| self.coordinator.poisoned = true)
    }

    pub(crate) fn finalize_file_publication(
        &mut self,
        original: &Record,
        publication: &mut crate::package_file_publication::Publication,
        adapter: &mut impl crate::package_activation::Service,
    ) -> io::Result<crate::package_file_publication::Finalized> {
        self.native.validate()?;
        let mut finalized = None;
        self.coordinator.complete_activation(original, |store| {
            finalized = Some(store.finalize_bound_file_publication(publication, adapter)?);
            Ok(())
        })?;
        self.native.validate()?;
        finalized.ok_or_else(|| invalid("original file finalization missing"))
    }

    pub(crate) fn verify_post_file_scope(&mut self) -> io::Result<()> {
        self.native.validate()?;
        let (id, store) = self
            .coordinator
            .active
            .as_mut()
            .ok_or_else(|| invalid("original file scope missing"))?;
        store.verify_location(&self.coordinator.root, id)?;
        let record = store.verified_latest()?;
        if matches!(record.state, State::Succeeded | State::RolledBack) {
            if !store.file_completion_done()? {
                return Err(invalid("file completion is unfinished"));
            }
            crate::package_workload::Quiescent::observe(&record)?.verify(&record)
        } else {
            mount_cleanup_proof(&record).map(|_| ())
        }
    }

    /// Cancellation only. An uncertain scope must be reopened and reconciled.
    pub fn cancel(mut self) -> io::Result<()> {
        self.validate()?;
        self.coordinator.reconcile()?;
        Ok(())
    }
}
fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}
fn mount_cleanup_proof(record: &Record) -> io::Result<Option<crate::package_workload::Quiescent>> {
    match (&record.state, &record.workload) {
        (State::Prepared, None) => Ok(None),
        (State::Applying, Some(_)) => {
            let proof = crate::package_workload::Quiescent::observe(record)?;
            proof.verify(record)?;
            Ok(Some(proof))
        }
        _ => Err(invalid("mount cleanup requires original quiescence")),
    }
}
fn valid_id(id: &str) -> bool {
    id.strip_prefix("tx-").is_some_and(fingerprint)
}

impl Coordinator {
    pub(crate) fn verify_root(&self, expected: &File) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let original = self.root.metadata()?;
        let expected = expected.metadata()?;
        if (original.dev(), original.ino()) != (expected.dev(), expected.ino()) {
            return Err(invalid("configured coordinator root changed"));
        }
        Ok(())
    }
    /// Provisioning only; refuses existing roots rather than resetting their history.
    pub fn initialize(path: &Path) -> io::Result<Self> {
        Self::acquire(path, true)
    }
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::acquire(path, false)
    }
    pub(crate) fn assert_system_update_quiescent(&self) -> io::Result<()> {
        if self.poisoned || self.active.is_some() {
            return Err(invalid("package operation is active"));
        }
        for (_, mut store) in self.scan()? {
            if store.file_completion_pending()?
                || matches!(
                    store.latest().state,
                    State::Prepared | State::Applying | State::RecoveryRequired
                )
            {
                return Err(invalid("finish package recovery before a system update"));
            }
        }
        Ok(())
    }
    fn acquire(path: &Path, create: bool) -> io::Result<Self> {
        let root = directory(path, create)?;
        let mut stats = std::mem::MaybeUninit::<libc::statfs>::uninit();
        if unsafe { libc::fstatfs(root.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if i128::from(unsafe { stats.assume_init() }.f_type) == i128::from(libc::TMPFS_MAGIC) {
            return Err(invalid("volatile coordinator root"));
        }
        let coordinator = Self {
            root,
            active: None,
            poisoned: false,
        };
        coordinator.scan()?; // broken/unknown entries are never silently ignored
        Ok(coordinator)
    }
    fn names(&self) -> io::Result<Vec<String>> {
        let mut names = vec![];
        for entry in fs::read_dir(format!("/proc/self/fd/{}", self.root.as_raw_fd()))? {
            let name = entry?
                .file_name()
                .into_string()
                .map_err(|_| invalid("invalid transaction entry"))?;
            if !valid_id(&name) || names.len() >= 256 {
                return Err(invalid("unknown entry or transaction limit reached"));
            }
            names.push(name);
        }
        names.sort();
        Ok(names)
    }
    fn scan(&self) -> io::Result<Vec<(String, Store)>> {
        self.names()?
            .into_iter()
            .map(|name| {
                let store = Store::open_at(&self.root, &name)?;
                if name != format!("tx-{}", store.latest().plan.digest()) {
                    return Err(invalid("transaction identity mismatch"));
                }
                Ok((name, store))
            })
            .collect()
    }
    fn admit(&self, plan: &Plan) -> io::Result<String> {
        if self.poisoned || self.active.is_some() {
            return Err(invalid("coordinator busy or requires reopen"));
        }
        plan.validate().map_err(invalid)?;
        let id = format!("tx-{}", plan.digest());
        self.admit_id(&id)?;
        Ok(id)
    }
    // History rejection needs no current catalog or native lock. Reuse the same
    // guard before reviewed solving and again before durable publication.
    fn admit_id(&self, id: &str) -> io::Result<()> {
        if self.poisoned || self.active.is_some() {
            return Err(invalid("coordinator busy or requires reopen"));
        }
        let mut history = self.scan()?;
        for (_, store) in &mut history {
            if store.file_completion_pending()? {
                return Err(invalid("unfinished file completion blocks new work"));
            }
        }
        if history.len() >= 256
            || history.iter().any(|(_, s)| {
                matches!(
                    s.latest().state,
                    State::Prepared | State::Applying | State::RecoveryRequired
                )
            })
        {
            return Err(invalid("unresolved transaction blocks new work"));
        }
        if history.iter().any(|(name, _)| name == id) {
            return Err(invalid("plan cannot be replayed"));
        }
        Ok(())
    }

    /// Observe the fixed local APK state while holding both locks. This API
    /// never accepts a caller-supplied fingerprint as proof of the current state.
    pub fn prepare(&mut self, plan: Plan) -> io::Result<Preparation<'_>> {
        self.admit(&plan)?;
        let native = NativeApkLock::acquire()?;
        self.prepare_with_native(plan, native)
    }

    /// Re-solve a reviewed intent under coordinator -> native APK locks and move
    /// that very lock into original preparation. No client Plan, journal entry
    /// before comparison, automatic retry, APK mutation or HTTP authority.
    pub fn prepare_reviewed(
        &mut self,
        intent: crate::package_preflight::Intent,
        expected_plan_id: &str,
    ) -> io::Result<Preparation<'_>> {
        if self.poisoned || self.active.is_some() {
            return Err(invalid("coordinator busy or requires reopen"));
        }
        if !crate::package_plan_review::valid_id(expected_plan_id) {
            return Err(invalid("invalid_reviewed_plan_id"));
        }
        let intent = crate::package_preflight::parse_intent(
            &serde_json::to_vec(&intent).map_err(io::Error::other)?,
        )
        .map_err(invalid)?;
        self.admit_id(expected_plan_id)?;
        let native = NativeApkLock::acquire()?;
        native.validate()?;
        let preflight = crate::package_preflight::local_preflight(intent);
        native.validate()?;
        let plan = crate::package_plan_review::matching_plan(&preflight, expected_plan_id)
            .map_err(invalid)?;
        self.prepare_with_native(plan, native)
    }

    /// Move an already-held native lock into fresh preparation without reopening
    /// it. Callers acquire this coordinator before the native lock. Both plan
    /// admission and the actual local fingerprint are still checked here.
    pub fn prepare_with_native(
        &mut self,
        plan: Plan,
        native: NativeApkLock,
    ) -> io::Result<Preparation<'_>> {
        self.admit(&plan)?;
        native.validate()?;
        let observed = crate::package_preflight::state().map_err(invalid)?;
        native.validate()?;
        if observed != plan.before_fingerprint {
            return Err(invalid("stale package preparation plan"));
        }
        self.begin(plan)?;
        let mut scope = Preparation {
            coordinator: self,
            native,
        };
        scope.validate()?;
        Ok(scope)
    }

    /// Journal primitive only; callers preparing the local APK system use prepare.
    pub fn begin(&mut self, plan: Plan) -> io::Result<String> {
        let id = self.admit(&plan)?;
        let store =
            Store::create_at(&self.root, &id, plan).inspect_err(|_| self.poisoned = true)?;
        self.active = Some((id.clone(), store));
        Ok(id)
    }
    pub fn bind_backup(&mut self, backup: &Backup) -> io::Result<()> {
        if self.poisoned {
            return Err(invalid("coordinator requires reopen"));
        }
        let (_, store) = self
            .active
            .as_mut()
            .ok_or_else(|| invalid("no active transaction"))?;
        store
            .bind_backup(backup)
            .inspect_err(|_| self.poisoned = true)
    }
    pub fn current(&self) -> Option<&Record> {
        self.active.as_ref().map(|(_, s)| s.latest())
    }

    /// Continue only the original owned candidate under the same coordinator
    /// and journal locks. A reopened history or diagnostic report cannot enter.
    pub(crate) fn complete_activation(
        &mut self,
        original: &Record,
        operation: impl FnOnce(&mut Store) -> io::Result<()>,
    ) -> io::Result<Record> {
        if self.poisoned || self.current() != Some(original) {
            return Err(invalid(
                "original candidate coordinator required for activation",
            ));
        }
        let names = self.names()?;
        let id = format!("tx-{}", original.plan.digest());
        let mut histories = Vec::new();
        for name in names.iter().filter(|name| **name != id) {
            let mut store = Store::open_at(&self.root, name)?;
            let record = store.verified_latest()?;
            if *name != format!("tx-{}", record.plan.digest())
                || store.file_completion_pending()?
                || matches!(
                    record.state,
                    State::Prepared | State::Applying | State::RecoveryRequired
                )
            {
                return Err(invalid("unresolved history blocks activation"));
            }
            histories.push((name.clone(), record, store));
        }
        self.poisoned = true;
        let result = (|| {
            let (active_id, store) = self
                .active
                .as_mut()
                .ok_or_else(|| invalid("original journal missing"))?;
            if active_id != &id {
                return Err(invalid("original journal identity changed"));
            }
            store.verify_location(&self.root, &id)?;
            store.verify_activation_admission(original)?;
            operation(store)?;
            store.verify_location(&self.root, &id)?;
            let terminal = store.verified_latest()?;
            if terminal.plan != original.plan
                || terminal.workload != original.workload
                || !matches!(terminal.state, State::Succeeded | State::RolledBack)
            {
                return Err(invalid(
                    "activation did not finalize the original transaction",
                ));
            }
            crate::package_workload::Quiescent::observe(&terminal)?.verify(&terminal)?;
            for (name, record, store) in &mut histories {
                store.verify_location(&self.root, name)?;
                if store.verified_latest()? != *record {
                    return Err(invalid("other history changed during activation"));
                }
            }
            if self.names()? != names {
                return Err(invalid("history inventory changed during activation"));
            }
            Ok(terminal)
        })();
        if result.is_ok() {
            self.poisoned = false;
        }
        result
    }

    pub fn bind_recovery(
        &mut self,
        backup: &Backup,
        services: &crate::package_service_state::store::Stored,
    ) -> io::Result<()> {
        if self.poisoned {
            return Err(invalid("coordinator requires reopen"));
        }
        let (_, store) = self
            .active
            .as_mut()
            .ok_or_else(|| invalid("no active transaction"))?;
        store
            .bind_recovery(backup, Some(services))
            .inspect_err(|_| self.poisoned = true)
    }

    /// Read validated history without changing states or triggering recovery.
    pub fn inspect(&self) -> io::Result<Vec<(String, State)>> {
        self.inspect_projected(|id, record| (id, record.state))
    }

    pub(crate) fn inspect_projected<T>(
        &self,
        project: impl Fn(String, &Record) -> T,
    ) -> io::Result<Vec<T>> {
        if self.poisoned || self.active.is_some() {
            return Err(invalid("coordinator not ready for history inspection"));
        }
        Ok(self
            .scan()?
            .into_iter()
            .map(|(id, store)| project(id, store.latest()))
            .collect())
    }

    /// Explicit restart/preparation cancellation; never retry APK or claim rollback.
    /// Validate all history before transitioning any record.
    pub fn reconcile(&mut self) -> io::Result<Vec<(String, State)>> {
        if self.poisoned {
            return Err(invalid("coordinator requires reopen"));
        }
        self.active.take();
        let mut stores = self.scan().inspect_err(|_| self.poisoned = true)?;
        let mut outcomes = vec![];
        for (name, store) in &mut stores {
            let state = store
                .reconcile_interruption()
                .inspect_err(|_| self.poisoned = true)?;
            outcomes.push((name.clone(), state));
        }
        Ok(outcomes)
    }
    fn recovery_histories(&mut self) -> io::Result<Vec<(String, Store)>> {
        let names = self.names()?;
        let mut stores = Vec::new();
        if let Some((id, mut store)) = self.active.take() {
            store.verify_location(&self.root, &id)?;
            if !names.contains(&id)
                || id != format!("tx-{}", store.verified_latest()?.plan.digest())
            {
                return Err(invalid("active recovery identity changed"));
            }
            stores.push((id, store));
        }
        for name in &names {
            if stores.iter().any(|(id, _)| id == name) {
                continue;
            }
            let mut store = Store::open_at(&self.root, name)?;
            if *name != format!("tx-{}", store.verified_latest()?.plan.digest()) {
                return Err(invalid("recovery history identity changed"));
            }
            stores.push((name.clone(), store));
        }
        stores.sort_by(|a, b| a.0.cmp(&b.0));
        if self.names()? != names {
            return Err(invalid("recovery history set changed"));
        }
        Ok(stores)
    }

    pub(crate) fn with_reconciled_activation<T>(
        &mut self,
        id: &str,
        operation: impl FnOnce(&mut Store) -> io::Result<T>,
    ) -> io::Result<T> {
        if self.poisoned || self.active.is_some() || !valid_id(id) {
            return Err(invalid("activation recovery coordinator unavailable"));
        }
        let mut histories = self.recovery_histories()?;
        let (_, journal) = histories
            .iter_mut()
            .find(|(name, _)| name == id)
            .ok_or_else(|| invalid("activation recovery history missing"))?;
        journal.verify_location(&self.root, id)?;
        let record = journal.verified_latest()?;
        if record.workload.is_none()
            || !matches!(
                record.state,
                State::RecoveryRequired | State::Succeeded | State::RolledBack
            )
        {
            return Err(invalid("activation journal has not been reconciled"));
        }
        crate::package_workload::Quiescent::observe(&record)?;
        let result = operation(journal);
        journal.verify_location(&self.root, id)?;
        result
    }

    /// Recover one private file journal using its durable digest from the
    /// original transaction. The package itself remains RecoveryRequired.
    pub fn restore_private_file_publication(
        &mut self,
        id: &str,
        target: &Path,
        publication_journal: &Path,
    ) -> io::Result<crate::package_file_publication::Report> {
        self.with_reconciled_activation(id, |store| {
            let native = NativeApkLock::acquire()?;
            native.validate()?;
            let report = store.restore_bound_file_publication(target, publication_journal)?;
            native.validate()?;
            Ok(report)
        })
    }

    /// Restore the original selected system parent while retaining the original
    /// journal and native APK locks. Adapter failures preserve recovery state.
    pub fn restore_active_file_publication(
        &mut self,
        id: &str,
        publication_journal: &Path,
        adapter: &mut impl crate::package_activation::Service,
    ) -> io::Result<crate::package_file_publication::Report> {
        self.with_reconciled_activation(id, |store| {
            let native = NativeApkLock::acquire()?;
            native.validate()?;
            let report =
                store.restore_bound_active_file_publication(publication_journal, adapter)?;
            native.validate()?;
            Ok(report)
        })
    }

    pub fn finish_active_file_publication(
        &mut self,
        id: &str,
        publication_journal: &Path,
        adapter: &mut impl crate::package_activation::Service,
    ) -> io::Result<crate::package_file_publication::Finalized> {
        self.with_reconciled_activation(id, |store| {
            let native = NativeApkLock::acquire()?;
            native.validate()?;
            let finalized = store.finish_bound_active_files(publication_journal, adapter, false)?;
            native.validate()?;
            Ok(finalized)
        })
    }

    /// Trusted early startup entry. The adapter represents the consumers held back
    /// by the caller. Recovery discovers only the durable boot-registered journal.
    pub fn resume_active_files_at_boot(
        &mut self,
        publication_root: &Path,
        package: &str,
        adapter: &mut impl crate::package_activation::Service,
    ) -> io::Result<Option<crate::package_file_publication::Finalized>> {
        if self.poisoned || self.active.is_some() {
            return Err(invalid("boot file recovery coordinator unavailable"));
        }
        let mut histories = self.recovery_histories()?;
        let mut pending = None;
        for (id, store) in &mut histories {
            if store.startup_file_recovery_due()? && pending.replace((id, store)).is_some() {
                return Err(invalid("multiple boot file recoveries pending"));
            }
        }
        let Some((id, store)) = pending else {
            return Ok(None);
        };
        store.verify_location(&self.root, id)?;
        if store.verified_latest()?.plan.package != package {
            return Err(invalid(
                "boot file recovery package has no matching service adapter",
            ));
        }
        let native = NativeApkLock::acquire()?;
        native.validate()?;
        let finalized =
            store.finish_bound_active_files(&publication_root.join(id.as_str()), adapter, true)?;
        native.validate()?;
        store.verify_location(&self.root, id)?;
        Ok(Some(finalized))
    }
    /// Explicit startup or completed fresh candidate recovery: validate the complete service run
    /// inventory before signalling, then retain all history locks through kernel
    /// quiescence and durable reconciliation. No APK or file reconstruction.
    pub fn reconcile_kernel_workloads(&mut self) -> io::Result<Vec<(String, State)>> {
        if self.poisoned {
            return Err(invalid("coordinator not ready for workload recovery"));
        }
        let result = (|| {
            let mut stores = self.recovery_histories()?;
            let names = self.names()?;
            let records = stores
                .iter()
                .map(|(_, s)| s.latest().clone())
                .collect::<Vec<_>>();
            crate::package_workload::validate_inventory(&records)?;
            let mut proofs = Vec::new();
            for ((name, store), record) in stores.iter_mut().zip(&records) {
                store.verify_location(&self.root, name)?;
                if store.verified_latest()? != *record {
                    return Err(invalid("workload history changed before startup recovery"));
                }
                proofs.push(if record.workload.is_some() {
                    Some(
                        if matches!(record.state, State::Succeeded | State::RolledBack) {
                            crate::package_workload::Quiescent::observe(record)?
                        } else {
                            crate::package_workload::Quiescent::recover(record)?
                        },
                    )
                } else {
                    None
                });
            }
            let mut outcomes = Vec::new();
            for ((name, store), proof) in stores.iter_mut().zip(&proofs) {
                store.verify_location(&self.root, name)?;
                let state = if matches!(store.latest().state, State::Succeeded | State::RolledBack)
                {
                    store.latest().state
                } else if let Some(proof) = proof {
                    store.reconcile_quiescent(proof)?
                } else {
                    store.reconcile_interruption()?
                };
                outcomes.push((name.clone(), state));
            }
            for ((name, store), proof) in stores.iter_mut().zip(&proofs) {
                store.verify_location(&self.root, name)?;
                let record = store.verified_latest()?;
                if let Some(proof) = proof {
                    proof.verify(&record)?;
                }
            }
            if self.names()? != names {
                return Err(invalid("workload history inventory changed"));
            }
            crate::package_workload::validate_inventory(
                &stores
                    .iter()
                    .map(|(_, s)| s.latest().clone())
                    .collect::<Vec<_>>(),
            )?;
            Ok(outcomes)
        })();
        result.inspect_err(|_| self.poisoned = true)
    }

    /// Authenticated observation performs no signalling or reconciliation.
    pub fn inspect_quiescent_workloads(&self) -> io::Result<Vec<(String, State)>> {
        self.inspect_quiescent_projected(|id, record| (id, record.state))
    }

    pub(crate) fn inspect_quiescent_projected<T>(
        &self,
        project: impl Fn(String, &Record) -> T,
    ) -> io::Result<Vec<T>> {
        if self.poisoned || self.active.is_some() {
            return Err(invalid("coordinator not ready for workload observation"));
        }
        let mut stores = self.scan()?;
        let names = self.names()?;
        let records = stores
            .iter()
            .map(|(_, s)| s.latest().clone())
            .collect::<Vec<_>>();
        crate::package_workload::validate_inventory(&records)?;
        let mut proofs = Vec::new();
        let mut observed = Vec::new();
        for ((name, store), record) in stores.iter_mut().zip(&records) {
            store.verify_location(&self.root, name)?;
            if store.verified_latest()? != *record {
                return Err(invalid("workload history changed during observation"));
            }
            proofs.push(if record.workload.is_some() {
                Some(crate::package_workload::Quiescent::observe(record)?)
            } else {
                None
            });
            observed.push(project(name.clone(), record));
        }
        for (((name, store), record), proof) in stores.iter_mut().zip(&records).zip(&proofs) {
            store.verify_location(&self.root, name)?;
            if store.verified_latest()? != *record {
                return Err(invalid("workload history changed during observation"));
            }
            if let Some(proof) = proof {
                proof.verify(record)?;
            }
        }
        if self.names()? != names {
            return Err(invalid("workload history inventory changed"));
        }
        crate::package_workload::validate_inventory(&records)?;
        Ok(observed)
    }

    /// Load expected digests from verified journal history, not a caller receipt.
    /// A verified candidate backup remains insufficient for live rollback.
    pub fn open_backup(&self, id: &str, backup_path: &Path) -> io::Result<Backup> {
        if self.poisoned || self.active.is_some() || !valid_id(id) {
            return Err(invalid("coordinator not ready for backup inspection"));
        }
        let histories = self.scan()?;
        let store = histories
            .iter()
            .find(|(name, _)| name == id)
            .ok_or_else(|| invalid("transaction missing"))?;
        let binding = store
            .1
            .latest()
            .backup
            .as_ref()
            .ok_or_else(|| invalid("transaction has no backup binding"))?;
        Backup::open(backup_path, &binding.manifest_sha256, &binding.plan_sha256).map_err(invalid)
    }

    // Only the consumed Preparation calls this in production. The validator is
    // private so tests can isolate journal invariants without modifying host APK.
    fn with_fresh_candidate<T>(
        &mut self,
        backup_path: &Path,
        services_path: &Path,
        validate: impl FnMut(&Plan) -> io::Result<()>,
        operation: impl FnOnce(&Plan) -> io::Result<T>,
    ) -> io::Result<T> {
        self.with_candidate_mode(backup_path, services_path, false, validate, |plan, _| {
            operation(plan)
        })
    }
    fn with_candidate_mode<T>(
        &mut self,
        backup_path: &Path,
        services_path: &Path,
        owned: bool,
        mut validate: impl FnMut(&Plan) -> io::Result<()>,
        operation: impl FnOnce(
            &Plan,
            Option<&mut crate::package_workload::Candidate<'_>>,
        ) -> io::Result<T>,
    ) -> io::Result<T> {
        if self.poisoned || self.active.is_none() {
            return Err(invalid("fresh preparation required for candidate"));
        }
        let result = (|| {
            let (id, record) = {
                let (id, store) = self.active.as_mut().unwrap();
                store.verify_location(&self.root, id)?;
                (id.clone(), store.verified_latest()?)
            };
            if record.state != State::Prepared {
                return Err(invalid("fresh candidate requires prepared state"));
            }
            let names = self.names()?;
            let mut histories = Vec::new();
            for name in names.iter().filter(|name| **name != id) {
                let mut store = Store::open_at(&self.root, name)?;
                let history = store.verified_latest()?;
                if *name != format!("tx-{}", history.plan.digest())
                    || store.file_completion_pending()?
                    || matches!(
                        history.state,
                        State::Prepared | State::Applying | State::RecoveryRequired
                    )
                {
                    return Err(invalid("unresolved history blocks fresh candidate"));
                }
                histories.push((name.clone(), history.digest(), store));
            }
            let binding = record
                .backup
                .as_ref()
                .ok_or_else(|| invalid("file baseline missing"))?;
            let service = binding
                .service_observation
                .as_ref()
                .ok_or_else(|| invalid("service baseline missing"))?;
            let backup = Backup::open(backup_path, &binding.manifest_sha256, &binding.plan_sha256)
                .map_err(invalid)?;
            let services = crate::package_service_state::store::Stored::open(
                services_path,
                &service.file_sha256,
                &service.plan_sha256,
            )
            .map_err(invalid)?;
            if services.binding().bytes != service.bytes {
                return Err(invalid("service baseline size mismatch"));
            }
            backup.verified_receipt().map_err(invalid)?;
            services.validate().map_err(invalid)?;
            validate(&record.plan)?;
            let (_, active) = self.active.as_mut().unwrap();
            active.verify_location(&self.root, &id)?;
            if active.verified_latest()?.digest() != record.digest() || self.names()? != names {
                return Err(invalid("preparation changed before candidate"));
            }
            let (_, active) = self.active.as_mut().unwrap();
            let workload = if owned {
                let mut workload = crate::package_workload::Workload::create(&record.plan)?;
                active.record_applying_with_workload(
                    &record.plan.before_fingerprint,
                    workload.binding().clone(),
                )?;
                workload.prepare_sandbox(active)?;
                Some(workload)
            } else {
                active.record_applying(&record.plan.before_fingerprint)?;
                None
            };
            let expected = active.latest().digest();
            // Remain poisoned on unwind; persistent Applying retains ownership
            // for explicit startup recovery, never a reusable execution permit.
            self.poisoned = true;
            let (outcome, proof) = if let Some(workload) = workload {
                let mut candidate = crate::package_workload::Candidate::new(active, workload);
                let outcome = operation(&record.plan, Some(&mut candidate));
                // Stop even when the callback returns an error. Keep the proof
                // pinned through all postconditions and return-value acceptance.
                let proof = candidate.finish()?;
                (outcome, Some(proof))
            } else {
                (operation(&record.plan, None), None)
            };
            validate(&record.plan)?;
            backup.verified_receipt().map_err(invalid)?;
            services.validate().map_err(invalid)?;
            let (_, active) = self.active.as_mut().unwrap();
            active.verify_location(&self.root, &id)?;
            let current = active.verified_latest()?;
            if current.digest() != expected {
                return Err(invalid("active history changed during candidate"));
            }
            if let Some(proof) = &proof {
                proof.verify(&current)?;
            }
            for (name, digest, store) in &mut histories {
                store.verify_location(&self.root, name)?;
                if store.verified_latest()?.digest() != *digest {
                    return Err(invalid("other history changed during candidate"));
                }
            }
            if self.names()? != names {
                return Err(invalid("transaction set changed during candidate"));
            }
            if outcome.is_ok() {
                self.poisoned = false;
            }
            outcome
        })();
        result.inspect_err(|_| self.poisoned = true)
    }

    /// Retain all histories and both recovery baselines while trusted internal
    /// code operates on an already-isolated candidate. This does not transition
    /// Prepared, authorize live writes, grant HTTP authority or claim success.
    /// The dedicated worker owns sandbox admission and descendant cleanup.
    pub fn with_applying_candidate<T>(
        &mut self,
        id: &str,
        backup_path: &Path,
        services_path: &Path,
        operation: impl FnOnce(&Plan) -> io::Result<T>,
    ) -> io::Result<T> {
        if self.poisoned || self.active.is_some() || !valid_id(id) {
            return Err(invalid("coordinator not ready for candidate scope"));
        }
        let result = (|| {
            let mut histories = self.scan()?;
            let original: Vec<_> = histories
                .iter()
                .map(|(name, store)| (name.clone(), store.latest().digest()))
                .collect();
            if histories.iter().any(|(name, store)| {
                name != id
                    && matches!(
                        store.latest().state,
                        State::Prepared | State::Applying | State::RecoveryRequired
                    )
            }) {
                return Err(invalid("another unresolved transaction blocks candidate"));
            }
            let (_, target) = histories
                .iter_mut()
                .find(|(name, _)| name == id)
                .ok_or_else(|| invalid("candidate transaction missing"))?;
            let record = target.verified_latest()?;
            if record.state != State::Applying || record.workload.is_some() {
                return Err(invalid("candidate transaction is not applying"));
            }
            let binding = record
                .backup
                .as_ref()
                .ok_or_else(|| invalid("file baseline missing"))?;
            let service = binding
                .service_observation
                .as_ref()
                .ok_or_else(|| invalid("service baseline missing"))?;
            let backup = Backup::open(backup_path, &binding.manifest_sha256, &binding.plan_sha256)
                .map_err(invalid)?;
            let services = crate::package_service_state::store::Stored::open(
                services_path,
                &service.file_sha256,
                &service.plan_sha256,
            )
            .map_err(invalid)?;
            if services.binding().bytes != service.bytes {
                return Err(invalid("service baseline size mismatch"));
            }
            backup.verified_receipt().map_err(invalid)?;
            services.validate().map_err(invalid)?;
            // Revalidate even when the trusted callback reports failure. Neither
            // an exit code nor this scope may finalize the Applying transaction.
            let outcome = operation(&record.plan);
            backup.verified_receipt().map_err(invalid)?;
            services.validate().map_err(invalid)?;
            for ((name, store), (expected_name, digest)) in histories.iter_mut().zip(&original) {
                store.verify_location(&self.root, name)?;
                if name != expected_name || store.verified_latest()?.digest() != *digest {
                    return Err(invalid(
                        "transaction history changed during candidate scope",
                    ));
                }
            }
            if self.names()?
                != original
                    .into_iter()
                    .map(|(name, _)| name)
                    .collect::<Vec<_>>()
            {
                return Err(invalid("transaction set changed during candidate scope"));
            }
            outcome
        })();
        result.inspect_err(|_| self.poisoned = true)
    }

    /// Internal, coordinated private reconstruction. The callback cannot retain
    /// the borrowed inputs or mutate this coordinator while all history is held.
    /// No transition, live write, service replay, or package authority is granted.
    pub fn with_recovery_inputs<T>(
        &mut self,
        id: &str,
        backup: &Path,
        services: &Path,
        operation: impl FnOnce(&mut crate::package_recovery_inputs::RecoveryInputs<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        self.with_recovery_inputs_inner(id, backup, services, false, operation)
    }

    /// Explicit kernel-verified recovery of an owned workload. Retains all history
    /// locks while verifying and stopping the recorded cgroup, reconciling, and
    /// privately reconstructing. Does not activate services or remove groups.
    pub fn with_owned_recovery_inputs<T>(
        &mut self,
        id: &str,
        backup: &Path,
        services: &Path,
        operation: impl FnOnce(&mut crate::package_recovery_inputs::RecoveryInputs<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        self.with_recovery_inputs_inner(id, backup, services, true, operation)
    }

    fn with_recovery_inputs_inner<T>(
        &mut self,
        id: &str,
        backup: &Path,
        services: &Path,
        owned: bool,
        operation: impl FnOnce(&mut crate::package_recovery_inputs::RecoveryInputs<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        if self.poisoned || self.active.is_some() || !valid_id(id) {
            return Err(invalid("coordinator not ready for recovery"));
        }
        let result = (|| {
            let mut histories = self.scan()?;
            if histories.iter().any(|(name, s)| {
                matches!(s.latest().state, State::Prepared | State::Applying)
                    && !(owned && name == id && s.latest().state == State::Applying)
            }) {
                return Err(invalid("history requires startup reconciliation"));
            }
            let proof = if owned {
                let (_, target) = histories
                    .iter_mut()
                    .find(|(name, _)| name == id)
                    .ok_or_else(|| invalid("recovery transaction missing"))?;
                target.verify_location(&self.root, id)?;
                let record = target.verified_latest()?;
                let proof = crate::package_workload::Quiescent::recover(&record)?;
                target.reconcile_quiescent(&proof)?;
                Some(proof)
            } else {
                None
            };
            let original: Vec<_> = histories
                .iter()
                .map(|(name, s)| (name.clone(), s.latest().digest()))
                .collect();
            let (_, target) = histories
                .iter_mut()
                .find(|(name, _)| name == id)
                .ok_or_else(|| invalid("recovery transaction missing"))?;
            let mut inputs = if let Some(proof) = proof.as_ref() {
                target.quiescent_recovery_inputs(proof, backup, services)?
            } else {
                target.recovery_inputs(backup, services)?
            };
            let outcome = operation(&mut inputs);
            inputs.receipt()?;
            drop(inputs);
            for ((name, store), (expected_name, digest)) in histories.iter_mut().zip(&original) {
                store.verify_location(&self.root, name)?;
                if name != expected_name || store.verified_latest()?.digest() != *digest {
                    return Err(invalid("transaction history changed during recovery"));
                }
            }
            if self.names()?
                != original
                    .into_iter()
                    .map(|(name, _)| name)
                    .collect::<Vec<_>>()
            {
                return Err(invalid("transaction set changed during recovery"));
            }
            outcome
        })();
        result.inspect_err(|_| self.poisoned = true)
    }
}

#[cfg(test)]
mod candidate_tests {
    use super::*;
    use crate::package_service_state::{Snapshot, store::Stored};
    use std::{
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };
    struct Fixture {
        root: PathBuf,
        plan: Plan,
    }
    impl Fixture {
        fn new(state: State, bound: bool) -> Self {
            let base = std::env::var_os("ELYSIUM_BACKUP_TEST_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let root = base.join(format!(
                "candidate-scope-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            let plan:Plan=serde_json::from_value(serde_json::json!({"action":"install","package":"sample","beforeFingerprint":"a".repeat(64),"changes":[{"action":"install","package":"sample","fromVersion":null,"toVersion":"1-r0"}]})).unwrap();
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
            let snapshot = Snapshot::parse(&plan.digest(), b"{}").unwrap();
            let services = Stored::create(&root.join("services"), &snapshot).unwrap();
            let mut coordinator = Coordinator::initialize(&root.join("journal")).unwrap();
            coordinator.begin(plan.clone()).unwrap();
            if bound {
                coordinator.bind_recovery(&backup, &services).unwrap();
            }
            drop(coordinator);
            let mut journal =
                Store::open(&root.join("journal").join(format!("tx-{}", plan.digest()))).unwrap();
            if state != State::Prepared {
                journal.record_applying(&plan.before_fingerprint).unwrap();
            }
            if state == State::RecoveryRequired {
                journal.reconcile_interruption().unwrap();
            }
            Self { root, plan }
        }
        fn id(&self) -> String {
            format!("tx-{}", self.plan.digest())
        }
        fn open(&self) -> Coordinator {
            Coordinator::open(&self.root.join("journal")).unwrap()
        }
        fn run<T>(
            &self,
            c: &mut Coordinator,
            f: impl FnOnce(&Plan) -> io::Result<T>,
        ) -> io::Result<T> {
            c.with_applying_candidate(
                &self.id(),
                &self.root.join("backup"),
                &self.root.join("services"),
                f,
            )
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
    #[test]
    fn system_update_refuses_unfinished_package_history_without_reconciliation() {
        for state in [State::Prepared, State::Applying, State::RecoveryRequired] {
            let f = Fixture::new(state, true);
            let c = f.open();
            let before = c.inspect().unwrap();
            assert!(c.assert_system_update_quiescent().is_err());
            assert_eq!(c.inspect().unwrap(), before);
        }
        let f = Fixture::new(State::Prepared, true);
        fs::remove_dir_all(f.root.join("journal").join(f.id())).unwrap();
        f.open().assert_system_update_quiescent().unwrap();
    }
    #[test]
    fn activation_cannot_adopt_reopened_or_prepared_history() {
        for attach_prepared in [false, true] {
            let f = Fixture::new(State::Prepared, true);
            let mut coordinator = f.open();
            let store = Store::open(&f.root.join("journal").join(f.id())).unwrap();
            let original = store.latest().clone();
            if attach_prepared {
                coordinator.active = Some((f.id(), store));
            } else {
                drop(store);
            }
            let called = std::cell::Cell::new(false);
            assert!(
                coordinator
                    .complete_activation(&original, |_| {
                        called.set(true);
                        Ok(())
                    })
                    .is_err()
            );
            assert!(!called.get());
            drop(coordinator);
            assert_eq!(
                Store::open(&f.root.join("journal").join(f.id()))
                    .unwrap()
                    .latest(),
                &original
            );
        }
    }
    #[test]
    fn reviewed_admission_refuses_retained_history_before_native_or_catalog_access() {
        for state in [State::Prepared, State::Applying, State::RecoveryRequired] {
            let f = Fixture::new(state, true);
            let mut coordinator = f.open();
            let original = coordinator.inspect().unwrap();
            let intent = crate::package_preflight::Intent {
                action: f.plan.action,
                package: f.plan.package.clone(),
            };
            assert_eq!(
                coordinator
                    .prepare_reviewed(intent, &f.id())
                    .err()
                    .unwrap()
                    .to_string(),
                "unresolved transaction blocks new work"
            );
            assert_eq!(coordinator.inspect().unwrap(), original);
        }
        let f = Fixture::new(State::Prepared, true);
        let mut coordinator = f.open();
        assert_eq!(
            coordinator.reconcile().unwrap(),
            vec![(f.id(), State::Cancelled)]
        );
        let intent = crate::package_preflight::Intent {
            action: f.plan.action,
            package: f.plan.package.clone(),
        };
        assert_eq!(
            coordinator
                .prepare_reviewed(intent, &f.id())
                .err()
                .unwrap()
                .to_string(),
            "plan cannot be replayed"
        );
        assert_eq!(
            coordinator.inspect().unwrap(),
            vec![(f.id(), State::Cancelled)]
        );
    }

    #[test]
    fn mount_cleanup_requires_prepared_or_owned_quiescent_history() {
        let prepared = Fixture::new(State::Prepared, true);
        let mut store = Store::open(&prepared.root.join("journal").join(prepared.id())).unwrap();
        assert!(mount_cleanup_proof(store.latest()).unwrap().is_none());
        assert_eq!(store.reconcile_interruption().unwrap(), State::Cancelled);
        assert!(mount_cleanup_proof(store.latest()).is_err());
        for state in [State::Applying, State::RecoveryRequired] {
            let f = Fixture::new(state, true);
            let store = Store::open(&f.root.join("journal").join(f.id())).unwrap();
            assert!(mount_cleanup_proof(store.latest()).is_err());
        }
    }
    #[test]
    fn owned_history_cannot_reenter_candidate_or_recovery_without_quiescence() {
        let f = Fixture::new(State::Prepared, true);
        let path = f.root.join("journal").join(f.id());
        let mut journal = Store::open(&path).unwrap();
        journal
            .record_applying_with_workload(
                &f.plan.before_fingerprint,
                crate::package_transaction::WorkloadBinding {
                    schema_version: 1,
                    plan_sha256: f.plan.digest(),
                    run_id: "d".repeat(64),
                    boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
                    cgroup_device: 28,
                    cgroup_inode: 42,
                },
            )
            .unwrap();
        let original = journal.latest().clone();
        drop(journal);
        let startup = crate::package_recovery::StartupRecovery::open(&f.root.join("journal"));
        assert!(startup.err().unwrap().to_string().contains("quiescence"));
        assert_eq!(Store::open(&path).unwrap().latest(), &original);

        let mut c = f.open();
        let mut called = false;
        assert!(
            f.run(&mut c, |_| {
                called = true;
                Ok(())
            })
            .is_err()
        );
        assert!(!called);
        drop(c);
        assert_eq!(Store::open(&path).unwrap().latest(), &original);
        // Synthetic future history checks that a recovery state alone still
        // cannot bypass ownership admission, even with valid real baselines.
        let recovery = original.next(State::RecoveryRequired, None).unwrap();
        let record = path.join("004.json");
        fs::write(
            &record,
            serde_json::to_vec(&serde_json::json!({"record":recovery,"digest":recovery.digest()}))
                .unwrap(),
        )
        .unwrap();
        fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).unwrap();
        let mut c = f.open();
        let mut called = false;
        assert!(
            c.with_recovery_inputs(
                &f.id(),
                &f.root.join("backup"),
                &f.root.join("services"),
                |_| {
                    called = true;
                    Ok(())
                }
            )
            .is_err()
        );
        assert!(!called);
        drop(c);
        assert_eq!(Store::open(&path).unwrap().latest(), &recovery);
    }

    #[test]
    fn candidate_scope_holds_all_locks_and_failure_preserves_applying() {
        let f = Fixture::new(State::Applying, true);
        let mut c = f.open();
        let before = c.inspect().unwrap();
        let record = Store::open(&f.root.join("journal").join(f.id()))
            .unwrap()
            .latest()
            .clone();
        let binding = record.backup.unwrap();
        let digests = (
            binding.manifest_sha256,
            binding.service_observation.unwrap().file_sha256,
        );
        assert_eq!(
            f.run(&mut c, |plan| {
                assert_eq!(plan.digest(), f.plan.digest());
                assert_eq!(
                    Coordinator::open(&f.root.join("journal"))
                        .err()
                        .unwrap()
                        .kind(),
                    io::ErrorKind::WouldBlock
                );
                assert_eq!(
                    Store::open(&f.root.join("journal").join(f.id()))
                        .err()
                        .unwrap()
                        .kind(),
                    io::ErrorKind::WouldBlock
                );
                let binding = &digests;
                assert!(Backup::open(&f.root.join("backup"), &binding.0, &plan.digest()).is_err());
                assert!(
                    Stored::open(&f.root.join("services"), &binding.1, &plan.digest()).is_err()
                );
                Ok(42)
            })
            .unwrap(),
            42
        );
        assert_eq!(c.inspect().unwrap(), before);
        assert!(
            f.run(&mut c, |_| Err::<(), _>(io::Error::other(
                "injected stage failure"
            )))
            .is_err()
        );
        assert!(f.run(&mut c, |_| Ok(())).is_err());
        drop(c);
        assert_eq!(f.open().inspect().unwrap(), before);
    }
    #[test]
    fn candidate_scope_rejects_wrong_state_unbound_other_history_and_changed_baseline() {
        for (state, bound) in [
            (State::Prepared, true),
            (State::RecoveryRequired, true),
            (State::Applying, false),
        ] {
            let f = Fixture::new(state, bound);
            let mut c = f.open();
            let mut called = false;
            assert!(
                f.run(&mut c, |_| {
                    called = true;
                    Ok(())
                })
                .is_err()
            );
            assert!(!called);
        }
        let f = Fixture::new(State::Applying, true);
        let mut other = f.plan.clone();
        other.before_fingerprint = "b".repeat(64);
        drop(
            Store::create(
                &f.root
                    .join("journal")
                    .join(format!("tx-{}", other.digest())),
                other,
            )
            .unwrap(),
        );
        let mut c = f.open();
        let mut called = false;
        assert!(
            f.run(&mut c, |_| {
                called = true;
                Ok(())
            })
            .is_err()
        );
        assert!(!called);
        drop(c);
        let f = Fixture::new(State::Applying, true);
        let mut c = f.open();
        assert!(
            f.run(&mut c, |_| {
                fs::write(f.root.join("services/service-state.json"), b"changed")?;
                Ok(())
            })
            .is_err()
        );
        assert!(c.inspect().is_err());
        drop(c);
        assert_eq!(f.open().inspect().unwrap(), vec![(f.id(), State::Applying)]);
    }
    fn fresh_fixture(f: &Fixture) -> Coordinator {
        let mut c = f.open();
        let store = Store::open_at(&c.root, &f.id()).unwrap();
        c.active = Some((f.id(), store));
        c
    }
    #[test]
    fn recovery_collection_retains_active_and_other_history_locks() {
        let f = Fixture::new(State::Prepared, true);
        let mut other = f.plan.clone();
        other.before_fingerprint = "c".repeat(64);
        let other_id = format!("tx-{}", other.digest());
        let other_path = f.root.join("journal").join(&other_id);
        let mut old = Store::create(&other_path, other).unwrap();
        old.reconcile_interruption().unwrap();
        drop(old);
        let mut c = fresh_fixture(&f);
        let held = c.recovery_histories().unwrap();
        assert_eq!(held.len(), 2);
        assert!(c.active.is_none());
        for id in [f.id(), other_id] {
            assert_eq!(
                Store::open(&f.root.join("journal").join(id))
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::WouldBlock
            );
        }
        assert_eq!(
            Coordinator::open(&f.root.join("journal"))
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        drop(held);
        assert!(Store::open(&other_path).is_ok());
        assert!(Coordinator::open(&f.root.join("journal")).is_err());
    }
    #[test]
    fn recovery_collection_rejects_replaced_active_history_before_kernel_work() {
        let f = Fixture::new(State::Prepared, true);
        let mut c = fresh_fixture(&f);
        let original = f.root.join("journal").join(f.id());
        let moved = f.root.join("original-held");
        fs::rename(&original, &moved).unwrap();
        drop(Store::create(&original, f.plan.clone()).unwrap());
        assert!(c.reconcile_kernel_workloads().is_err());
        assert!(c.poisoned);
        assert_eq!(
            Store::open(&original).unwrap().latest().state,
            State::Prepared
        );
        assert_eq!(Store::open(&moved).unwrap().latest().state, State::Prepared);
        assert!(Coordinator::open(&f.root.join("journal")).is_err());
    }
    #[test]
    fn fresh_candidate_consumes_prepared_state_and_holds_joint_inputs() {
        let f = Fixture::new(State::Prepared, true);
        let mut c = fresh_fixture(&f);
        let binding = c.current().unwrap().backup.clone().unwrap();
        let calls = std::cell::Cell::new(0);
        assert_eq!(
            c.with_fresh_candidate(
                &f.root.join("backup"),
                &f.root.join("services"),
                |plan| {
                    assert_eq!(plan.digest(), f.plan.digest());
                    calls.set(calls.get() + 1);
                    Ok(())
                },
                |plan| {
                    assert!(Coordinator::open(&f.root.join("journal")).is_err());
                    assert!(Store::open(&f.root.join("journal").join(f.id())).is_err());
                    assert!(
                        Backup::open(
                            &f.root.join("backup"),
                            &binding.manifest_sha256,
                            &plan.digest()
                        )
                        .is_err()
                    );
                    assert!(
                        Stored::open(
                            &f.root.join("services"),
                            &binding.service_observation.as_ref().unwrap().file_sha256,
                            &plan.digest()
                        )
                        .is_err()
                    );
                    Ok(42)
                }
            )
            .unwrap(),
            42
        );
        assert_eq!(calls.get(), 2);
        assert_eq!(c.current().unwrap().state, State::Applying);
        assert!(
            c.with_fresh_candidate(
                &f.root.join("backup"),
                &f.root.join("services"),
                |_| Ok(()),
                |_| -> io::Result<()> { panic!("replayed candidate") }
            )
            .is_err()
        );
        drop(c);
        assert_eq!(
            f.open().reconcile().unwrap(),
            vec![(f.id(), State::RecoveryRequired)]
        );
    }
    #[test]
    fn fresh_candidate_refuses_reopened_unbound_stale_and_pending_history() {
        let f = Fixture::new(State::Prepared, true);
        let mut c = f.open();
        assert!(
            c.with_fresh_candidate(
                &f.root.join("backup"),
                &f.root.join("services"),
                |_| Ok(()),
                |_| -> io::Result<()> { panic!("reopened preparation admitted") }
            )
            .is_err()
        );
        drop(c);
        for bound in [false, true] {
            let f = Fixture::new(State::Prepared, bound);
            let mut c = fresh_fixture(&f);
            assert!(
                c.with_fresh_candidate(
                    &f.root.join("backup"),
                    &f.root.join("services"),
                    |_| Err(io::Error::other("stale original")),
                    |_| -> io::Result<()> { panic!("invalid baseline admitted") }
                )
                .is_err()
            );
            assert_eq!(c.current().unwrap().state, State::Prepared);
        }
        let f = Fixture::new(State::Prepared, true);
        let mut other = f.plan.clone();
        other.before_fingerprint = "b".repeat(64);
        drop(
            Store::create(
                &f.root
                    .join("journal")
                    .join(format!("tx-{}", other.digest())),
                other,
            )
            .unwrap(),
        );
        let mut c = fresh_fixture(&f);
        assert!(
            c.with_fresh_candidate(
                &f.root.join("backup"),
                &f.root.join("services"),
                |_| Ok(()),
                |_| -> io::Result<()> { panic!("pending history ignored") }
            )
            .is_err()
        );
        assert_eq!(c.current().unwrap().state, State::Prepared);
    }
    #[test]
    fn fresh_candidate_errors_unwind_and_baseline_mutation_preserve_recovery_gate() {
        for fault in ["error", "panic", "baseline", "outer"] {
            let f = Fixture::new(State::Prepared, true);
            let mut c = fresh_fixture(&f);
            let calls = std::cell::Cell::new(0);
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                c.with_fresh_candidate(
                    &f.root.join("backup"),
                    &f.root.join("services"),
                    |_| {
                        calls.set(calls.get() + 1);
                        if fault == "outer" && calls.get() == 2 {
                            Err(io::Error::other("outer changed"))
                        } else {
                            Ok(())
                        }
                    },
                    |_| match fault {
                        "error" => Err(io::Error::other("stage failed")),
                        "panic" => panic!("worker unwind"),
                        "baseline" => {
                            fs::write(f.root.join("services/service-state.json"), b"changed")
                        }
                        _ => Ok(()),
                    },
                )
            }));
            assert!(outcome.is_err() || outcome.unwrap().is_err());
            assert_eq!(c.current().unwrap().state, State::Applying);
            assert!(c.reconcile().is_err());
            drop(c);
            assert_eq!(f.open().inspect().unwrap(), vec![(f.id(), State::Applying)]);
        }
    }
}
