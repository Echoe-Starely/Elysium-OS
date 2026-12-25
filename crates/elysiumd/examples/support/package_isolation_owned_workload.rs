//! Real kernel ownership/quiescence plus private reconstruction in disposable QEMU.
use elysiumd::{
    package_coordinator::Coordinator,
    package_service_state::{Snapshot, store::Stored},
    package_transaction::{Plan, State},
    package_transaction_store::Store,
    package_workload::Workload,
};
use serde_json::{Value, json};
use std::{
    fs::{self},
    io,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
const GROUP: &str = "/sys/fs/cgroup/elysium-packages";
const ROOT: &str = "/root/package-owned-workload";
fn check(ok: bool, reason: &str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(reason))
    }
}
fn members(group: &str) -> io::Result<usize> {
    Ok(fs::read_to_string(format!("{group}/worker/cgroup.procs"))?
        .lines()
        .count()
        + fs::read_to_string(format!("{group}/payload/cgroup.procs"))?
            .lines()
            .count())
}
struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
pub fn run() -> Result<Value, String> {
    inner().map_err(|e| e.to_string())
}
fn inner() -> io::Result<Value> {
    check(
        std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() == Ok("disposable-qemu"),
        "disposable guest required",
    )?;
    // Root controller guard is held by the outer capability probe. Provision
    // exactly this fresh service root; never adopt an existing directory.
    fs::create_dir(GROUP)?;
    fs::set_permissions(GROUP, fs::Permissions::from_mode(0o700))?;
    fs::write(
        format!("{GROUP}/cgroup.subtree_control"),
        b"+cpu +memory +pids",
    )?;
    fs::DirBuilder::new().mode(0o700).create(ROOT)?;
    let root = Path::new(ROOT);
    let plan: Plan = serde_json::from_value(
        json!({"action":"install","package":"sample","beforeFingerprint":"a".repeat(64),"changes":[{"action":"install","package":"sample","fromVersion":null,"toVersion":"1-r0"}]}),
    )?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(root.join("source"))?;
    fs::write(root.join("source/data"), b"original")?;
    let backup = elysiumd::package_candidate_tree::capture(
        &root.join("source"),
        &root.join("backup"),
        plan.digest(),
    )
    .map_err(io::Error::other)?;
    let observation = Snapshot::parse(&plan.digest(), b"{}").map_err(io::Error::other)?;
    let services =
        Stored::create(&root.join("services"), &observation).map_err(io::Error::other)?;
    let mut coordinator = Coordinator::initialize(&root.join("journal"))?;
    coordinator.begin(plan.clone())?;
    coordinator.bind_recovery(&backup, &services)?;
    // cgroup v2 deliberately forbids renaming directories. Test replacement on
    // a separate empty owned run: remove/recreate while its original FD is held.
    let mut replacement = Store::create(&root.join("replacement-journal"), plan.clone())?;
    replacement.bind_recovery(&backup, Some(&services))?;
    let mut replaced = Workload::create(&plan)?;
    replacement
        .record_applying_with_workload(&plan.before_fingerprint, replaced.binding().clone())?;
    replaced.prepare_sandbox(&mut replacement)?;
    let replacement_group = format!("{GROUP}/run-{}", replaced.binding().run_id);
    fs::remove_dir(format!("{replacement_group}/payload"))?;
    fs::create_dir(format!("{replacement_group}/payload"))?;
    check(
        replaced.payload_cgroup().is_err()
            && replaced
                .configure_payload(&mut replacement, &mut Command::new("/bin/true"))
                .is_err(),
        "replacement sandbox branch adopted",
    )?;
    let replacement_proof = replaced.stop()?;
    replacement_proof.verify(replacement.latest())?;
    drop(replacement_proof);
    fs::remove_dir(format!("{replacement_group}/worker"))?;
    fs::remove_dir(format!("{replacement_group}/payload"))?;
    fs::remove_dir(&replacement_group)?;
    drop(replacement);
    drop(coordinator);
    drop(backup);
    drop(services);
    let path = root.join("journal").join(format!("tx-{}", plan.digest()));
    let output = elysiumd::package_command::capture(
        Command::new(std::env::current_exe()?)
            .env_clear()
            .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
            .args(["--owned-workload-owner", &plan.digest()]),
        65536,
        Duration::from_secs(15),
        false,
    )
    .map_err(io::Error::other)?;
    check(
        output.status.code() == Some(77),
        &format!(
            "workload owner did not exit abruptly ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ),
    )?;
    let before: elysiumd::package_transaction::Record = serde_json::from_slice(&output.stdout)?;
    let binding = before
        .workload
        .clone()
        .ok_or_else(|| io::Error::other("owner binding missing"))?;
    let group = format!("{GROUP}/run-{}", binding.run_id);
    let mut journal = Store::open(&path)?;
    check(
        members(&group)? >= 4,
        "owner death did not retain descendants",
    )?;
    check(journal.latest() == &before, "ownership history changed")?;
    check(
        journal.reconcile_interruption().is_err(),
        "live workload reconciled",
    )?;
    for change in ["boot", "inode", "run"] {
        let mut wrong = before.clone();
        let b = wrong.workload.as_mut().unwrap();
        match change {
            "boot" => b.boot_id = "01234567-89ab-cdef-0123-456789abcdef".into(),
            "inode" => b.cgroup_inode += 1,
            _ => b.run_id = "f".repeat(64),
        }
        check(
            Workload::reopen(&wrong).is_err(),
            "mismatched persisted workload adopted",
        )?;
    }
    check(
        members(&group)? >= 4,
        "identity rejection killed unrelated live work",
    )?;
    check(
        elysiumd::package_workload::Quiescent::after_reboot(journal.latest()).is_err(),
        "same kernel falsely accepted as rebooted",
    )?;
    let mut reopened = Workload::reopen(journal.latest())?;
    check(
        reopened.prepare_sandbox(&mut journal).is_err() && reopened.payload_cgroup().is_err(),
        "reopened ownership created sandbox branches",
    )?;
    check(
        reopened
            .configure(&mut journal, &mut Command::new("/bin/true"))
            .is_err(),
        "reopened ownership replayed execution",
    )?;
    let proof = reopened.stop()?;
    proof.verify(journal.latest())?;
    check(
        fs::read_to_string(format!("{group}/cgroup.procs"))?
            .trim()
            .is_empty(),
        "workload still populated",
    )?;
    check(
        members(&group)? == 0,
        "sandbox descendants survived recursive stop",
    )?;
    let mut wrong = before.clone();
    wrong.workload.as_mut().unwrap().run_id = "e".repeat(64);
    check(
        proof.verify(&wrong).is_err(),
        "proof accepted another transaction ownership",
    )?;
    check(
        journal.reconcile_quiescent(&proof)? == State::RecoveryRequired,
        "quiescent history not reconciled",
    )?;
    let recovered = journal.latest().clone();
    check(
        journal
            .recovery_inputs(&root.join("backup"), &root.join("services"))
            .is_err(),
        "legacy recovery bypassed proof",
    )?;
    let receipt = {
        let mut inputs = journal.quiescent_recovery_inputs(
            &proof,
            &root.join("backup"),
            &root.join("services"),
        )?;
        inputs.reconstruct(&root.join("restored"))?;
        inputs.receipt()?
    };
    check(
        fs::read(root.join("restored/data"))? == b"original",
        "private restoration differs",
    )?;
    check(journal.latest() == &recovered, "recovery changed history")?;
    drop(journal);
    let mut coordinated = Coordinator::open(&root.join("journal"))?;
    let mut exclusive = false;
    coordinated.with_owned_recovery_inputs(
        &format!("tx-{}", plan.digest()),
        &root.join("backup"),
        &root.join("services"),
        |inputs| {
            check(
                Coordinator::open(&root.join("journal"))
                    .err()
                    .is_some_and(|e| e.kind() == io::ErrorKind::WouldBlock),
                "recovery lost coordinator lock",
            )?;
            check(
                Store::open(&path)
                    .err()
                    .is_some_and(|e| e.kind() == io::ErrorKind::WouldBlock),
                "recovery lost history lock",
            )?;
            exclusive = true;
            inputs.reconstruct(&root.join("coordinated-restored"))?;
            Ok(())
        },
    )?;
    check(
        exclusive && fs::read(root.join("coordinated-restored/data"))? == b"original",
        "coordinated owned reconstruction failed",
    )?;
    drop(coordinated);
    let mut journal = Store::open(&path)?;
    check(
        journal.latest() == &recovered,
        "coordinated reconstruction changed history",
    )?;
    // A lost kernel invariant invalidates the existing proof on next use.
    fs::write(format!("{group}/cgroup.freeze"), b"0")?;
    check(
        proof.verify(journal.latest()).is_err(),
        "thawed group accepted as quiescent",
    )?;
    check(
        journal
            .quiescent_recovery_inputs(&proof, &root.join("backup"), &root.join("services"))
            .is_err(),
        "thawed recovery accepted",
    )?;
    check(
        !root.join("unproved-output").exists(),
        "unproved output appeared",
    )?;
    drop(proof);
    drop(journal);
    // Disposable fixture cleanup only after independently verified emptiness.
    // Product Workload/Quiescent never silently remove a persistent tombstone.
    check(
        fs::read_to_string(format!("{group}/cgroup.procs"))?
            .trim()
            .is_empty(),
        "cleanup has live members",
    )?;
    check(
        members(&group)? == 0,
        "sandbox descendants remain during cleanup",
    )?;
    fs::remove_dir(format!("{group}/worker"))?;
    fs::remove_dir(format!("{group}/payload"))?;
    fs::remove_dir(&group)?;
    for mode in [
        "automatic",
        "explicit",
        "error",
        "guardianDrop",
        "guardianStartupFailure",
        "guardianWorkerFailure",
        "guardianWorkerLimit",
        "parentNonzero",
        "parentLimit",
        "parentSpawn",
        "parentRelative",
    ] {
        prepared_scope(root, mode)?;
    }
    fs::remove_dir(GROUP)?;
    Ok(
        json!({"scope":"disposableKernelWorkloadRecoveryOnly","durableAdmissionRequired":true,"originalHandlesDroppedBeforeReopen":true,"ownerAbruptExitVerified":true,
        "wrongBootInodeRunRejected":true,"unrelatedWorkPreserved":true,"kernelRecursiveKillVerified":true,"pinnedFrozenEmptyProof":true,
        "wrongProofRejected":true,"thawedProofRejected":true,"legacyRecoveryBlocked":true,"privateReconstructionVerified":true,
        "productParentFailureChecks":4,"productGuardianWorkerFailureStopped":true,"productGuardianWorkerLimitStopped":true,"productGuardianDropStopped":true,"productGuardianStartupFailureStopped":true,"sealedOwnershipHandoffVerified":true,"candidateBaselineRefusalsVerified":true,"freshOwnedScopeVerified":true,"freshScopeErrorStopped":true,"freshScopeAdmissionClosed":true,"freshScopeLocksHeld":true,"freshScopeRecoveryHeld":true,"sandboxBranchesOwned":true,"replacedBranchRejected":true,"sandboxLimitsVerified":true,"sameBootRebootProofRejected":true,"reopenedExecutionRejected":true,"selfRecoveryRejected":true,"coordinatorAndHistoryHeld":true,"historyUnchangedByReconstruction":true,"receipt":receipt,"workload":binding,"canExecute":false}),
    )
}

// Fresh preparation against the actual guest APK state; controlled descendants
// only. Actual APK uses the same handoff and identity gate in separate modes.
fn prepared_scope(root: &Path, mode: &str) -> io::Result<()> {
    let area = root.join(format!("fresh-{mode}"));
    fs::DirBuilder::new().mode(0o700).create(&area)?;
    let plan: Plan = serde_json::from_value(json!({
        "action":"install", "package":"sample",
        "beforeFingerprint":elysiumd::package_preflight::local_preflight(elysiumd::package_preflight::Intent {
            action: elysiumd::package_preflight::Action::Install, package: "mwan3".into()
        }).state_fingerprint.ok_or_else(|| io::Error::other("fresh scope preflight unavailable"))?,
        "changes":[{"action":"install","package":"sample","fromVersion":null,"toVersion":"1-r0"}]
    }))?;
    let backup = elysiumd::package_candidate_tree::capture(
        &root.join("source"),
        &area.join("backup"),
        plan.digest(),
    )
    .map_err(io::Error::other)?;
    let snapshot = Snapshot::parse(&plan.digest(), b"{}").map_err(io::Error::other)?;
    let services = Stored::create(&area.join("services"), &snapshot).map_err(io::Error::other)?;
    let mut coordinator = Coordinator::initialize(&area.join("journal"))?;
    if mode.starts_with("parent") {
        return super::parent::verify(&area, &plan, &mut coordinator, (backup, services), mode);
    }
    let mut preparation = coordinator.prepare(plan.clone())?;
    preparation.bind_recovery(&backup, &services)?;
    drop(backup);
    drop(services);
    let id = format!("tx-{}", plan.digest());
    let journal_path = area.join("journal").join(&id);
    let mut child = None;
    let mut bound = None;
    let result = preparation.with_owned_candidate(
        &area.join("backup"),
        &area.join("services"),
        |actual, scope| {
            check(actual == &plan, "fresh owned plan differs")?;
            check(
                Coordinator::open(&area.join("journal"))
                    .err()
                    .is_some_and(|e| e.kind() == io::ErrorKind::WouldBlock),
                "owned scope lost coordinator",
            )?;
            check(
                Store::open(&journal_path)
                    .err()
                    .is_some_and(|e| e.kind() == io::ErrorKind::WouldBlock),
                "owned scope lost journal",
            )?;
            check(
                elysiumd::package_native_lock::NativeApkLock::acquire()
                    .err()
                    .is_some_and(|e| e.kind() == io::ErrorKind::WouldBlock),
                "owned scope lost native lock",
            )?;
            let envelope: Value =
                serde_json::from_slice(&fs::read(journal_path.join("003.json"))?)?;
            let record: elysiumd::package_transaction::Record =
                serde_json::from_value(envelope["record"].clone())?;
            let binding = record
                .backup
                .as_ref()
                .ok_or_else(|| io::Error::other("baseline missing"))?;
            let service = binding
                .service_observation
                .as_ref()
                .ok_or_else(|| io::Error::other("services missing"))?;
            check(
                elysiumd::package_backup::Backup::open(
                    &area.join("backup"),
                    &binding.manifest_sha256,
                    &plan.digest(),
                )
                .is_err(),
                "owned scope lost file baseline",
            )?;
            check(
                Stored::open(&area.join("services"), &service.file_sha256, &plan.digest()).is_err(),
                "owned scope lost service baseline",
            )?;
            check(
                record.state == State::Applying
                    && record.workload.as_ref() == Some(scope.binding()),
                "owned admission not durably bound",
            )?;
            bound = Some(scope.binding().clone());
            let mut receiver = Command::new(std::env::current_exe()?);
            receiver
                .env_clear()
                .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
                .env("ELYSIUM_OWNED_BASELINE_SOURCE", root.join("source"))
                .args(["--owned-handoff-probe", &actual.digest()]);
            let handoff = super::owned_handoff::Handoff::prepare(actual, scope, &mut receiver)?;
            drop(handoff); // Command must retain its own inherited handles.
            let report = elysiumd::package_command::capture(
                &mut receiver,
                65536,
                Duration::from_secs(8),
                false,
            )
            .map_err(io::Error::other)?;
            check(
                report.status.success(),
                &format!(
                    "owned handoff receiver failed: {}",
                    String::from_utf8_lossy(&report.stderr)
                ),
            )?;
            let received: Value = serde_json::from_slice(&report.stdout)?;
            check(
                received["sealedOwnershipVerified"] == true
                    && received["wrongOwnershipRejected"] == true
                    && received["handlesCloseOnExec"] == true
                    && received["productInheritedReceiverVerified"] == true
                    && received["inheritedSyntaxRejected"] == true
                    && received["originalHandlesRemainOpen"] == true
                    && received["wrongBaselineRejected"] == true
                    && received["extraCandidateFileRejected"] == true
                    && received["planSha256"] == actual.digest()
                    && received["payloadPath"] == scope.payload_cgroup()?,
                "ownership receiver mismatch",
            )?;
            let mut forwarder = Command::new(std::env::current_exe()?);
            forwarder
                .env_clear()
                .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
                .env("ELYSIUM_OWNED_BASELINE_SOURCE", root.join("source"))
                .args(["--owned-forward-probe", &actual.digest()]);
            let handoff = super::owned_handoff::Handoff::observer(actual, scope, &mut forwarder)?;
            drop(handoff);
            let report = elysiumd::package_command::capture(
                &mut forwarder,
                65536,
                Duration::from_secs(12),
                false,
            )
            .map_err(io::Error::other)?;
            check(
                report.status.success(),
                &format!(
                    "owned forward receiver failed: {}",
                    String::from_utf8_lossy(&report.stderr)
                ),
            )?;
            let forwarded: Value = serde_json::from_slice(&report.stdout)?;
            check(
                forwarded["commandOwnsForwardedHandles"] == true
                    && forwarded["sealedOwnershipVerified"] == true
                    && forwarded["planSha256"] == actual.digest(),
                "forwarded command lost handles",
            )?;
            let group = format!("{GROUP}/run-{}", scope.binding().run_id);
            check(
                scope.payload_cgroup()?
                    == format!("/elysium-packages/run-{}/payload", scope.binding().run_id),
                "owned scope payload path differs",
            )?;
            let mut command = Command::new("/bin/sh");
            command
                .args(["-c", "setsid /bin/sleep 300 & wait"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            scope.configure(&mut command)?;
            child = Some(ChildGuard(command.spawn()?));
            let deadline = Instant::now() + Duration::from_secs(5);
            while members(&group)? < 2 {
                check(Instant::now() < deadline, "fresh scope descendants missing")?;
                std::thread::sleep(Duration::from_millis(10));
            }
            if mode.starts_with("guardian") {
                let mut probe = Command::new(std::env::current_exe()?);
                probe
                    .env_clear()
                    .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
                    .args(["--owned-guardian-client-probe", &actual.digest(), mode]);
                let handoff = super::owned_handoff::Handoff::observer(actual, scope, &mut probe)?;
                drop(handoff);
                let output = elysiumd::package_command::capture(
                    &mut probe,
                    65536,
                    Duration::from_secs(25),
                    false,
                )
                .map_err(io::Error::other)?;
                check(
                    output.status.success(),
                    &format!(
                        "guardian lifecycle probe failed: {}",
                        String::from_utf8_lossy(&output.stderr)
                    ),
                )?;
                let report: Value = serde_json::from_slice(&output.stdout)?;
                check(
                    report["productCleanupBeforeReturn"] == true
                        && report["mode"] == mode
                        && members(&group)? == 0,
                    "product guardian did not stop original descendants before return",
                )?;
            }
            if mode == "explicit" {
                scope.quiesce()?.verify(&record)?;
                scope.quiesce()?.verify(&record)?;
                check(
                    scope.configure(&mut Command::new("/bin/true")).is_err()
                        && scope.payload_cgroup().is_err(),
                    "stopped scope readmitted work",
                )?;
            }
            if mode == "error" {
                return Err(io::Error::other("injected owned callback failure"));
            }
            Ok(())
        },
    );
    if mode == "error" {
        check(
            result
                .err()
                .is_some_and(|e| e.to_string().contains("injected owned callback failure")),
            "owned callback error changed",
        )?;
        check(
            coordinator.reconcile_kernel_workloads().is_err(),
            "failed scope not poisoned",
        )?;
        drop(coordinator);
        coordinator = Coordinator::open(&area.join("journal"))?;
    } else {
        result?;
    }
    let bound = bound.ok_or_else(|| io::Error::other("owned callback not invoked"))?;
    let group = format!("{GROUP}/run-{}", bound.run_id);
    check(
        members(&group)? == 0,
        "owned scope did not stop descendants",
    )?;
    if let Some(mut child) = child {
        child.0.wait()?;
    }
    check(
        coordinator
            .reconcile_kernel_workloads()?
            .contains(&(id.clone(), State::RecoveryRequired)),
        "owned scope reconciliation differs",
    )?;
    check(
        Coordinator::open(&area.join("journal"))
            .err()
            .is_some_and(|e| e.kind() == io::ErrorKind::WouldBlock),
        "owned recovery released coordinator",
    )?;
    let record = Store::open(&journal_path)?.latest().clone();
    check(
        record.workload.as_ref() == Some(&bound),
        "owned recovery changed binding",
    )?;
    elysiumd::package_workload::Quiescent::observe(&record)?.verify(&record)?;
    coordinator.with_owned_recovery_inputs(
        &id,
        &area.join("backup"),
        &area.join("services"),
        |inputs| {
            check(
                Store::open(&journal_path)
                    .err()
                    .is_some_and(|e| e.kind() == io::ErrorKind::WouldBlock),
                "owned reconstruction lost journal",
            )?;
            inputs.reconstruct(&area.join("restored"))?;
            Ok(())
        },
    )?;
    check(
        fs::read(area.join("restored/data"))? == b"original",
        "fresh scope reconstruction differs",
    )?;
    drop(coordinator);
    fs::remove_dir(format!("{group}/worker"))?;
    fs::remove_dir(format!("{group}/payload"))?;
    fs::remove_dir(&group)?;
    Ok(())
}

pub fn owner(plan_digest: &str) -> Result<Value, String> {
    let result = (|| -> io::Result<Value> {
        check(
            std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() == Ok("disposable-qemu")
                && elysiumd::package_transaction::fingerprint(plan_digest),
            "invalid owned workload owner",
        )?;
        let path = Path::new(ROOT)
            .join("journal")
            .join(format!("tx-{plan_digest}"));
        let mut journal = Store::open(&path)?;
        let plan = journal.latest().plan.clone();
        check(
            plan.digest() == plan_digest && journal.latest().state == State::Prepared,
            "owner plan mismatch",
        )?;
        let mut owned = Workload::create(&plan)?;
        let binding = owned.binding().clone();
        let mut rejected = Command::new("/bin/true");
        check(
            owned.configure(&mut journal, &mut rejected).is_err(),
            "uncommitted workload admitted",
        )?;
        check(
            owned.prepare_sandbox(&mut journal).is_err() && owned.payload_cgroup().is_err(),
            "uncommitted sandbox prepared",
        )?;
        journal.record_applying_with_workload(&plan.before_fingerprint, binding.clone())?;
        owned.prepare_sandbox(&mut journal)?;
        check(
            owned.prepare_sandbox(&mut journal).is_err(),
            "sandbox prepared twice",
        )?;
        let group = format!("{GROUP}/run-{}", binding.run_id);
        check(
            owned.payload_cgroup()? == format!("/elysium-packages/run-{}/payload", binding.run_id),
            "sandbox path escaped persistent ownership",
        )?;
        for (key, expected) in [
            ("pids.max", "64"),
            ("memory.max", "268435456"),
            ("memory.swap.max", "0"),
            ("cpu.max", "100000 100000"),
        ] {
            check(
                fs::read_to_string(format!("{group}/payload/{key}"))?.trim() == expected,
                "sandbox limit differs",
            )?;
        }
        let mut self_recovery = Command::new(std::env::current_exe()?);
        self_recovery
            .env_clear()
            .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
            .args(["--owned-workload-self-recovery", plan_digest])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        owned.configure(&mut journal, &mut self_recovery)?;
        let mut rejected = ChildGuard(self_recovery.spawn()?);
        let self_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = rejected.0.try_wait()? {
                check(
                    status.code() == Some(78),
                    "workload admitted its own recovery manager",
                )?;
                break;
            }
            check(
                Instant::now() < self_deadline,
                "self-recovery rejection timed out",
            )?;
            std::thread::sleep(Duration::from_millis(10));
        }
        let before = journal.latest().clone();
        let group = format!("{GROUP}/run-{}", binding.run_id);
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "setsid /bin/sleep 300 & wait"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        owned.configure(&mut journal, &mut command)?;
        let mut child = ChildGuard(command.spawn()?);
        let mut payload_command = Command::new("/bin/sh");
        payload_command
            .args(["-c", "setsid /bin/sleep 300 & wait"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        owned.configure_payload(&mut journal, &mut payload_command)?;
        let mut payload = ChildGuard(payload_command.spawn()?);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            check(child.0.try_wait()?.is_none(), "owned workload exited early")?;
            check(
                payload.0.try_wait()?.is_none(),
                "sandbox payload exited early",
            )?;
            check(
                fs::read_to_string(format!("{group}/cgroup.procs"))?
                    .trim()
                    .is_empty(),
                "process entered sandbox parent instead of a branch",
            )?;
            if members(&group)? >= 4 {
                break;
            }
            check(Instant::now() < deadline, "owned descendants missing")?;
            std::thread::sleep(Duration::from_millis(10));
        }

        use std::io::Write;
        println!("{}", serde_json::to_string(&before)?);
        std::io::stdout().flush()?;
        // Real process exit releases journal and original cgroup pins while
        // independently sessioned descendants remain. No guardian is running.
        unsafe {
            libc::_exit(77);
        }
    })();
    result.map_err(|e| e.to_string())
}

pub fn self_recovery(plan_digest: &str) -> Result<Value, String> {
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu")
        || !elysiumd::package_transaction::fingerprint(plan_digest)
    {
        return Err("invalid self-recovery fixture".into());
    }
    // The original parent still holds the journal; only read its immutable
    // applying generation for this negative test, never use it as a writer.
    let path = Path::new(ROOT)
        .join("journal")
        .join(format!("tx-{plan_digest}"))
        .join("003.json");
    let envelope: Value = serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let record: elysiumd::package_transaction::Record =
        serde_json::from_value(envelope["record"].clone()).map_err(|e| e.to_string())?;
    let error = Workload::reopen(&record)
        .err()
        .ok_or("self recovery unexpectedly admitted")?;
    if !error.to_string().contains("outside its workload tree") {
        return Err(error.to_string());
    }
    unsafe {
        libc::_exit(78);
    }
}
