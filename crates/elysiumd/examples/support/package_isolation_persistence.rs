//! Test-only persistent candidate contents; no service activation or live restore.
use elysiumd::{
    package_backup::Backup,
    package_candidate_state::CandidateState,
    package_candidate_tree,
    package_coordinator::Coordinator,
    package_transaction::{Plan, State},
    package_transaction_store::Store,
};
use serde_json::{Value, json};
use std::{
    fs,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
};

const STORE: &str = "/root/package-candidate-store";
const GENERATED: &str = "tmp/candidate-generated-state";
const ALIAS: &str = "root/candidate-generated-alias";
const CONTENT: &[u8] = b"candidate state outside package database\n";

pub fn journal_path(plan: &str) -> std::path::PathBuf {
    Path::new(STORE).join("journal").join(format!("tx-{plan}"))
}

pub fn reconstruct_bound(
    plan: &str,
    destination: &Path,
    observed: Option<&elysiumd::package_service_state::Snapshot>,
) -> Result<(elysiumd::package_backup::Receipt, Value), String> {
    let ((receipt, mut verified), mounted) = super::reserved::with_root(plan, || {
        reconstruct_bound_inner(plan, destination, observed)
    })?;
    if let Some(mounted) = mounted {
        verified["mountedWorkspace"] = serde_json::to_value(mounted).map_err(|e| e.to_string())?;
    }
    Ok((receipt, verified))
}
fn reconstruct_bound_inner(
    plan: &str,
    destination: &Path,
    observed: Option<&elysiumd::package_service_state::Snapshot>,
) -> Result<(elysiumd::package_backup::Receipt, Value), String> {
    let mut coordinator =
        Coordinator::open(&Path::new(STORE).join("journal")).map_err(|e| e.to_string())?;
    reconstruct_using(&mut coordinator, plan, destination, observed)
}
fn reconstruct_using(
    coordinator: &mut Coordinator,
    plan: &str,
    destination: &Path,
    observed: Option<&elysiumd::package_service_state::Snapshot>,
) -> Result<(elysiumd::package_backup::Receipt, Value), String> {
    let owned = Store::open(&journal_path(plan))
        .map_err(|e| e.to_string())?
        .latest()
        .workload
        .is_some();
    let operation = |inputs: &mut elysiumd::package_recovery_inputs::RecoveryInputs<'_>| {
        if let Some(observed) = observed
            && !inputs
                .compare_services(observed)?
                .matches_except_process_ids
        {
            return Err(std::io::Error::other(
                "journal service observation mismatch",
            ));
        }
        let receipt = inputs.reconstruct(destination)?;
        let verified = serde_json::to_value(inputs.receipt()?).map_err(std::io::Error::other)?;
        Ok((receipt, verified))
    };
    let (receipt, mut verified) = if owned {
        coordinator.with_owned_recovery_inputs(
            &format!("tx-{plan}"),
            &Path::new(STORE).join("backup"),
            &Path::new(STORE).join("service-baseline"),
            operation,
        )
    } else {
        coordinator.with_recovery_inputs(
            &format!("tx-{plan}"),
            &Path::new(STORE).join("backup"),
            &Path::new(STORE).join("service-baseline"),
            operation,
        )
    }
    .map_err(|e| e.to_string())?;
    verified["coordinatorVerified"] = json!(true);
    Ok((receipt, verified))
}

fn guard() -> Result<(), String> {
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu") {
        return Err("disposable guest marker required".into());
    }
    let store = fs::metadata(STORE).map_err(|e| e.to_string())?;
    let system = fs::metadata("/").map_err(|e| e.to_string())?;
    if store.dev() == system.dev() || !store.is_dir() || store.mode() & 0o7777 != 0o700 {
        return Err("dedicated private test store required".into());
    }
    Ok(())
}

pub fn generated_fixture() -> Result<(), String> {
    generated_fixture_at(Path::new("/"))
}

fn generated_fixture_at(root: &Path) -> Result<(), String> {
    fs::write(root.join(GENERATED), CONTENT).map_err(|e| e.to_string())?;
    // Only this disposable fixture inode: force nonzero schema-5 semantics.
    let file = fs::File::open(root.join(GENERATED)).map_err(|e| e.to_string())?;
    let flags = fixture_flags(&file)? | 0xc0; // nodump + noatime
    if unsafe { libc::ioctl(file.as_raw_fd(), 0x40086602u32 as _, &flags) } != 0 {
        return Err(format!(
            "fixture SETFLAGS: {}",
            std::io::Error::last_os_error()
        ));
    }
    if fixture_flags(&file)? & 0xc0 != 0xc0 {
        return Err("fixture flags did not persist".into());
    }
    fs::hard_link(root.join(GENERATED), root.join(ALIAS)).map_err(|e| e.to_string())
}

pub fn baseline_prepared(
    root: &Path,
    plan: &Plan,
    scope: &mut elysiumd::package_coordinator::Preparation<'_>,
) -> Result<Value, String> {
    generated_fixture_at(root)?;
    let product = product_preparation(plan);
    let mut saved = capture_inner(root, plan, Some(&mut *scope))?;
    if product {
        saved["journalBound"] = json!(true);
        saved["serviceJournalBound"] = json!(true);
        saved["journalState"] = json!("prepared");
        return Ok(saved);
    }
    let backup = Backup::open(
        &Path::new(STORE).join("backup"),
        saved["receipt"]["manifestSha256"]
            .as_str()
            .ok_or("missing baseline digest")?,
        &plan.digest(),
    )
    .map_err(str::to_owned)?;
    let services = elysiumd::package_service_state::store::Stored::open(
        &Path::new(STORE).join("service-baseline"),
        saved["serviceBinding"]["fileSha256"]
            .as_str()
            .ok_or("missing service baseline")?,
        &plan.digest(),
    )
    .map_err(str::to_owned)?;
    scope
        .bind_recovery(&backup, &services)
        .map_err(|e| e.to_string())?;
    saved["journalBound"] = json!(true);
    saved["serviceJournalBound"] = json!(true);
    saved["journalState"] = json!("prepared");
    Ok(saved)
}

pub fn baseline(root: &Path, plan: &Plan) -> Result<Value, String> {
    generated_fixture_at(root)?;
    let mut saved = capture(root, plan)?;
    let receipt = &saved["receipt"];
    let backup = Backup::open(
        &Path::new(STORE).join("backup"),
        receipt["manifestSha256"]
            .as_str()
            .ok_or("baseline manifest missing")?,
        receipt["planSha256"]
            .as_str()
            .ok_or("baseline plan missing")?,
    )
    .map_err(|e| e.to_string())?;
    let mut coordinator =
        Coordinator::initialize(&Path::new(STORE).join("journal")).map_err(|e| e.to_string())?;
    coordinator.begin(plan.clone()).map_err(|e| e.to_string())?;
    let services = elysiumd::package_service_state::store::Stored::open(
        &Path::new(STORE).join("service-baseline"),
        saved["serviceBinding"]["fileSha256"]
            .as_str()
            .ok_or("service digest missing")?,
        &plan.digest(),
    )
    .map_err(str::to_owned)?;
    coordinator
        .bind_recovery(&backup, &services)
        .map_err(|e| e.to_string())?;
    drop(coordinator);
    let mut journal = Store::open(&journal_path(&plan.digest())).map_err(|e| e.to_string())?;
    // Test bookkeeping only: the product executor remains disabled. Record this
    // before allowing any of the controlled candidate mutations to begin.
    journal
        .record_applying(&plan.before_fingerprint)
        .map_err(|e| e.to_string())?;
    saved["journalBound"] = json!(true);
    saved["serviceJournalBound"] = json!(true);
    saved["journalState"] = json!("applying");
    Ok(saved)
}

pub fn recover(saved: &Value, before: &CandidateState) -> Result<Value, String> {
    recover_inner(saved, before, None)
}
pub fn recover_prepared(
    saved: &Value,
    before: &CandidateState,
    coordinator: &mut Coordinator,
) -> Result<Value, String> {
    recover_inner(saved, before, Some(coordinator))
}
fn recover_inner(
    saved: &Value,
    before: &CandidateState,
    mut coordinator: Option<&mut Coordinator>,
) -> Result<Value, String> {
    guard()?;
    let receipt = &saved["receipt"];
    let plan = receipt["planSha256"]
        .as_str()
        .ok_or("baseline plan missing")?;
    let continuous = coordinator.is_some();
    if let Some(c) = coordinator.as_mut() {
        let owned = c.current().is_some_and(|r| r.workload.is_some());
        let states = if owned {
            c.reconcile_kernel_workloads()
        } else {
            c.reconcile()
        }
        .map_err(|e| e.to_string())?;
        if !states.contains(&(format!("tx-{plan}"), State::RecoveryRequired)) {
            return Err("held coordinator did not require recovery".into());
        }
        if Coordinator::open(&Path::new(STORE).join("journal"))
            .err()
            .is_none_or(|e| e.kind() != std::io::ErrorKind::WouldBlock)
        {
            return Err("coordinator released before recovery".into());
        }
    }
    let mut journal = Store::open(&journal_path(plan)).map_err(|e| e.to_string())?;
    if journal.latest().state
        != if continuous {
            State::RecoveryRequired
        } else {
            State::Applying
        }
        || (!continuous
            && journal
                .reconcile_interruption()
                .map_err(|e| e.to_string())?
                != State::RecoveryRequired)
    {
        return Err("failed candidate journal did not require recovery".into());
    }
    let binding = journal
        .latest()
        .backup
        .as_ref()
        .ok_or("journal backup binding missing")?;
    if receipt["manifestSha256"] != binding.manifest_sha256
        || receipt["planSha256"] != binding.plan_sha256
    {
        return Err("journal and supervisor baseline binding differ".into());
    }
    let service_binding = binding
        .service_observation
        .as_ref()
        .ok_or("journal service binding missing")?;
    if saved["serviceBinding"]["fileSha256"] != service_binding.file_sha256 {
        return Err("journal and supervisor service baseline differ".into());
    }
    drop(journal);
    let restored = Path::new(STORE).join("recovered-after-failure");
    let (receipt, recovery_inputs) = if let Some(c) = coordinator {
        let ((receipt, mut verified), mounted) =
            super::reserved::with_root(plan, || reconstruct_using(c, plan, &restored, None))?;
        if let Some(mounted) = mounted {
            verified["mountedWorkspace"] =
                serde_json::to_value(mounted).map_err(|e| e.to_string())?;
        }
        (receipt, verified)
    } else {
        reconstruct_bound(plan, &restored, None)?
    };
    let mut journal = Store::open(&journal_path(plan)).map_err(|e| e.to_string())?;
    verify_generated(&restored)?;
    if !before.same_state(&CandidateState::capture(&restored).map_err(|e| e.to_string())?) {
        return Err("pre-execution APK state not restored".into());
    }
    verify_absent_failure_outputs(&restored)?;
    // Candidate file restoration is not proof of service/system restoration.
    // It must not turn the transaction into success or permit replay.
    let fingerprint = journal.latest().plan.before_fingerprint.clone();
    if journal.record_verified_success(fingerprint.clone()).is_ok()
        || journal.record_applying(&fingerprint).is_ok()
        || journal.latest().state != State::RecoveryRequired
    {
        return Err("candidate restoration incorrectly cleared recovery gate".into());
    }
    Ok(
        json!({"coordinatorHeldFromPreparation":continuous,"receipt":receipt,"workspaceAssignment":saved["workspaceAssignment"],"candidateAssignment":saved["candidateAssignment"],"serviceBinding":saved["serviceBinding"],"productPreparation":saved["productPreparation"],"serviceJournalBound":true,"recoveryInputs":recovery_inputs,"transactionBudget":saved["transactionBudget"],"allManifestObjectsVerified":true,"apkStateIdentical":true,"generatedHardlinksRestored":true,"generatedInodeFlagsRestored":true,"preExecutionStateRestored":true,"partialScriptEffectsAbsent":true,"journalBound":true,"journalState":"recoveryRequired","successAndReplayBlocked":true,"liveRestore":false,"canExecute":false}),
    )
}

fn verify_absent_failure_outputs(root: &Path) -> Result<(), String> {
    for path in [
        "tmp/injected-failure",
        "tmp/partial-script-output",
        "tmp/rpcd-failure-exit",
        "etc/apk/commit_hooks.d/elysium-test-failure",
    ] {
        match fs::symlink_metadata(root.join(path)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(format!("cannot verify absent failure output: {error}")),
            Ok(_) => return Err("failed candidate effects leaked into recovery".into()),
        }
    }
    Ok(())
}

fn fixture_flags(file: &fs::File) -> Result<u32, String> {
    let mut flags = 0u32;
    if unsafe { libc::ioctl(file.as_raw_fd(), 0x80086601u32 as _, &mut flags) } != 0 {
        return Err(format!(
            "fixture GETFLAGS: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(flags)
}

fn verify_generated(root: &Path) -> Result<(), String> {
    let first = fs::symlink_metadata(root.join(GENERATED)).map_err(|e| e.to_string())?;
    let second = fs::symlink_metadata(root.join(ALIAS)).map_err(|e| e.to_string())?;
    if !first.is_file()
        || !second.is_file()
        || fixture_flags(&fs::File::open(root.join(GENERATED)).map_err(|e| e.to_string())?)? & 0xc0
            != 0xc0
        || fixture_flags(&fs::File::open(root.join(ALIAS)).map_err(|e| e.to_string())?)? & 0xc0
            != 0xc0
        || first.nlink() != 2
        || second.nlink() != 2
        || (first.dev(), first.ino()) != (second.dev(), second.ino())
        || fs::read(root.join(GENERATED)).map_err(|e| e.to_string())? != CONTENT
    {
        return Err("generated contents, inode flags or hardlink relationship lost".into());
    }
    Ok(())
}

pub fn capture(root: &Path, plan: &Plan) -> Result<Value, String> {
    capture_inner(root, plan, None)
}
fn product_preparation(plan: &Plan) -> bool {
    super::durable::enabled()
        && std::env::var("ELYSIUM_RESERVED_WORKSPACE").as_deref() == Ok("1")
        && matches!(
            plan.action,
            elysiumd::package_preflight::Action::Install
                | elysiumd::package_preflight::Action::Remove
        )
}
fn capture_inner(
    root: &Path,
    plan: &Plan,
    scope: Option<&mut elysiumd::package_coordinator::Preparation<'_>>,
) -> Result<Value, String> {
    guard()?;
    verify_generated(root)?;
    let transaction_budget = super::budget::verify(root, plan)?;
    let workspace_assignment = super::reserved::assign(plan)?;
    let candidate_assignment = super::execution_image::assign(plan)?;
    let before = CandidateState::capture(root).map_err(|e| e.to_string())?;
    let (backup, service_binding, preparation) = if let Some(scope) =
        scope.filter(|_| product_preparation(plan))
    {
        let prepared = elysiumd::package_candidate_prepare::bind_recovery(
            scope,
            super::private_candidate::worker_paths(),
        )
        .map_err(|e| format!("product joint baseline: {e}"))?;
        let backup = Backup::open(
            &Path::new(STORE).join("backup"),
            &prepared.receipt.manifest_sha256,
            &plan.digest(),
        )
        .map_err(str::to_owned)?;
        let binding = prepared.service_binding.clone();
        (
            backup,
            binding,
            serde_json::to_value(prepared).map_err(|e| e.to_string())?,
        )
    } else {
        let services =
            elysiumd::package_service_state::capture(&plan.digest()).map_err(str::to_owned)?;
        let store = elysiumd::package_service_state::store::Stored::create(
            &Path::new(STORE).join("service-baseline"),
            &services,
        )
        .map_err(str::to_owned)?;
        let backup =
            package_candidate_tree::capture(root, &Path::new(STORE).join("backup"), plan.digest())
                .map_err(|e| format!("persistent candidate capture: {e}"))?;
        (backup, store.binding(), Value::Null)
    };
    let receipt = backup.receipt();
    let restored = Path::new(STORE).join("restored-before-reboot");
    backup
        .reconstruct(&restored)
        .map_err(|e| format!("persistent reconstruction: {e}"))?;
    verify_generated(&restored)?;
    if !before.same_state(&CandidateState::capture(&restored).map_err(|e| e.to_string())?) {
        return Err("reconstructed candidate APK state differs".into());
    }
    Ok(
        json!({"receipt":receipt,"workspaceAssignment":workspace_assignment,"candidateAssignment":candidate_assignment,"serviceBinding":service_binding,"productPreparation":preparation,"transactionBudget":transaction_budget,"allManifestObjectsVerified":true,"apkStateIdentical":true,"generatedHardlinksRestored":true,"generatedInodeFlagsRestored":true,"liveRestore":false,"canExecute":false}),
    )
}

pub fn reopen(
    manifest_digest: &str,
    plan_digest: &str,
    service_digest: &str,
) -> Result<Value, String> {
    guard()?;
    let services = elysiumd::package_service_state::store::Stored::open(
        &Path::new(STORE).join("service-baseline"),
        service_digest,
        plan_digest,
    )
    .map_err(str::to_owned)?;
    // SSH/procd accepting calls does not mean all init scripts have finished
    // registering their triggers. Wait boundedly for the entire stored state,
    // not merely running=true; no differences are normalized away or reseeded.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let mut service_readiness_attempts = 0;
    let mut first_service_comparison = None;
    let (observed_after, service_comparison) = loop {
        service_readiness_attempts += 1;
        let observed =
            elysiumd::package_service_state::capture(plan_digest).map_err(str::to_owned)?;
        let comparison = services
            .snapshot()
            .map_err(str::to_owned)?
            .compare(&observed)
            .map_err(str::to_owned)?;
        if first_service_comparison.is_none() {
            first_service_comparison =
                Some(serde_json::to_value(&comparison).map_err(|e| e.to_string())?);
        }
        if comparison.matches_except_process_ids || std::time::Instant::now() >= deadline {
            break (observed, comparison);
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    };
    if !service_comparison.matches_except_process_ids {
        let _ = elysiumd::package_service_state::store::Stored::create(
            &Path::new(STORE).join("service-observed-after"),
            &observed_after,
        );
        return Err(format!(
            "service baseline differs after reboot: {}",
            serde_json::to_string(&service_comparison).map_err(|e| e.to_string())?
        ));
    }
    let service_binding_verified = services.binding();
    drop(services);
    let restored = Path::new(STORE).join("restored-after-reboot");
    // Digests come from pre-reboot host evidence. Joint records additionally
    // select all reconstruction inputs through the product's held journal scope.
    let (journal_before, receipt, recovery_inputs) =
        match fs::symlink_metadata(Path::new(STORE).join("journal")) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let backup = Backup::open(
                    &Path::new(STORE).join("backup"),
                    manifest_digest,
                    plan_digest,
                )
                .map_err(str::to_owned)?;
                (
                    None,
                    backup.reconstruct(&restored).map_err(str::to_owned)?,
                    None,
                )
            }
            Err(error) => return Err(error.to_string()),
            Ok(_) => {
                let mut journal =
                    Store::open(&journal_path(plan_digest)).map_err(|e| e.to_string())?;
                let original_state = journal.latest().state;
                let owned = journal.latest().workload.is_some();
                if owned {
                    drop(journal);
                    let startup = elysiumd::package_recovery::StartupRecovery::open_with_workloads(
                        &Path::new(STORE).join("journal"),
                    )
                    .map_err(|e| e.to_string())?;
                    drop(startup);
                    journal = Store::open(&journal_path(plan_digest)).map_err(|e| e.to_string())?;
                }
                if (if owned {
                    Ok(journal.latest().state)
                } else {
                    journal.reconcile_interruption()
                })
                .map_err(|e| e.to_string())?
                    != State::RecoveryRequired
                {
                    return Err("reopened failure journal lost recovery gate".into());
                }
                let binding = journal
                    .latest()
                    .backup
                    .as_ref()
                    .ok_or("reopened journal backup missing")?;
                if binding.manifest_sha256 != manifest_digest || binding.plan_sha256 != plan_digest
                {
                    return Err("reopened journal digests differ from supervisor".into());
                }
                let service_binding = binding
                    .service_observation
                    .as_ref()
                    .ok_or("reopened service binding missing")?;
                if service_binding.file_sha256 != service_digest
                    || service_binding.plan_sha256 != plan_digest
                    || service_binding.bytes != service_binding_verified.bytes
                {
                    return Err("reopened journal service baseline differs from supervisor".into());
                }
                drop(journal);
                let (receipt, verified) =
                    reconstruct_bound(plan_digest, &restored, Some(&observed_after))?;
                let mut journal =
                    Store::open(&journal_path(plan_digest)).map_err(|e| e.to_string())?;
                let fingerprint = journal.latest().plan.before_fingerprint.clone();
                if journal.record_verified_success(fingerprint.clone()).is_ok()
                    || journal.record_applying(&fingerprint).is_ok()
                {
                    return Err("reopened journal permits success or replay".into());
                }
                (Some(original_state), receipt, Some(verified))
            }
        };
    let journal_bound = journal_before.is_some();
    verify_generated(&restored)?;
    let plan: Plan =
        serde_json::from_slice(&fs::read(restored.join("plan.json")).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    if plan.digest() != plan_digest {
        return Err("restored plan binding differs".into());
    }
    let state = CandidateState::capture(&restored).map_err(|e| e.to_string())?;
    let prior = CandidateState::capture(&Path::new(STORE).join("restored-before-reboot"))
        .map_err(|e| e.to_string())?;
    if !state.same_state(&prior) {
        return Err("persistent candidate state differs after reboot".into());
    }
    if journal_bound {
        verify_absent_failure_outputs(&restored)?;
    }
    let removed_files_restored = if plan.action == elysiumd::package_preflight::Action::Remove {
        for path in ["usr/sbin/mwan3", "etc/init.d/mwan3"] {
            if !fs::symlink_metadata(restored.join(path))
                .map_err(|e| e.to_string())?
                .is_file()
            {
                return Err("removed service file was not restored".into());
            }
        }
        let mut startup_link = false;
        for entry in fs::read_dir(restored.join("etc/rc.d")).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with('S')
                && name.ends_with("mwan3")
                && entry.file_type().map_err(|e| e.to_string())?.is_symlink()
            {
                startup_link = true;
            }
        }
        if !startup_link {
            return Err("removed startup link was not restored".into());
        }
        true
    } else {
        false
    };
    let upgraded_package_restored = if plan.action == elysiumd::package_preflight::Action::Upgrade {
        use elysiumd::package_inventory::{PackageManager, parse_database};
        let database =
            fs::read_to_string(restored.join("lib/apk/db/installed")).map_err(|e| e.to_string())?;
        let packages = parse_database(PackageManager::Apk, &database).map_err(str::to_owned)?;
        let requested = plan
            .changes
            .iter()
            .find(|c| c.package == plan.package)
            .ok_or("upgrade restoration target missing")?;
        if plan.package != "elysiumd"
            || !packages.iter().any(|p| {
                p.name == plan.package && Some(&p.version) == requested.from_version.as_ref()
            })
            || !fs::read(restored.join("etc/config/elysiumd"))
                .map_err(|e| e.to_string())?
                .ends_with(b"# elysium-upgrade-preservation\n")
        {
            return Err("upgrade did not restore original package and user configuration".into());
        }
        match fs::symlink_metadata(restored.join("etc/config/elysiumd.apk-new")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err("upgrade-only configuration leaked into recovery".into()),
        }
        true
    } else {
        false
    };
    Ok(
        json!({"receipt":receipt,"serviceBinding":service_binding_verified,"recoveryInputs":recovery_inputs,"serviceComparison":service_comparison,"firstServiceComparison":first_service_comparison,"serviceReadinessAttempts":service_readiness_attempts,"allManifestObjectsVerified":true,"apkStateIdentical":true,"generatedHardlinksRestored":true,"generatedInodeFlagsRestored":true,"planBound":true,"journalBound":journal_bound,"serviceJournalBound":journal_bound,"journalStateBeforeReconcile":journal_before,"preExecutionStateRestored":journal_bound,"partialScriptEffectsAbsent":journal_bound,"successAndReplayBlocked":journal_bound,"removedFilesAndStartupLinksRestored":removed_files_restored,"upgradedPackageAndConfigurationRestored":upgraded_package_restored,"journalState":if journal_bound {Some("recoveryRequired")} else {None},"liveRestore":false,"canExecute":false}),
    )
}
