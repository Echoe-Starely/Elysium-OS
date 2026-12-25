//! Frozen candidate uninstall fixture. Never executes against the active root.
use elysiumd::{
    package_candidate_state::CandidateState,
    package_native_lock::NativeApkLock,
    package_preflight::Action,
    package_transaction::{ChangeAction, Plan},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const BUNDLE: &str = "/tmp/elysium-package-candidate";
const ROOT: &str = "/tmp/elysium-package-candidate/rootfs";
const REMOVED_FILES: [&str; 2] = ["usr/sbin/mwan3", "etc/init.d/mwan3"];

fn apk(simulate: bool) -> Result<std::process::Output, String> {
    let mut command = Command::new("/usr/bin/apk");
    command.args([
        "--no-network",
        "--preserve-env",
        "--no-cache",
        "--no-logfile",
        "--no-progress",
        "--repositories-file",
        "/dev/null",
    ]);
    if simulate {
        command.arg("--simulate");
    }
    command.args(["del", "--", "mwan3"]);
    match elysiumd::package_command::capture(
        &mut command,
        256 * 1024,
        Duration::from_secs(30),
        false,
    ) {
        Ok(output) => Ok(output),
        Err(error) => {
            let prefix = if simulate {
                "removal-simulation"
            } else {
                "removal"
            };
            fs::write(format!("/tmp/{prefix}.stdout"), &error.stdout).map_err(|e| e.to_string())?;
            fs::write(format!("/tmp/{prefix}.stderr"), &error.stderr).map_err(|e| e.to_string())?;
            Err(error.to_string())
        }
    }
}

// Deliberately stale installed metadata in the disposable candidate only.
// Keep the sealed plan intact and prove the real native solver is refused
// before deleting files; restore the exact original bytes before the real run.
fn refuse_solver_mismatch(command: &mut Command, before: &CandidateState) -> Result<(), String> {
    let path = "/lib/apk/db/installed";
    let pinned = fs::File::open(path).map_err(|e| e.to_string())?;
    let metadata = pinned.metadata().map_err(|e| e.to_string())?;
    let times = fs::FileTimes::new()
        .set_accessed(metadata.accessed().map_err(|e| e.to_string())?)
        .set_modified(metadata.modified().map_err(|e| e.to_string())?);
    let original = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let target = "P:mwan3\nV:2.12.0-r3\n";
    if original.matches(target).count() != 1 {
        return Err("removal mismatch fixture target differs".into());
    }
    fs::write(path, original.replace(target, "P:mwan3\nV:2.12.0-r2\n"))
        .map_err(|e| e.to_string())?;
    let attempt = (|| {
        let changed = CandidateState::capture(Path::new("/")).map_err(|e| e.to_string())?;
        let output =
            elysiumd::package_command::capture(command, 4096, Duration::from_secs(10), false)
                .map_err(|e| e.to_string())?;
        if output.status.code() != Some(2)
            || !output.stdout.is_empty()
            || !String::from_utf8_lossy(&output.stderr)
                .contains("candidate APK solver differs from bound plan")
            || !changed
                .same_state(&CandidateState::capture(Path::new("/")).map_err(|e| e.to_string())?)
            || REMOVED_FILES
                .iter()
                .any(|path| !Path::new("/").join(path).is_file())
        {
            return Err(format!(
                "product removal did not refuse solver mismatch: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        Ok(())
    })();
    fs::write(path, original).map_err(|e| e.to_string())?;
    pinned.set_times(times).map_err(|e| e.to_string())?;
    attempt?;
    if !before.same_state(&CandidateState::capture(Path::new("/")).map_err(|e| e.to_string())?) {
        return Err("removal mismatch fixture did not restore APK metadata".into());
    }
    Ok(())
}

/// Non-mutating gate fixture. The actual deletion subsequently runs directly
/// under the product PID1, without this observer or a candidate report file.
pub fn checks() -> Result<Value, String> {
    if std::process::id() != 1 || std::env::var("IPKG_INSTROOT").as_deref() != Ok("/") {
        return Err("removal checks require isolated PID1".into());
    }
    let before = CandidateState::capture(Path::new("/")).map_err(|e| e.to_string())?;
    let mut command = super::candidate_execution::product_command()?;
    refuse_solver_mismatch(&mut command, &before)?;
    if fs::write("/plan.json", b"tamper").is_ok()
        || fs::rename("/plan.json", "/tmp/replaced-input").is_ok()
        || fs::remove_file("/plan.json").is_ok()
        || fs::hard_link("/plan.json", "/tmp/alias-input").is_ok()
    {
        return Err("removal checks changed sealed plan".into());
    }
    println!("sealed-inputs-protected product-removal-checks-protected");
    eprintln!("candidate-deliberate-exit");
    std::process::exit(7)
}

pub fn payload() -> Result<Value, String> {
    if std::env::var("IPKG_INSTROOT").as_deref() != Ok("/")
        || !fs::read_to_string("/proc/self/status")
            .map_err(|e| e.to_string())?
            .contains("Seccomp:\t2")
    {
        return Err("removal candidate context missing".into());
    }
    let product_entry = std::env::args().any(|arg| arg == "--product-apk");
    let plan: Plan = serde_json::from_slice(
        &fs::read(
            if product_entry || std::env::args().any(|arg| arg == "--sealed-inputs") {
                "/plan.json"
            } else {
                "/removal-plan.json"
            },
        )
        .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let before = CandidateState::capture(Path::new("/")).map_err(|e| e.to_string())?;
    let output = if product_entry {
        let mut command = super::candidate_execution::product_command()?;
        refuse_solver_mismatch(&mut command, &before)?;
        elysiumd::package_command::capture(&mut command, 256 * 1024, Duration::from_secs(40), false)
            .map_err(|error| {
                // Preserve bounded diagnostics even when the native entry fails.
                let _ = fs::write("/tmp/removal.stdout", &error.stdout);
                let _ = fs::write("/tmp/removal.stderr", &error.stderr);
                error.to_string()
            })?
    } else {
        let simulated = apk(true)?;
        fs::write("/tmp/removal-simulation.stdout", &simulated.stdout)
            .map_err(|e| e.to_string())?;
        fs::write("/tmp/removal-simulation.stderr", &simulated.stderr)
            .map_err(|e| e.to_string())?;
        if !simulated.status.success() || !simulated.stderr.is_empty() {
            return Err("removal simulation failed".into());
        }
        // This fixed fixture expects exactly the newly installed closure. Refuse
        // native solver disagreement BEFORE deletion; do not infer a plan afterward.
        let expected: BTreeSet<_> = plan
            .changes
            .iter()
            .map(|change| {
                format!(
                    "Purging {} ({})",
                    change.package,
                    change.from_version.as_deref().unwrap()
                )
            })
            .collect();
        let text = String::from_utf8(simulated.stdout).map_err(|e| e.to_string())?;
        let mut seen = BTreeSet::new();
        let mut summary = false;
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            if line.starts_with("OK:") && !summary {
                summary = true;
                continue;
            }
            if summary {
                return Err("unexpected simulation trailer".into());
            }
            let (number, change) = line
                .strip_prefix('(')
                .and_then(|s| s.split_once(") "))
                .ok_or("unsupported removal simulation")?;
            let (index, total) = number
                .split_once('/')
                .ok_or("missing simulation numbering")?;
            if index.trim().parse::<usize>().ok() != Some(seen.len() + 1)
                || total.trim().parse::<usize>().ok() != Some(expected.len())
                || !expected.contains(change)
                || !seen.insert(change.to_owned())
            {
                return Err("native removal solver differs from fixture plan".into());
            }
        }
        if !summary
            || seen != expected
            || !before
                .same_state(&CandidateState::capture(Path::new("/")).map_err(|e| e.to_string())?)
        {
            return Err("simulation incomplete or changed APK state".into());
        }
        apk(false)?
    };
    fs::write("/tmp/removal.stdout", &output.stdout).map_err(|e| e.to_string())?;
    fs::write("/tmp/removal.stderr", &output.stderr).map_err(|e| e.to_string())?;
    let stdout = String::from_utf8(output.stdout).map_err(|e| e.to_string())?;
    if !output.status.success()
        || !output.stderr.is_empty()
        || stdout.contains("ERROR")
        || stdout.contains("WARNING")
    {
        return Err(format!(
            "native removal diagnostics require review: {}; {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let process_count = fs::read_dir("/proc")
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().parse::<u32>().is_ok())
        .count();
    if process_count != 1 {
        return Err("removal left background processes".into());
    }
    let report = json!({"simulationMatched":true,"simulationReadOnly":true,"nativeExitCode":0,
        "scriptsDisabled":false,"offlineRootSemantics":true,"onlySupervisorRemains":true,
        "productApkEntry":product_entry,"productApkEntryRefusals":if product_entry {2} else {0},
        "productApkSolverRefusals":if product_entry {1} else {0},
        "productRuntimeProtected":product_entry,"productRuntimeMutationRefusals":if product_entry {4} else {0}});
    fs::write(
        "/tmp/removal-report.json",
        serde_json::to_vec(&report).unwrap(),
    )
    .map_err(|e| e.to_string())?;
    Ok(report)
}

pub fn run() -> Result<Value, String> {
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu") {
        return Err("disposable guest marker required".into());
    }
    let owned = super::owned_execution::enabled();
    if owned
        && (!super::durable::enabled()
            || std::env::var("ELYSIUM_REMOVAL_RECOVERY").as_deref() != Ok("1"))
    {
        return Err("owned lifecycle requires durable recovery baseline".into());
    }
    let mut coordinator = if owned {
        Some(
            elysiumd::package_coordinator::Coordinator::initialize(Path::new(
                "/root/package-candidate-store/journal",
            ))
            .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    let mut lock = Some(NativeApkLock::acquire().map_err(|e| e.to_string())?);
    let outer_before = super::candidate::hashes("/")?;
    let services_before = super::candidate::services()?;
    let modules_before = fs::read("/proc/modules").map_err(|e| e.to_string())?;
    let before = CandidateState::capture(Path::new(ROOT)).map_err(|e| e.to_string())?;
    for path in REMOVED_FILES {
        if !fs::symlink_metadata(Path::new(ROOT).join(path))
            .map_err(|e| e.to_string())?
            .is_file()
        {
            return Err(format!("expected installed file missing: {path}"));
        }
    }
    let mut plan: Plan =
        serde_json::from_slice(&fs::read(format!("{ROOT}/plan.json")).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    if plan.action != Action::Install
        || plan.package != "mwan3"
        || plan.changes.len() != 23
        || plan
            .changes
            .iter()
            .any(|c| c.action != ChangeAction::Install)
    {
        return Err("expected frozen fresh-install fixture".into());
    }
    plan.action = Action::Remove;
    plan.before_fingerprint = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&super::candidate::hashes(ROOT)?).unwrap())
    );
    for change in &mut plan.changes {
        change.action = ChangeAction::Remove;
        change.from_version = change.to_version.take();
    }
    if owned {
        plan.before_fingerprint =
            elysiumd::package_preflight::local_preflight(elysiumd::package_preflight::Intent {
                action: elysiumd::package_preflight::Action::Install,
                package: "mwan3".into(),
            })
            .state_fingerprint
            .ok_or("outer lifecycle fingerprint unavailable")?;
    }
    plan.validate().map_err(str::to_owned)?;
    if owned {
        // Create the mount placeholder before the complete removal baseline.
        // No extra ELF is copied into the candidate/reconstruction budget.
        use std::os::unix::fs::PermissionsExt;
        fs::write(
            format!("{ROOT}/candidate-apk-runner"),
            b"runtime supplied by trusted launcher\n",
        )
        .map_err(|e| e.to_string())?;
        fs::set_permissions(
            format!("{ROOT}/candidate-apk-runner"),
            fs::Permissions::from_mode(0o500),
        )
        .map_err(|e| e.to_string())?;
    }
    fs::write(
        format!("{ROOT}/removal-plan.json"),
        serde_json::to_vec(&plan).unwrap(),
    )
    .map_err(|e| e.to_string())?;
    let mut baseline = if std::env::var("ELYSIUM_REMOVAL_RECOVERY").as_deref() == Ok("1") {
        // Bind the pre-uninstall tree to the removal intent, not to the earlier
        // installation plan. Persist Applying BEFORE the first removal write.
        fs::write(
            format!("{ROOT}/plan.json"),
            serde_json::to_vec(&plan).unwrap(),
        )
        .map_err(|e| e.to_string())?;
        if owned {
            None
        } else {
            Some(super::persistence::baseline(Path::new(ROOT), &plan)?)
        }
    } else {
        None
    };
    let execution = if owned {
        let (result, saved, held) = super::owned_execution::lifecycle(
            coordinator.take().ok_or("owned coordinator missing")?,
            &plan,
            lock.take().ok_or("native preparation lock missing")?,
        )?;
        baseline = Some(saved);
        coordinator = Some(held);
        result
    } else if super::durable::enabled() && baseline.is_some() {
        super::private_candidate::run(&plan.digest(), "remove")?
    } else {
        execute()?
    };
    let controller_settings = execution["controllerSettings"].clone();
    let after = CandidateState::capture(Path::new(ROOT)).map_err(|e| e.to_string())?;
    let assessment = before
        .assess_removal(&after, &plan)
        .map_err(|e| e.to_string())?;
    // Concrete files and startup links are checked outside the stopped jail.
    for path in REMOVED_FILES {
        match fs::symlink_metadata(Path::new(ROOT).join(path)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err(format!("removed file remains: {path}")),
        }
    }
    for entry in fs::read_dir(format!("{ROOT}/etc/rc.d")).map_err(|e| e.to_string())? {
        if entry
            .map_err(|e| e.to_string())?
            .file_name()
            .to_string_lossy()
            .ends_with("mwan3")
        {
            return Err("removed service startup link remains".into());
        }
    }
    if let Some(lock) = &lock {
        lock.validate().map_err(|e| e.to_string())?;
    }
    if owned && coordinator.as_ref().and_then(|c| c.current()).is_none() {
        return Err("coordinator not retained through assessment".into());
    }
    if outer_before != super::candidate::hashes("/")?
        || services_before != super::candidate::services()?
        || super::candidate::module_inventory(&modules_before)?
            != super::candidate::module_inventory(
                &fs::read("/proc/modules").map_err(|e| e.to_string())?,
            )?
    {
        return Err("removal changed outer state".into());
    }
    let payload: Value = if owned {
        if fs::symlink_metadata(format!("{ROOT}/tmp/removal-report.json"))
            .err()
            .is_none_or(|e| e.kind() != std::io::ErrorKind::NotFound)
        {
            return Err("product removal must not consume candidate report".into());
        }
        let checked = &execution["privateExecution"]["productPayloadFailureChecks"];
        if execution["productRemoval"]["nativeExitCode"] != 0
            || execution["productPid1Verified"] != true
            || (!super::product_entry::enabled() && checked["productRemovalEntryChecks"] != true)
        {
            return Err("direct product removal evidence missing".into());
        }
        let mut payload = json!({"simulationMatched":true,"simulationReadOnly":true,"nativeExitCode":0,
            "scriptsDisabled":false,"offlineRootSemantics":true,"payloadStopped":true,
            "productApkEntry":true,"productApkEntryRefusals":2,"productApkSolverRefusals":1,
            "productRuntimeProtected":true,"productRuntimeMutationRefusals":4,
            "productPid1Verified":true,"candidateReportAbsent":true});
        if super::product_entry::enabled() {
            for field in [
                "productApkEntryRefusals",
                "productApkSolverRefusals",
                "productRuntimeMutationRefusals",
            ] {
                payload[field] = json!(0);
            }
        }
        payload
    } else {
        serde_json::from_slice(
            &fs::read(format!("{ROOT}/tmp/removal-report.json")).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?
    };
    let persistent_recovery = baseline.map(|mut saved| {
        // The host terminates this disposable VM before any recovery begins.
        // A successful APK exit never implicitly finalizes this transaction.
        saved["recoveryDeferred"] = json!(true);
        saved["recoveryStarted"] = json!(false);
        saved
    });
    Ok(
        json!({"testOnly":true,"canExecute":false,"plan":plan,"supervisorAssessment":assessment,
        "payload":payload,"outerStateUnchanged":true,"outerServicesUnchanged":true,
        "outerModuleInventoryUnchanged":true,"selectedFilesAbsent":true,"startupLinksAbsent":true,
        "controllerSettings":controller_settings,"execution":execution,"persistentRecovery":persistent_recovery,"candidateStorageAfter":super::storage::inspect()?,
        "serviceActivation":"deferredNotTested"}),
    )
}

pub(super) fn execute_product(
    context: &super::owned_handoff::Context,
    executor: &elysiumd::package_candidate_execution::Removal<'_>,
) -> Result<Value, String> {
    let mut verified = false;
    let controllers = super::resources::Controllers::enable_for_disposable_guest()?;
    let result = executor.execute_observed(|running| {
        if running && !verified {
            verified = super::candidate_execution::product_pid1(context)?;
        }
        Ok(())
    });
    // Always retain the product's bounded diagnostics, including refusals.
    let diagnostics = executor.diagnostics().map_err(|e| e.to_string())?;
    fs::write(
        format!("{BUNDLE}/removal-ujail.stdout"),
        &diagnostics.stdout,
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        format!("{BUNDLE}/removal-ujail.stderr"),
        &diagnostics.stderr,
    )
    .map_err(|e| e.to_string())?;
    let restored = controllers.finish()?;
    let report = result.map_err(|e| e.to_string())?;
    if !verified || executor.execute().is_ok() {
        return Err("direct product PID1 observation or replay refusal missing".into());
    }
    Ok(json!({"controllerSettings":restored,"productRemoval":report,"productPid1Verified":true}))
}

pub(super) fn execute() -> Result<Value, String> {
    execute_owned(None, None)
}
pub(super) fn execute_owned(
    owned: Option<&super::owned_handoff::Context>,
    published: Option<&elysiumd::package_candidate_bundle::Bundle<'_>>,
) -> Result<Value, String> {
    if owned.is_some() != published.is_some() {
        return Err("owned execution requires product bundle".into());
    }
    if published.is_none() {
        let mut config: Value = serde_json::from_slice(
            &fs::read(format!("{BUNDLE}/config.json")).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        if config["root"]["path"] != ROOT {
            return Err("unexpected removal root".into());
        }
        config["linux"]["cgroupsPath"] = json!(match owned {
            Some(c) => c.payload_path().map_err(|e| e.to_string())?,
            None => super::resources::candidate_cgroup_path().into(),
        });
        config["process"]["args"] = json!(["/probe", "--candidate-removal-payload"]);
        fs::write(
            format!("{BUNDLE}/config.json"),
            serde_json::to_vec_pretty(&config).unwrap(),
        )
        .map_err(|e| e.to_string())?;
    }
    let bundle_path = match published {
        Some(bundle) => bundle
            .path()
            .map_err(|e| e.to_string())?
            .to_str()
            .ok_or("bundle path not UTF-8")?,
        None => BUNDLE,
    };
    let controllers = super::resources::Controllers::enable_for_disposable_guest()?;
    let status = if let Some(bundle) = published {
        super::private_candidate::execute_published(
            bundle,
            &format!("{BUNDLE}/removal-ujail.stdout"),
            &format!("{BUNDLE}/removal-ujail.stderr"),
            |_| Ok(()),
        )?
    } else {
        let group = super::resources::CandidatePayload::new(owned)?;
        let mut child = Command::new("/sbin/ujail")
            .env_clear()
            .args([
                "-E",
                "-i",
                "-n",
                "elysium-candidate-removal",
                "-J",
                bundle_path,
            ])
            .stdin(Stdio::null())
            .stdout(
                fs::File::create(format!("{BUNDLE}/removal-ujail.stdout"))
                    .map_err(|e| e.to_string())?,
            )
            .stderr(
                fs::File::create(format!("{BUNDLE}/removal-ujail.stderr"))
                    .map_err(|e| e.to_string())?,
            )
            .spawn()
            .map_err(|e| e.to_string())?;
        let deadline = Instant::now() + Duration::from_secs(90);
        let status = loop {
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                break status;
            }
            if Instant::now() >= deadline {
                group.kill()?;
                let _ = child.kill();
                let _ = child.wait();
                return Err("candidate removal timeout".into());
            }
            thread::sleep(Duration::from_millis(20));
        };
        group.kill()?;
        group.remove()?;
        status
    };
    let controller_settings = controllers.finish()?;
    if !status.success() {
        return Err(format!("removal jail {status}"));
    }
    Ok(json!({"controllerSettings":controller_settings}))
}
