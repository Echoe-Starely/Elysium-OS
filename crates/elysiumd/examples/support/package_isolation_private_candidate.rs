//! Actual controlled APK stages in a dedicated private, continuously locked worker.
//! Disposable fixtures only; no product HTTP or active-root mutation authority.
use elysiumd::{
    package_coordinator::Coordinator,
    package_workspace_mount::{self, private::Namespace},
};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{self, Write},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
    process::Command,
    time::Duration,
};
const ROOT: &str = "/tmp/elysium-package-candidate/rootfs";
const STORE: &str = "/root/package-candidate-store";
struct WorkerPreparation {
    checks: Value,
    materials: Option<elysiumd::package_candidate_materials::Materials>,
}
fn guard(plan: &str, mode: &str) -> Result<(), String> {
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu")
        || !elysiumd::package_transaction::fingerprint(plan)
        || !["install", "upgrade", "remove"].contains(&mode)
    {
        return Err("invalid private candidate worker request".into());
    }
    Ok(())
}
fn execute_bound(
    namespace: &mut Namespace,
    image: &File,
    bound: &elysiumd::package_transaction::Plan,
    plan: &str,
    mode: &str,
    handoff: Option<Option<&super::owned_handoff::Context>>,
) -> io::Result<Value> {
    namespace.with_candidate_mount(image, Path::new(ROOT), false, |_, mounted| {
        execute_mounted(image, bound, plan, mode, handoff, mounted, None)
    })
}
fn execute_mounted(
    image: &File,
    bound: &elysiumd::package_transaction::Plan,
    plan: &str,
    mode: &str,
    handoff: Option<Option<&super::owned_handoff::Context>>,
    mounted: &elysiumd::package_workspace_mount::Receipt,
    workspace: Option<&mut WorkerPreparation>,
) -> io::Result<Value> {
    let (workspace_checks, mut materials) = match workspace {
        Some(prepared) => (Some(&prepared.checks), prepared.materials.take()),
        None => (None, None),
    };
    let prepared = handoff.is_some();
    let owned = handoff.flatten();
    if bound.digest() != plan
        || bound.action
            != match mode {
                "install" => elysiumd::package_preflight::Action::Install,
                "upgrade" => elysiumd::package_preflight::Action::Upgrade,
                _ => elysiumd::package_preflight::Action::Remove,
            }
    {
        return Err(io::Error::other("private worker plan action mismatch"));
    }
    if Coordinator::open(&Path::new(STORE).join("journal"))
        .err()
        .is_none_or(|e| e.kind() != io::ErrorKind::WouldBlock)
        || super::execution_image::open().is_ok()
    {
        return Err(io::Error::other(
            "private execution scopes were not exclusive",
        ));
    }

    use sha2::{Digest, Sha256};
    let baseline = if mode != "install" {
        owned
            .map(|context| context.verify_candidate_baseline(Path::new(ROOT)))
            .transpose()?
    } else {
        None
    };
    let current = if owned.is_some() && mode != "install" {
        elysiumd::package_preflight::local_preflight(elysiumd::package_preflight::Intent {
            action: elysiumd::package_preflight::Action::Install,
            package: "mwan3".into(),
        })
        .state_fingerprint
        .ok_or_else(|| io::Error::other("lifecycle outer state unavailable"))?
    } else if mode == "install" {
        // Installation uses the authenticated outer preflight
        // fingerprint; verify candidate APK inputs still match
        // that locked outer system before the isolated write.
        if super::candidate::hashes(ROOT).map_err(io::Error::other)?
            != super::candidate::hashes("/").map_err(io::Error::other)?
        {
            return Err(io::Error::other("candidate initial APK inputs changed"));
        }
        elysiumd::package_preflight::local_preflight(elysiumd::package_preflight::Intent {
            action: elysiumd::package_preflight::Action::Install,
            package: bound.package.clone(),
        })
        .state_fingerprint
        .ok_or_else(|| io::Error::other("install preflight state unavailable"))?
    } else {
        format!(
            "{:x}",
            Sha256::digest(
                serde_json::to_vec(&super::candidate::hashes(ROOT).map_err(io::Error::other)?)
                    .map_err(io::Error::other)?
            )
        )
    };
    if current != bound.before_fingerprint {
        return Err(io::Error::other(
            "candidate changed before private execution",
        ));
    }
    let failure_checks = owned
        .map(|context| super::candidate_execution::verify(context, image, Path::new(ROOT), mode))
        .transpose()?;
    if owned.is_some() {
        super::candidate_execution::checkpoint(mode, "payload-refusals-complete")?;
    }
    let removal_precheck = owned
        .filter(|_| mode == "remove")
        .map(|context| super::candidate_execution::precheck(context, image, Path::new(ROOT)))
        .transpose()?;
    if owned.is_some() {
        super::candidate_execution::checkpoint(mode, "removal-precheck-complete")?;
    }
    let mut material_report = None;
    let removal = if let Some(context) = owned.filter(|_| mode == "remove") {
        let (inputs, runtime, report) = materials
            .take()
            .ok_or_else(|| io::Error::other("prepared removal materials absent"))?
            .into_parts(context, Path::new(ROOT))?;
        material_report = Some(report);
        Some(elysiumd::package_candidate_execution::Removal::publish(
            context,
            image,
            Path::new(ROOT),
            inputs,
            runtime,
            &super::candidate_execution::bundle_path("owned-remove-bundle")?,
        )?)
    } else {
        None
    };
    let install = if let Some(context) = owned.filter(|_| {
        mode == "install" && std::env::var("ELYSIUM_CANDIDATE_FAULT").map_or(true, |v| v == "none")
    }) {
        let (inputs, runtime, report) = materials
            .take()
            .ok_or_else(|| io::Error::other("prepared install materials absent"))?
            .into_parts(context, Path::new(ROOT))?;
        material_report = Some(report);
        Some(elysiumd::package_candidate_execution::Install::publish(
            context,
            image,
            Path::new(ROOT),
            inputs,
            runtime,
            &super::candidate_execution::bundle_path("owned-install-bundle")?,
        )?)
    } else {
        None
    };
    let published = if mode == "remove" || install.is_some() {
        None
    } else if let Some(context) = owned {
        let mut args = match mode {
            "install" => vec!["/probe", "--candidate-payload", "--product-apk"],
            "upgrade" => vec!["/probe", "--candidate-upgrade-payload", "upgrade"],
            _ => unreachable!(),
        };
        // Explicit fixture arguments replace test-only environment
        // edits. The published product profile is never modified.
        if mode == "install" {
            let old: Value =
                serde_json::from_slice(&fs::read("/tmp/elysium-package-candidate/config.json")?)
                    .map_err(io::Error::other)?;
            for (flag, arg) in [
                ("ELYSIUM_CANDIDATE_STORAGE_FULL=1", "--test-storage-full"),
                ("ELYSIUM_CANDIDATE_PERSIST=1", "--test-persist"),
            ] {
                if old["process"]["env"]
                    .as_array()
                    .is_some_and(|env| env.iter().any(|v| v == flag))
                {
                    args.push(arg);
                }
            }
        }
        if elysiumd::package_candidate_profile::build(
            context,
            &File::open("/dev/null")?,
            Path::new(ROOT),
            &args,
        )
        .is_ok()
        {
            return Err(io::Error::other("policy accepted unrelated backing image"));
        }
        let inputs = super::candidate_execution::inputs(context, Path::new(ROOT), mode)?;
        let profile = elysiumd::package_candidate_profile::build_with_inputs(
            context,
            image,
            Path::new(ROOT),
            &args,
            inputs,
        )?;
        let profile = if mode == "install" {
            profile.with_runtime(super::candidate_execution::runtime(context)?)?
        } else {
            profile
        };
        if profile.mounted() != mounted {
            return Err(io::Error::other("policy mount identity differs"));
        }
        Some(elysiumd::package_candidate_bundle::Bundle::publish(
            profile,
            &super::candidate_execution::bundle_path(&format!("owned-{mode}-bundle"))?,
        )?)
    } else {
        None
    };
    let product_published = published.is_some() || removal.is_some() || install.is_some();
    if owned.is_some() {
        super::candidate_execution::checkpoint(mode, "executor-published")?;
    }
    let validate_publication = || -> io::Result<()> {
        if let Some(bundle) = &published {
            bundle.validate()?;
        }
        if let Some(executor) = &removal {
            executor.validate()?;
        }
        if let Some(executor) = &install {
            executor.validate()?;
        }
        Ok(())
    };
    let path = published
        .as_ref()
        .map(|b| b.path())
        .or_else(|| removal.as_ref().map(|r| r.path()))
        .or_else(|| install.as_ref().map(|r| r.path()))
        .transpose()?
        .map(Path::to_path_buf);
    if let Some(path) = path {
        let config = path.join("config.json");
        let original = fs::read(&config)?;
        let mut changed = original.clone();
        changed[0] = b'[';
        fs::write(&config, &changed)?;
        let changed_rejected = validate_publication().is_err();
        fs::write(&config, &original)?;
        if !changed_rejected {
            return Err(io::Error::other("bundle accepted same-size tamper"));
        }
        validate_publication()?;
        let extra = path.join("unexpected-fixture");
        fs::write(&extra, b"fixture")?;
        let extra_rejected = validate_publication().is_err();
        fs::remove_file(extra)?;
        if !extra_rejected {
            return Err(io::Error::other("bundle accepted extra entry"));
        }
        validate_publication()?;
    }
    if std::env::var("ELYSIUM_CANDIDATE_FAULT").as_deref() == Ok("postCommitWorkerKill") {
        if mode != "install" {
            return Err(io::Error::other("interruption fixture requires install"));
        }
        let ready = json!({"privateExecution":{"scope":"disposableInterruptedCandidateExecutionOnly","mountedRoot":mounted,"planSha256":plan,"coordinatorHeld":true,"freshStateVerified":true,"candidateRegistryHeld":true,"preparationHeldByParent":prepared,"sealedPlanVerified":prepared,"productCandidatePolicyBound":owned.is_some(),"productBundlePublished":product_published,"productBundleTamperingRejected":product_published,"productPayloadFailureChecks":failure_checks,"canExecute":false}});
        let mut ready = ready;
        ready["privateExecution"]["productMaterialsChecks"] = workspace_checks
            .map(|checks| &checks["materials"])
            .cloned()
            .unwrap_or(Value::Null);
        ready["privateExecution"]["productWorkspaceChecks"] = json!(workspace_checks);
        ready["privateExecution"]["productWorkspaceEntered"] = json!(workspace_checks.is_some());
        if super::supervisor_crash::enabled() {
            super::supervisor_crash::save_ready(&ready).map_err(io::Error::other)?;
        }
        println!("{ready}");
        std::io::stdout().flush()?;
    }
    if owned.is_some() {
        super::candidate_execution::checkpoint(mode, "publication-proofs-complete")?;
    }
    let mut result = match mode {
        "install" => match owned {
            Some(context) => match &install {
                Some(executor) => super::candidate::execute_product(context, executor),
                None => super::candidate::execute_owned(
                    context,
                    published
                        .as_ref()
                        .ok_or_else(|| io::Error::other("owned bundle missing"))?,
                ),
            },
            None => super::candidate::execute(),
        },
        "upgrade" => super::upgrade::stage_owned("upgrade", owned, published.as_ref()),
        "remove" => match (owned, removal.as_ref()) {
            (Some(context), Some(executor)) => super::removal::execute_product(context, executor),
            _ => super::removal::execute_owned(owned, published.as_ref()),
        },
        _ => unreachable!(),
    }
    .map_err(io::Error::other)?;
    if owned.is_some() {
        super::candidate_execution::checkpoint(mode, "payload-executed")?;
    }
    validate_publication()?;
    result["privateExecution"] = json!({"scope":"disposableLockedCandidateExecutionOnly","mountedRoot":mounted,"planSha256":plan,"coordinatorHeld":true,"freshStateVerified":true,"candidateRegistryHeld":true,"preparationHeldByParent":prepared,"sealedPlanVerified":prepared,"candidateBaseline":baseline,"productCandidatePolicyBound":owned.is_some(),"productBundlePublished":product_published,"productBundleTamperingRejected":product_published,"productPayloadFailureChecks":failure_checks,"canExecute":false});
    result["privateExecution"]["productPayloadExecutionVerified"] = json!(product_published);
    result["privateExecution"]["productRemovalPrecheck"] = json!(removal_precheck);
    result["privateExecution"]["productMaterials"] = json!(material_report);
    result["privateExecution"]["productMaterialsChecks"] = workspace_checks
        .map(|checks| &checks["materials"])
        .cloned()
        .unwrap_or(Value::Null);
    Ok(result)
}

pub fn prepared_worker(plan: &str, mode: &str, descriptor: &str) -> Result<Value, String> {
    guard(plan, mode)?;
    if mode != "install" {
        return Err("fresh prepared transport currently supports install only".into());
    }
    let bound = super::prepared_plan::receive(descriptor, plan)?;
    if elysiumd::package_native_lock::NativeApkLock::acquire()
        .err()
        .is_none_or(|e| e.kind() != io::ErrorKind::WouldBlock)
    {
        return Err("live parent's native preparation lock missing".into());
    }
    let mut namespace = Namespace::enter().map_err(|e| e.to_string())?;
    let (mut result, recovery_mount) = super::reserved::with_root(plan, || {
        super::execution_image::open()?
            .with_candidate_plan(plan, |image| {
                execute_bound(&mut namespace, image, &bound, plan, mode, Some(None))
            })
            .map_err(|e| e.to_string())
    })?;
    result["privateExecution"]["recoveryMount"] =
        serde_json::to_value(recovery_mount).map_err(|e| e.to_string())?;
    result["privateExecution"]["sealedPlanVerified"] = json!(true);
    Ok(result)
}
pub(super) fn worker_paths() -> elysiumd::package_candidate_worker::Paths<'static> {
    elysiumd::package_candidate_worker::Paths {
        recovery_catalog: Path::new("/root/package-workspace-catalog"),
        recovery_images: Path::new("/root/package-candidate-backing/reservations"),
        recovery_root: Path::new(STORE),
        candidate_catalog: Path::new("/root/package-execution-catalog"),
        candidate_images: Path::new("/root/package-execution-backing/images"),
        candidate_root: Path::new(ROOT),
    }
}
pub(super) fn service_resources(
    plan: &elysiumd::package_transaction::Plan,
) -> io::Result<elysiumd::package_candidate_resources::Prepared> {
    let (source, digest) = super::candidate_execution::runtime_source()?;
    elysiumd::package_candidate_resources::Prepared::capture(plan, worker_paths(), &source, &digest)
}
pub fn owned_worker(plan: &str, mode: &str, descriptors: &[String]) -> Result<Value, String> {
    guard(plan, mode)?;
    let entry_arguments = std::iter::once(plan.to_owned())
        .chain(descriptors.iter().cloned())
        .collect::<Vec<_>>();
    if elysiumd::package_candidate_entry::work(&entry_arguments)
        .err()
        .is_none_or(|e| e.to_string() != "invalid candidate product runtime")
    {
        return Err("fixed worker accepted the test probe as its product executable".into());
    }
    super::owned_handoff::resource_refusals(plan, descriptors).map_err(|e| e.to_string())?;
    let mut context =
        super::owned_handoff::Context::receive(plan, descriptors).map_err(|e| e.to_string())?;
    context.verify().map_err(|e| e.to_string())?;
    super::candidate_execution::checkpoint(mode, "worker-start").map_err(|e| e.to_string())?;
    let mut workspace_checks =
        super::worker::verify(&context, worker_paths()).map_err(|e| e.to_string())?;
    workspace_checks["wrongProductImageRefused"] = json!(true);
    let resources = context.take_resources().map_err(|e| e.to_string())?;
    if context.take_resources().is_ok() {
        return Err("service resources consumed twice".into());
    }
    workspace_checks["serviceResources"] =
        json!({"report":resources.report(),"refusals":8,"consumedOnce":true,"canExecute":false});
    let selected = resources.selected_paths();
    let selected_paths = elysiumd::package_candidate_worker::Paths {
        recovery_catalog: &selected[0],
        recovery_images: &selected[1],
        recovery_root: &selected[2],
        candidate_catalog: &selected[3],
        candidate_images: &selected[4],
        candidate_root: &selected[5],
    };
    super::candidate_execution::checkpoint(mode, "workspace-checks-complete")
        .map_err(|e| e.to_string())?;
    let completed = elysiumd::package_candidate_worker::Worker::enter(&context, selected_paths)
        .and_then(|worker| {
            worker.run(|image, mounted| {
                let mut checks = workspace_checks.clone();
                let (material_checks, materials) = super::candidate_execution::material_checks(
                    &context,
                    Path::new(ROOT),
                    mode,
                    resources,
                )?;
                checks["materials"] = material_checks;
                super::candidate_execution::checkpoint(mode, "materials-captured")?;
                let mut prepared = WorkerPreparation { checks, materials };
                if mode == "install" {
                    if std::env::var("ELYSIUM_CANDIDATE_FAULT").is_ok_and(|v| v != "none") {
                        prepared.materials = None;
                    }
                    super::candidate::inject_owned_hook().map_err(io::Error::other)?;
                }
                execute_mounted(
                    image,
                    context.plan(),
                    plan,
                    mode,
                    Some(Some(&context)),
                    mounted,
                    Some(&mut prepared),
                )
            })
        })
        .map_err(|e| e.to_string())?;
    let mut result = completed.value;
    result["privateExecution"]["recoveryMount"] = json!(completed.recovery_mount);
    result["privateExecution"]["productWorkspace"] = json!({
        "scope":"ownedWorkerWorkspaceOnly", "candidateMount":completed.candidate_mount,
        "baseline":completed.baseline, "payloadStoppedBeforeUnmount":true,
        "registeredImagesHeld":true, "canExecute":false
    });
    result["privateExecution"]["sealedOwnershipVerified"] = json!(true);
    result["privateExecution"]["productWorkspaceChecks"] = workspace_checks;
    Ok(result)
}
pub fn owned_owner(plan: &str, descriptors: &[String]) -> Result<Value, String> {
    guard(plan, "install")?;
    let entry_arguments = std::iter::once(plan.to_owned())
        .chain(descriptors.iter().cloned())
        .collect::<Vec<_>>();
    if elysiumd::package_candidate_entry::supervise(&entry_arguments)
        .err()
        .is_none_or(|e| e.to_string() != "invalid candidate product runtime")
    {
        return Err("fixed supervisor accepted the test probe as its product executable".into());
    }
    let context =
        super::owned_handoff::Context::observer(plan, descriptors).map_err(|e| e.to_string())?;
    if elysiumd::package_native_lock::NativeApkLock::acquire()
        .err()
        .is_none_or(|e| e.kind() != io::ErrorKind::WouldBlock)
    {
        return Err("owned supervisor lost original native lock".into());
    }
    let mode = match context.plan().action {
        elysiumd::package_preflight::Action::Install => "install",
        elysiumd::package_preflight::Action::Upgrade => "upgrade",
        elysiumd::package_preflight::Action::Remove => "remove",
    };
    let guardian_file = if super::supervisor_crash::enabled() {
        Some(super::supervisor_crash::create_report()?)
    } else {
        None
    };
    let mut guardian = super::owned_guardian::start(&context, guardian_file.as_ref())?;
    guardian.refuse_disarm_for_recovery_test()?;
    let guardian = if super::coordinator_crash::enabled() {
        guardian.interrupt_for_recovery_test()?;
        None
    } else {
        Some(guardian)
    };
    let mut command = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    command
        .env_clear()
        .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
        .env("ELYSIUM_RESERVED_WORKSPACE", "1")
        .env("ELYSIUM_DURABLE_CANDIDATE", "1")
        .env("ELYSIUM_OWNED_CANDIDATE", "1")
        .args(["--owned-candidate-worker", plan, mode]);
    let worker_kill =
        std::env::var("ELYSIUM_CANDIDATE_FAULT").as_deref() == Ok("postCommitWorkerKill");
    if let Ok(fault) = std::env::var("ELYSIUM_CANDIDATE_FAULT")
        && fault != "none"
    {
        command.env("ELYSIUM_CANDIDATE_FAULT", fault);
    }
    if super::supervisor_crash::enabled() {
        command.env("ELYSIUM_SUPERVISOR_INTERRUPT", "1");
    }
    if super::coordinator_crash::enabled() {
        command.env("ELYSIUM_COORDINATOR_INTERRUPT", "1");
    }
    if std::env::var("ELYSIUM_CANDIDATE_TRACE").as_deref() == Ok("1") {
        command.env("ELYSIUM_CANDIDATE_TRACE", "1");
    }
    let stopped = match guardian {
        Some(guardian) => guardian.run_worker(command)?,
        None => {
            // Deliberate all-owners-gone fault only: guardian was already killed.
            context
                .forward(&mut command, true)
                .map_err(|e| e.to_string())?;
            let _ = elysiumd::package_command::capture(
                &mut command,
                65536,
                Duration::from_secs(120),
                false,
            );
            context.stop_owned().map_err(|e| e.to_string())?;
            return Err("interrupted coordinator unexpectedly returned".into());
        }
    };
    let outcome = stopped.output;
    let proof = stopped.quiescent;
    let mut guardian = stopped.guardian;
    guardian["productWorkerLifecycleVerified"] = json!(true);
    guardian["earlyDisarmRefused"] = json!(true);
    let output = outcome.map_err(|e| e.to_string())?;
    let mut report: Value = if worker_kill {
        use std::os::unix::process::ExitStatusExt;
        let lines = std::str::from_utf8(&output.stdout)
            .map_err(|e| e.to_string())?
            .lines()
            .map(serde_json::from_str::<Value>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        if output.status.signal() != Some(libc::SIGKILL)
            || lines.len() != 2
            || lines[1]["kind"] != "actualApkHookBlocked"
            || lines[1]["ujailStillRunning"] != true
        {
            return Err(format!(
                "owned APK worker interruption differs: {} {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        let mut result = lines[0].clone();
        result["workerSignal"] = json!(libc::SIGKILL);
        result
    } else {
        if !output.status.success() {
            return Err(format!(
                "owned APK worker: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())?
    };
    report["diagnosticTrace"] =
        json!(std::env::var("ELYSIUM_CANDIDATE_TRACE").as_deref() == Ok("1"));
    report["privateExecution"]["persistentOwnershipVerified"] = json!(true);
    report["privateExecution"]["supervisorCleanup"] = json!({"scope":"persistedFrozenEmptyWorkload","allGroupsRemoved":false,"kernelQuiescent":true,"canExecute":false});
    report["privateExecution"]["guardian"] = guardian;
    report["privateExecution"]["wrongSupervisorImageRefused"] = json!(true);
    context.observe_stopped().map_err(|e| e.to_string())?;
    drop(proof);
    Ok(report)
}
fn owner_command(
    plan: &elysiumd::package_transaction::Plan,
) -> Result<(Command, fs::Metadata, u64, bool), String> {
    guard(&plan.digest(), "install")?;
    detach_view(&plan.digest())?;
    let covered = fs::metadata(ROOT).map_err(|e| e.to_string())?;
    let parent_ns = fs::metadata("/proc/self/ns/mnt")
        .map_err(|e| e.to_string())?
        .ino();
    let mut command = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    command
        .env_clear()
        .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
        .env("ELYSIUM_RESERVED_WORKSPACE", "1")
        .env("ELYSIUM_DURABLE_CANDIDATE", "1")
        .env("ELYSIUM_OWNED_CANDIDATE", "1")
        .args(["--owned-execution-owner", &plan.digest()]);
    let worker_kill =
        std::env::var("ELYSIUM_CANDIDATE_FAULT").as_deref() == Ok("postCommitWorkerKill");
    if let Ok(fault) = std::env::var("ELYSIUM_CANDIDATE_FAULT")
        && fault != "none"
    {
        command.env("ELYSIUM_CANDIDATE_FAULT", fault);
    }
    if super::supervisor_crash::enabled() {
        command.env("ELYSIUM_SUPERVISOR_INTERRUPT", "1");
    }
    if super::coordinator_crash::enabled() {
        command.env("ELYSIUM_COORDINATOR_INTERRUPT", "1");
    }
    if std::env::var("ELYSIUM_CANDIDATE_TRACE").as_deref() == Ok("1") {
        command.env("ELYSIUM_CANDIDATE_TRACE", "1");
    }
    Ok((command, covered, parent_ns, worker_kill))
}
pub fn run_preparation(
    preparation: elysiumd::package_coordinator::Preparation<'_>,
    plan: &elysiumd::package_transaction::Plan,
) -> Result<Value, String> {
    if super::product_entry::enabled() {
        return super::product_entry::run(preparation, plan);
    }
    if super::supervisor_crash::enabled() {
        // Deliberate observer SIGKILL remains a fixture; do not put fault
        // callbacks or process-signaling parameters into the product parent.
        return preparation
            .with_owned_candidate(
                &Path::new(STORE).join("backup"),
                &Path::new(STORE).join("service-baseline"),
                |bound, scope| run_owned(bound, scope).map_err(io::Error::other),
            )
            .map_err(|e| e.to_string());
    }
    let (command, covered, parent_ns, worker_kill) = owner_command(plan)?;
    let completed = elysiumd::package_candidate_parent::run_with_resources(
        preparation,
        &Path::new(STORE).join("backup"),
        &Path::new(STORE).join("service-baseline"),
        command,
        service_resources(plan).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let output = completed.output.map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "owned execution supervisor: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let mut report: Value = serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())?;
    report["privateExecution"]["productParent"] = json!(completed.report);
    report["privateExecution"]["persistentOwnershipVerified"] = json!(true);
    report["privateExecution"]["supervisorCleanup"] = json!({"scope":"persistedFrozenEmptyWorkload","allGroupsRemoved":false,"kernelQuiescent":true,"canExecute":false});
    report["diagnosticTrace"] =
        json!(std::env::var("ELYSIUM_CANDIDATE_TRACE").as_deref() == Ok("1"));
    finish_report(
        &plan.digest(),
        true,
        covered,
        parent_ns,
        worker_kill,
        report,
    )
}
pub fn run_owned(
    plan: &elysiumd::package_transaction::Plan,
    scope: &mut elysiumd::package_workload::Candidate<'_>,
) -> Result<Value, String> {
    let (mut command, covered, parent_ns, worker_kill) = owner_command(plan)?;
    let _handoff = super::owned_handoff::Handoff::observer_with_resources(
        plan,
        scope,
        &mut command,
        service_resources(plan).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let mut report = if super::supervisor_crash::enabled() {
        super::supervisor_crash::run_owned(&mut command, scope)?
    } else {
        let result = elysiumd::package_command::capture(
            &mut command,
            65536,
            Duration::from_secs(130),
            false,
        )
        .map_err(|e| e.to_string())?;
        if !result.status.success() {
            return Err(format!(
                "owned execution supervisor: {}",
                String::from_utf8_lossy(&result.stderr)
            ));
        }
        serde_json::from_slice::<Value>(&result.stdout).map_err(|e| e.to_string())?
    };
    scope.quiesce().map_err(|e| e.to_string())?;
    report["privateExecution"]["persistentOwnershipVerified"] = json!(true);
    report["privateExecution"]["supervisorCleanup"] = json!({"scope":"persistedFrozenEmptyWorkload","allGroupsRemoved":false,"kernelQuiescent":true,"canExecute":false});
    report["diagnosticTrace"] =
        json!(std::env::var("ELYSIUM_CANDIDATE_TRACE").as_deref() == Ok("1"));
    finish_report(
        &plan.digest(),
        true,
        covered,
        parent_ns,
        worker_kill,
        report,
    )
}

pub fn worker(plan: &str, mode: &str) -> Result<Value, String> {
    guard(plan, mode)?;
    let mut namespace = Namespace::enter().map_err(|e| e.to_string())?;
    let (result, recovery_mount) = super::reserved::with_root(plan, || {
        let mut coordinator =
            Coordinator::open(&Path::new(STORE).join("journal")).map_err(|e| e.to_string())?;
        let mut registry = super::execution_image::open()?;
        registry
            .with_candidate_plan(plan, |image| {
                coordinator.with_applying_candidate(
                    &format!("tx-{plan}"),
                    &Path::new(STORE).join("backup"),
                    &Path::new(STORE).join("service-baseline"),
                    |bound| execute_bound(&mut namespace, image, bound, plan, mode, None),
                )
            })
            .map_err(|e| e.to_string())
    })?;
    let mut result = result;
    result["privateExecution"]["recoveryMount"] =
        serde_json::to_value(recovery_mount).map_err(|e| e.to_string())?;
    Ok(result)
}
pub fn run(plan: &str, mode: &str) -> Result<Value, String> {
    run_inner(plan, mode, None)
}
pub fn run_prepared(plan: &elysiumd::package_transaction::Plan) -> Result<Value, String> {
    if super::supervisor_crash::enabled()
        && std::env::var("ELYSIUM_CRASH_OWNER").as_deref() != Ok("1")
    {
        return super::supervisor_crash::run(plan);
    }
    run_inner(&plan.digest(), "install", Some(plan))
}
fn run_inner(
    plan: &str,
    mode: &str,
    prepared: Option<&elysiumd::package_transaction::Plan>,
) -> Result<Value, String> {
    guard(plan, mode)?;
    if std::env::var("ELYSIUM_CRASH_OWNER").as_deref() != Ok("1") {
        detach_view(plan)?;
    }
    let covered = fs::metadata(ROOT).map_err(|e| e.to_string())?;
    let parent_ns = fs::metadata("/proc/self/ns/mnt")
        .map_err(|e| e.to_string())?
        .ino();
    let mut command = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    command
        .env_clear()
        .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
        .env("ELYSIUM_RESERVED_WORKSPACE", "1")
        .env("ELYSIUM_DURABLE_CANDIDATE", "1")
        .args([
            if prepared.is_some() {
                "--prepared-candidate-worker"
            } else {
                "--private-candidate-worker"
            },
            plan,
            mode,
        ]);
    let _transport = prepared
        .map(|bound| super::prepared_plan::prepare(bound, &mut command))
        .transpose()
        .map_err(|e| e.to_string())?;
    if std::env::var("ELYSIUM_CANDIDATE_TRACE").as_deref() == Ok("1") {
        command.env("ELYSIUM_CANDIDATE_TRACE", "1");
    }
    let worker_kill =
        std::env::var("ELYSIUM_CANDIDATE_FAULT").as_deref() == Ok("postCommitWorkerKill");
    if super::supervisor_crash::enabled() {
        command.env("ELYSIUM_SUPERVISOR_INTERRUPT", "1");
    }
    if super::coordinator_crash::enabled() {
        command.env("ELYSIUM_COORDINATOR_INTERRUPT", "1");
    }
    if worker_kill {
        if mode != "install" {
            return Err("interruption fixture requires install".into());
        }
        command.env("ELYSIUM_CANDIDATE_FAULT", "postCommitWorkerKill");
    }
    // On uncertain failure retain the unmounted image and Applying history;
    // never remount it writable or silently retry the stage.
    let controllers = super::resources::Controllers::enable_for_disposable_guest()?;
    let supervisor = super::resources::SupervisorGroup::new()?;
    let guardian_file = if super::supervisor_crash::enabled() {
        Some(super::supervisor_crash::create_report()?)
    } else {
        None
    };
    let guardian =
        super::guardian::Guardian::start(&supervisor, &controllers, guardian_file.as_ref())?;
    supervisor.configure(&mut command)?;
    let outcome =
        elysiumd::package_command::capture(&mut command, 65536, Duration::from_secs(120), false);
    // Always complete recursive cleanup before accepting output or propagating
    // worker errors. The worker is not trusted to clean itself up after SIGKILL.
    let cleanup = supervisor.finish()?;
    let controller_settings = controllers.finish()?;
    let guardian_report = guardian.finish()?;
    let output = outcome.map_err(|e| e.to_string())?;
    let mut report: Value = if worker_kill {
        use std::os::unix::process::ExitStatusExt;
        let lines = std::str::from_utf8(&output.stdout)
            .map_err(|e| e.to_string())?
            .lines()
            .map(serde_json::from_str::<Value>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        if output.status.signal() != Some(libc::SIGKILL)
            || lines.len() != 2
            || lines[1]["kind"] != "actualApkHookBlocked"
            || lines[1]["ujailStillRunning"] != true
        {
            return Err(format!(
                "APK worker interruption not observed: {}, {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        let mut report = lines[0].clone();
        report["workerSignal"] = json!(libc::SIGKILL);
        report["controllerSettings"] = controller_settings.clone();
        report["diagnosticTrace"] =
            json!(std::env::var("ELYSIUM_CANDIDATE_TRACE").as_deref() == Ok("1"));
        report
    } else {
        if !output.status.success() {
            return Err(format!(
                "private candidate worker: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())?
    };
    report["privateExecution"]["guardian"] = guardian_report;
    report["privateExecution"]["supervisorCleanup"] = cleanup;
    report["privateExecution"]["supervisorControllers"] = controller_settings;
    finish_report(
        plan,
        prepared.is_some(),
        covered,
        parent_ns,
        worker_kill,
        report,
    )
}

pub(super) fn finish_report(
    plan: &str,
    prepared: bool,
    covered: fs::Metadata,
    parent_ns: u64,
    worker_kill: bool,
    mut report: Value,
) -> Result<Value, String> {
    let after = fs::metadata(ROOT).map_err(|e| e.to_string())?;
    if (covered.dev(), covered.ino()) != (after.dev(), after.ino())
        || fs::read_dir(ROOT)
            .map_err(|e| e.to_string())?
            .next()
            .is_some()
        || fs::metadata("/proc/self/ns/mnt")
            .map_err(|e| e.to_string())?
            .ino()
            != parent_ns
    {
        return Err("candidate worker mount leaked to parent".into());
    }
    let receipt = &report["privateExecution"];
    let device = receipt["mountedRoot"]["device"]
        .as_u64()
        .ok_or("missing candidate worker mount")?;
    if receipt["planSha256"] != plan
        || receipt["canExecute"] != false
        || receipt["coordinatorHeld"] != true
        || receipt["candidateRegistryHeld"] != true
        || receipt["mountedRoot"]["scope"] != "registeredCandidateMountObservationOnly"
        || !super::reserved::loop_detached(libc::minor(device))?
    {
        return Err("candidate worker lifecycle incomplete".into());
    }
    super::execution_image::open()?
        .with_candidate_plan(plan, |image| {
            super::execution_image::mount_image(image, worker_kill)
        })
        .map_err(|e| e.to_string())?;
    if prepared
        && (report["privateExecution"]["preparationHeldByParent"] != true
            || report["privateExecution"]["sealedPlanVerified"] != true)
    {
        return Err("fresh preparation handoff missing".into());
    }
    report["privateExecution"]["immutableHandoffVerified"] = json!(prepared);
    report["privateExecution"]["reopenedReadonly"] = json!(worker_kill);
    report["privateExecution"]["parentNamespaceUnchanged"] = json!(true);
    report["privateExecution"]["loopDetachedBeforeReopen"] = json!(true);
    Ok(report)
}

pub(super) fn detach_view(plan: &str) -> Result<(), String> {
    // Stop the global test view before entering the worker. No concurrent APK
    // writes occur here; this is called only between controlled fixture stages.
    let mut registry = super::execution_image::open()?;
    registry
        .with_candidate_plan(plan, |image| {
            package_workspace_mount::verify_candidate(image, Path::new(ROOT), false)?;
            let root = File::open(ROOT)?;
            if unsafe { libc::syncfs(root.as_raw_fd()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            drop(root);
            if unsafe { libc::umount2(c"/tmp/elysium-package-candidate/rootfs".as_ptr(), 0) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })
        .map_err(|e| e.to_string())?;
    drop(registry);
    Ok(())
}

/// Fixture evidence persistence after the product has cleaned its payload.
pub(super) fn execute_published(
    bundle: &elysiumd::package_candidate_bundle::Bundle<'_>,
    stdout: &str,
    stderr: &str,
    observe: impl FnMut(bool) -> io::Result<()>,
) -> Result<std::process::ExitStatus, String> {
    let result = bundle
        .execute_observed(observe)
        .map_err(|e| e.to_string())?;
    let (out, err) = match &result {
        Ok(output) => (&output.stdout, &output.stderr),
        Err(error) => (&error.stdout, &error.stderr),
    };
    let retained = bundle.diagnostics().map_err(|e| e.to_string())?;
    if retained.phase != elysiumd::package_candidate_diagnostics::Phase::PayloadStopped
        || &retained.stdout != out
        || &retained.stderr != err
    {
        return Err("product diagnostics did not preserve captured output".into());
    }
    if out.len() > 128 * 1024 || err.len() > 128 * 1024 {
        return Err("product returned unbounded diagnostics".into());
    }
    fs::write(stdout, out).map_err(|e| e.to_string())?;
    fs::write(stderr, err).map_err(|e| e.to_string())?;
    if bundle.execute().is_ok() {
        return Err("product reused an attempted publication".into());
    }
    result
        .map(|output| output.status)
        .map_err(|e| e.to_string())
}
