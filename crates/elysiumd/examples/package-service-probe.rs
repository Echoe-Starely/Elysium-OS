//! Disposable configuration, external-journal recovery and signed release probe.
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(2);
}
#[cfg(target_os = "linux")]
fn main() {
    linux::run().unwrap();
}
#[cfg(target_os = "linux")]
mod linux {
    mod faults {
        include!("support/package_service_faults.rs");
    }
    mod hook_faults {
        include!("support/package_service_hook_faults.rs");
    }
    mod upgrade {
        include!("support/package_service_upgrade.rs");
    }
    mod activation {
        include!("support/package_service_rpcd_activation.rs");
    }
    mod ordinary_files {
        include!("support/package_service_ordinary_files.rs");
    }
    mod managed_module_boot {
        include!("support/package_service_managed_module_boot.rs");
    }
    mod script_memfd {
        include!("support/package_service_script_memfd.rs");
    }
    mod runtime_inodes {
        include!("support/package_service_runtime_inodes.rs");
    }
    mod runtime_data {
        include!("support/package_service_runtime_data.rs");
    }
    mod input_budget {
        include!("support/package_service_input_budget.rs");
    }
    mod memory_oom {
        include!("support/package_service_memory_oom.rs");
    }
    mod native_limits {
        include!("support/package_service_native_limits.rs");
    }
    mod native_timeout {
        include!("support/package_service_native_timeout.rs");
    }
    use elysiumd::{
        package_artifacts,
        package_candidate_service::{Layout, RecoveryMode, Service},
        package_candidate_storage::Sizes,
        package_candidate_tree,
        package_candidate_worker::Paths,
        package_coordinator::Coordinator,
        package_native_lock::NativeApkLock,
        package_transaction::{Plan, State},
        package_workspace_mount::private::Namespace,
        package_workspace_recovery::DESTINATION,
        package_workspace_registry::Registry,
    };
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::{
        fs, io,
        os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        path::{Path, PathBuf},
    };
    const ROOT: &str = "/root/package-service-tests";
    pub(super) fn guard() -> io::Result<()> {
        assert_eq!(
            std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref(),
            Ok("disposable-qemu")
        );
        verify_disposable_disk()
    }
    fn verify_disposable_disk() -> io::Result<()> {
        assert!(fs::read_to_string("/etc/openwrt_release")?.contains("25.12.5"));
        let m = fs::symlink_metadata(ROOT)?;
        assert!(m.is_dir() && m.uid() == 0 && m.mode() & 0o7777 == 0o700);
        assert!(fs::read_dir("/sys/block")?.filter_map(Result::ok).any(|e| {
            let p = e.path();
            fs::read_to_string(p.join("serial"))
                .unwrap_or_default()
                .trim()
                == "ely-service"
                && fs::read_to_string(p.join("size"))
                    .unwrap_or_default()
                    .trim()
                    == "1048576"
                && fs::read_to_string(p.join("dev")).unwrap_or_default().trim()
                    == format!("{}:{}", libc::major(m.dev()), libc::minor(m.dev()))
        }));
        Ok(())
    }
    fn path(n: &str) -> PathBuf {
        Path::new(ROOT).join(n)
    }
    fn paths() -> [PathBuf; 7] {
        ["journal", "rc", "ri", "rr", "cc", "ci", "cr"].map(path)
    }
    fn workspaces(p: &[PathBuf; 7]) -> Paths<'_> {
        Paths {
            recovery_catalog: &p[1],
            recovery_images: &p[2],
            recovery_root: &p[3],
            candidate_catalog: &p[4],
            candidate_images: &p[5],
            candidate_root: &p[6],
        }
    }
    fn native() -> io::Result<String> {
        let mut digest = Sha256::new();
        for p in [
            "/etc/openwrt_release",
            "/lib/apk/db/installed",
            "/lib/apk/db/scripts.tar.gz",
            "/lib/apk/db/triggers",
            "/etc/apk/world",
        ] {
            let b = fs::read(p)?;
            digest.update(p.as_bytes());
            digest.update((b.len() as u64).to_le_bytes());
            digest.update(b);
        }
        Ok(format!("{:x}", digest.finalize()))
    }
    fn detached() -> io::Result<()> {
        for e in fs::read_dir("/sys/block")? {
            match fs::read_to_string(e?.path().join("loop/backing_file")) {
                Ok(p) => assert!(
                    !p.contains("package-service-tests"),
                    "configured image still attached"
                ),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    fn save(name: &str, value: &Value) -> io::Result<()> {
        let p = path(name);
        fs::write(&p, serde_json::to_vec(value).map_err(io::Error::other)?)?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600))?;
        fs::File::open(&p)?.sync_all()?;
        fs::File::open(ROOT)?.sync_all()
    }
    pub fn run() -> io::Result<()> {
        let args: Vec<_> = std::env::args().collect();
        if args
            .get(1)
            .is_some_and(|entry| entry == elysiumd::package_dispatch_transport::ACTIVE_ENTRY)
        {
            verify_disposable_disk()?;
            return activation::receive_task_worker(&args[2..]);
        }
        guard()?;
        match args.get(1).map(String::as_str) {
            Some("seed-upgrade") if args.len() == 3 => upgrade::run(false),
            Some("seed-upgrade-activate") if args.len() == 2 => upgrade::run_activation(),
            Some("seed-upgrade-task") if args.len() == 2 => activation::run_task(false),
            Some("seed-upgrade-queue") if args.len() == 2 => activation::run_task(true),
            Some("seed-upgrade-native") if args.len() == 2 => activation::run_native_task(),
            Some("seed-ordinary-file-upgrade") if args.len() == 2 => {
                ordinary_files::run(ordinary_files::Mode::Ordinary)
            }
            Some("seed-bound-file-upgrade") if args.len() == 2 => {
                ordinary_files::run(ordinary_files::Mode::Bound)
            }
            Some("seed-joint-file-upgrade") if args.len() == 2 => {
                ordinary_files::run(ordinary_files::Mode::Joint)
            }
            Some("seed-active-file-upgrade") if args.len() == 2 => {
                ordinary_files::run(ordinary_files::Mode::Active)
            }
            Some("seed-active-joint-file-upgrade") if args.len() == 2 => {
                ordinary_files::run(ordinary_files::Mode::ActiveJoint)
            }
            Some("seed-business-file-upgrade") if args.len() == 2 => {
                ordinary_files::run(ordinary_files::Mode::Business)
            }
            Some("seed-business-file-failure") if args.len() == 2 => {
                ordinary_files::run(ordinary_files::Mode::BusinessFailure)
            }
            Some("recover-bound-file-upgrade") if args.len() == 2 => ordinary_files::recover(),
            Some("finalize-business-file-upgrade") if args.len() == 2 => {
                ordinary_files::run(ordinary_files::Mode::Finalize)
            }
            Some("finalize-business-file-failure") if args.len() == 2 => {
                ordinary_files::run(ordinary_files::Mode::FinalizeFailure)
            }
            Some("interrupt-business-file-completion") if args.len() == 2 => {
                ordinary_files::run(ordinary_files::Mode::FinalizeInterrupted)
            }
            Some("finish-business-file-completion") if args.len() == 2 => {
                ordinary_files::finalization::finish()
            }
            Some("seed-boot-file-rollback") if args.len() == 2 => {
                ordinary_files::run(ordinary_files::Mode::BootRollback)
            }
            Some("seed-boot-file-completion") if args.len() == 2 => {
                ordinary_files::run(ordinary_files::Mode::BootComplete)
            }
            Some("recover-boot-files") if args.len() == 2 => {
                ordinary_files::boot_recovery::recover()
            }
            Some("start-boot-file-consumer") if args.len() == 2 => {
                ordinary_files::boot_recovery::start_dependent()
            }
            Some("seed-managed-module-boot") if args.len() == 2 => managed_module_boot::seed(),
            Some("verify-managed-module-boot") if args.len() == 2 => managed_module_boot::verify(),
            Some("recover-upgrade-activation") if args.len() == 2 => {
                activation::recover_after_boot()
            }
            Some("resume-upgrade-activation") if args.len() == 2 => activation::resume_after_boot(),
            Some("seed-upgrade-refusal") if args.len() == 3 => upgrade::run(true),
            Some("seed") if args.len() == 3 => seed(Path::new(&args[2]), false, false, None),
            Some("seed-owned") if args.len() == 3 => seed(Path::new(&args[2]), true, false, None),
            Some("seed-runtime-refusal") if args.len() == 3 => {
                seed(Path::new(&args[2]), true, true, None)
            }
            Some("seed-runtime-inode-refusal") if args.len() == 3 => {
                runtime_inodes::run(Path::new(&args[2]))
            }
            Some("seed-fault") if args.len() == 4 => faults::run(&args[2], Path::new(&args[3])),
            Some("seed-upgrade-fault") if args.len() == 4 => upgrade::run_fault(&args[2]),
            Some("seed-hook-fault") if args.len() == 4 => {
                hook_faults::run(&args[2], Path::new(&args[3]))
            }
            Some("seed-fault-child") if args.len() == 4 => {
                faults::mode(&args[2])?;
                seed(Path::new(&args[3]), true, false, Some(&args[2]))
            }
            Some("monitor-fault") if args.len() == 6 => faults::monitor(&args[2..]),
            Some("reopen") if args.len() == 2 => reopen(false),
            Some("reopen-owned") if args.len() == 2 => reopen(true),
            _ => Err(io::Error::other("invalid disposable service probe")),
        }
    }
    fn seed(
        plan_path: &Path,
        owned: bool,
        runtime_refusal: bool,
        fault: Option<&str>,
    ) -> io::Result<()> {
        seed_inner(plan_path, owned, runtime_refusal, fault, false)
    }
    fn seed_inner(
        plan_path: &Path,
        owned: bool,
        runtime_refusal: bool,
        fault: Option<&str>,
        activate: bool,
    ) -> io::Result<()> {
        let p = paths();
        drop(Coordinator::initialize(&p[0])?);
        drop(Registry::initialize(&p[1], &p[2])?);
        drop(Registry::initialize_candidate(&p[4], &p[5])?);
        for path in [&p[3], &p[6]] {
            fs::create_dir(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
        let plan: Plan = serde_json::from_slice(&fs::read(plan_path)?).map_err(io::Error::other)?;
        let before = native()?;
        let artifacts = package_artifacts::prepare(
            &plan,
            Path::new("/root/package-artifact-cache"),
            &path("artifacts"),
        )
        .map_err(io::Error::other)?;
        let mut service = Service::initialize(
            &path("config"),
            Layout {
                journal: &p[0],
                workspaces: workspaces(&p),
            },
            Sizes {
                recovery_bytes: 192 * 1024 * 1024,
                candidate_bytes: 128 * 1024 * 1024,
            },
        )?;
        assert!(service.inspect()?.is_empty());
        assert_eq!(
            Service::open(&path("config")).err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        let mut session = service.prepare(plan.clone())?;
        assert_eq!(
            Coordinator::open(&p[0]).err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        let upgrading = plan.action == elysiumd::package_preflight::Action::Upgrade;
        let prepared = if upgrading {
            session.prepare_upgrade(&artifacts)?
        } else {
            session.prepare_install(&artifacts)?
        };
        session.validate()?;
        assert_eq!(
            NativeApkLock::acquire().err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            prepared.candidate.inputs.input_files,
            plan.changes.len() + 7
        );
        detached()?;
        if owned {
            let source = fs::File::open("/tmp/package-review/elysiumd")?;
            let expected = format!(
                "{:x}",
                Sha256::digest(fs::read("/tmp/package-review/elysiumd")?)
            );
            if runtime_refusal {
                let refused = session.run_product(&source, &"0".repeat(64)).err().unwrap();
                assert_eq!(refused.to_string(), "invalid candidate product runtime");
                detached()?;
                assert!(fs::read_dir(&p[3])?.next().is_none());
                assert!(fs::read_dir(&p[6])?.next().is_none());
                assert!(service.inspect().is_err());
                drop(service);
                assert_eq!(
                    Service::open(&path("config"))?.inspect()?,
                    vec![(format!("tx-{}", plan.digest()), State::Prepared)]
                );
                assert_eq!(before, native()?);
                let proof = json!({"status":"PASS","scope":"configuredProductRuntimeRefusalOnly","planSha256":plan.digest(),"nativeSha256":before,"bootId":fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim(),"prepared":prepared,"error":refused.to_string(),"checks":{"configurationLockRetained":true,"externalJournalLockRetained":true,"nativeLockRetained":true,"sameConfiguredPreparation":true,"runtimeRefusedBeforeApplying":true,"preparationPoisoned":true,"preparedRetainedOnReopen":true,"loopsDetached":true,"bothCoveredRootsRestored":true,"packageStateUnchanged":true},"canExecute":false,"transactionFinalized":false});
                save("seed-proof.json", &proof)?;
                println!("{proof}");
                return Ok(());
            }
            let controllers = provision()?;
            if let Some(mode) = fault {
                if mode == "runtime-inode-refusal" {
                    let execution = runtime_inodes::execute(session, &source, &expected, &plan)?;
                    drop(service);
                    return runtime_inodes::finish(
                        &plan,
                        &before,
                        &prepared,
                        controllers,
                        execution,
                    );
                }
                if mode == "upgrade-solver-refusal" {
                    let execution = upgrade::refuse(session, &source, &expected, &plan)?;
                    drop(service);
                    return upgrade::finish_refusal(
                        &plan,
                        &before,
                        &prepared,
                        controllers,
                        execution,
                    );
                }
                if mode.starts_with("hook-") {
                    let execution = hook_faults::execute(session, &source, &expected, mode, &plan)?;
                    drop(service);
                    return hook_faults::finish(&plan, &before, &prepared, controllers, execution);
                }
                save(
                    "fault-prepared.json",
                    &json!({"plan":plan,"planSha256":plan.digest(),"nativeSha256":before,"prepared":prepared,"bootId":fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim(),"controllersAdded":controllers}),
                )?;
                return faults::execute(session, &source, &expected, mode, &plan.digest());
            }
            let (completed, release) = if upgrading {
                upgrade::execute(session, &source, &expected, &plan, activate)?
            } else {
                (session.run_product(&source, &expected)?, None)
            };
            let output = completed.output.map_err(io::Error::other)?;
            assert!(
                output.status.success(),
                "supervisor failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let supervisor: Value = serde_json::from_slice(&output.stdout)?;
            assert_eq!(supervisor["workerSuccess"], true, "{supervisor}");
            let worker: Value = serde_json::from_str(supervisor["workerStdout"].as_str().unwrap())?;
            if upgrading {
                script_memfd::verify(
                    Path::new(worker["publication"].as_str().unwrap()),
                    &plan.digest(),
                    &completed.report.workload.run_id,
                )?;
            }
            let assessment = &worker["result"]["execution"]["assessment"];
            if upgrading {
                assert!(assessment["upgradedChanges"].as_u64().unwrap() > 0);
                assert_eq!(assessment["downgradedChanges"], 0);
                assert_eq!(assessment["removedChanges"], 0);
                assert_eq!(
                    worker["result"]["execution"]["scope"],
                    "candidateUpgradeExecutionOnly"
                );
            } else {
                assert_eq!(assessment["installedChanges"], 23);
            }
            assert_eq!(worker["payloadStopped"], true);
            assert_eq!(worker["candidateUnmounted"], true);
            assert!(completed.report.kernel_quiescent);
            detached()?;
            // No parent mount may hide either original configured mountpoint.
            assert!(fs::read_dir(&p[3])?.next().is_none());
            assert!(fs::read_dir(&p[6])?.next().is_none());
            drop(service);
            let mut service = Service::open(&path("config"))?;
            assert_eq!(
                service.inspect()?,
                vec![(format!("tx-{}", plan.digest()), State::Applying)]
            );
            assert!(
                service
                    .reconstruct(&plan.digest(), RecoveryMode::Owned)
                    .is_err()
            );
            drop(service);
            let mut store = elysiumd::package_transaction_store::Store::open(
                &p[0].join(format!("tx-{}", plan.digest())),
            )?;
            let record = store.latest().clone();
            assert_eq!(
                record.workload.as_ref().unwrap(),
                &completed.report.workload
            );
            elysiumd::package_workload::Quiescent::observe(&record)?.verify(&record)?;
            let run = format!(
                "/sys/fs/cgroup/elysium-packages/run-{}",
                completed.report.workload.run_id
            );
            fs::write(
                format!("{run}/cgroup.subtree_control"),
                b"-cpu -memory -pids",
            )?;
            fs::write(
                "/sys/fs/cgroup/elysium-packages/cgroup.subtree_control",
                b"-cpu -memory -pids",
            )?;
            for controller in controllers.iter().rev() {
                fs::write(
                    "/sys/fs/cgroup/cgroup.subtree_control",
                    format!("-{controller}"),
                )?;
            }
            assert_eq!(before, native()?);
            let mut proof = json!({"status":"PASS","scope":if upgrading {"configuredOwnedProductUpgradeOnly"} else {"configuredOwnedProductInstallationOnly"},"plan":plan,"planSha256":plan.digest(),"nativeSha256":before,"bootId":fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim(),"prepared":prepared,"parent":completed.report,"supervisor":supervisor,"worker":worker,"checks":{"configurationLockRetained":true,"externalJournalLockRetained":true,"nativeLockRetained":true,"sameConfiguredPreparation":true,"originalApplyingScope":true,"openDoesNotReconcile":true,"earlyRecoveryRefused":true,"loopsDetached":true,"packageStateUnchanged":true,"fixedProductLaunch":true,(if upgrading {"actualSignedUpgrade"} else {"actual23PackageInstall"}):true,"ownedKernelQuiescence":true,"bothCoveredRootsRestored":true},"canExecute":false,"transactionFinalized":false});
            if let Some(release) = release {
                proof["signedActivation"] = activation::verify(&release, &mut store)?;
                proof["transactionFinalized"] = json!(activation::finalizing());
                if !activation::accounting() {
                    assert_eq!(before, native()?);
                } else {
                    proof["checks"]["packageStateUnchanged"] = json!(false);
                    proof["checks"]["candidatePreparationKeptNativeState"] = json!(true);
                }
            }
            save("seed-proof.json", &proof)?;
            if !upgrading {
                println!("{proof}");
            }
            return Ok(());
        }
        // Use the original preparation to enter the existing unowned Applying
        // scope, then return a deliberate error without executing any APK.
        let interrupted: io::Result<()> = session.with_original(|preparation, selected| {
            let mut registry = Registry::open(selected.recovery_catalog, selected.recovery_images)?;
            let mut namespace = Namespace::enter()?;
            registry.with_recovery_plan(&plan.digest(), |image| {
                namespace.with_mount(image, selected.recovery_root, |root, _| {
                    assert_eq!(
                        Coordinator::open(&p[0]).err().unwrap().kind(),
                        io::ErrorKind::WouldBlock
                    );
                    assert_eq!(
                        Service::open(&path("config")).err().unwrap().kind(),
                        io::ErrorKind::WouldBlock
                    );
                    preparation.with_isolated_candidate(
                        &root.join("backup"),
                        &root.join("service-baseline"),
                        |_| Err(io::Error::other("configured interruption")),
                    )
                })
            })
        });
        assert_eq!(
            interrupted.unwrap_err().to_string(),
            "configured interruption"
        );
        detached()?;
        drop(service);
        let mut reopened = Service::open(&path("config"))?;
        assert_eq!(
            reopened.inspect()?,
            vec![(format!("tx-{}", plan.digest()), State::Applying)]
        );
        let early = reopened
            .reconstruct(&plan.digest(), RecoveryMode::Unowned)
            .err()
            .unwrap();
        assert_eq!(early.to_string(), "history requires startup reconciliation");
        detached()?;
        assert_eq!(before, native()?);
        let proof = json!({"status":"PASS","scope":"configuredServicePreparationAndInterruptionOnly","planSha256":plan.digest(),"nativeSha256":before,"bootId":fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim(),"prepared":prepared,"checks":{"configurationLockRetained":true,"externalJournalLockRetained":true,"nativeLockRetained":true,"sameConfiguredPreparation":true,"originalApplyingScope":true,"openDoesNotReconcile":true,"earlyRecoveryRefused":true,"loopsDetached":true,"packageStateUnchanged":true},"canExecute":false,"transactionFinalized":false});
        save("seed-proof.json", &proof)?;
        println!("{proof}");
        Ok(())
    }
    fn provision() -> io::Result<Vec<&'static str>> {
        // Explicit disposable fixture, never product device/controller selection.
        guard()?;
        let before = fs::read_to_string("/sys/fs/cgroup/cgroup.subtree_control")?;
        let mut added = Vec::new();
        for name in ["cpu", "memory", "pids"] {
            if !before.split_whitespace().any(|c| c == name) {
                fs::write("/sys/fs/cgroup/cgroup.subtree_control", format!("+{name}"))?;
                added.push(name);
            }
        }
        fs::DirBuilder::new()
            .mode(0o700)
            .create("/sys/fs/cgroup/elysium-packages")?;
        fs::write(
            "/sys/fs/cgroup/elysium-packages/cgroup.subtree_control",
            b"+cpu +memory +pids",
        )?;
        Ok(added)
    }
    fn reopen(owned: bool) -> io::Result<()> {
        let seed: Value = serde_json::from_slice(&fs::read(path("seed-proof.json"))?)
            .map_err(io::Error::other)?;
        let plan = seed["planSha256"].as_str().unwrap();
        let id = format!("tx-{plan}");
        assert_ne!(
            seed["bootId"].as_str().unwrap(),
            fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim()
        );
        assert_eq!(seed["nativeSha256"].as_str().unwrap(), native()?);
        let mut service = Service::open(&path("config"))?;
        let refusal = seed["scope"] == "configuredProductRuntimeRefusalOnly";
        let fault = seed["scope"] == "configuredOwnedInterruptionOnly"
            || seed["scope"] == "configuredOwnedUpgradeInterruptionOnly"
            || seed["scope"] == "configuredOwnedHookFailureOnly"
            || seed["scope"] == "configuredOwnedRuntimeInodeRefusalOnly"
            || seed["scope"] == "configuredOwnedUpgradeRefusalOnly";
        assert_eq!(
            service.inspect()?,
            vec![(
                id.clone(),
                if refusal {
                    State::Prepared
                } else if fault {
                    State::RecoveryRequired
                } else {
                    State::Applying
                }
            )]
        );
        assert_eq!(
            Coordinator::open(&path("journal")).err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        if refusal {
            assert!(!owned);
            assert_eq!(service.reconcile()?, vec![(id.clone(), State::Cancelled)]);
            let p = paths();
            let store = elysiumd::package_transaction_store::Store::open(&p[0].join(&id))?;
            let record = store.latest();
            assert_eq!(record.state, State::Cancelled);
            assert!(record.workload.is_none());
            let binding = record.backup.as_ref().unwrap();
            let service_binding = binding.service_observation.as_ref().unwrap();
            let mut registry = Registry::open(&p[1], &p[2])?;
            let mut namespace = Namespace::enter()?;
            registry.with_recovery_plan(plan, |image| {
                namespace.with_mount(image, &p[3], |root, _| {
                    let backup = elysiumd::package_backup::Backup::open(
                        &root.join("backup"),
                        &binding.manifest_sha256,
                        &binding.plan_sha256,
                    )
                    .map_err(io::Error::other)?;
                    assert_eq!(
                        backup
                            .verified_receipt()
                            .map_err(io::Error::other)?
                            .manifest_sha256,
                        binding.manifest_sha256
                    );
                    let stored = elysiumd::package_service_state::store::Stored::open(
                        &root.join("service-baseline"),
                        &service_binding.file_sha256,
                        &service_binding.plan_sha256,
                    )
                    .map_err(io::Error::other)?;
                    stored.validate().map_err(io::Error::other)?;
                    assert!(!root.join(DESTINATION).exists());
                    Ok(())
                })
            })?;
            drop(registry);
            drop(store);
            assert!(service.reconstruct(plan, RecoveryMode::Unowned).is_err());
            drop(service);
            assert_eq!(
                Service::open(&path("config"))?.inspect()?,
                vec![(id, State::Cancelled)]
            );
            detached()?;
            assert_eq!(seed["nativeSha256"].as_str().unwrap(), native()?);
            let proof = json!({"status":"PASS","scope":"configuredRuntimeRefusalReopenOnly","planSha256":plan,"checks":{"newKernel":true,"originalConfigurationReopened":true,"externalJournalLockRetained":true,"openDoesNotReconcile":true,"preparedCancelled":true,"originalBackupVerified":true,"originalServiceBindingVerified":true,"recoveryForCancelledRefused":true,"cancelledRetained":true,"noReconstructionCreated":true,"loopsDetached":true,"packageStateUnchanged":true},"canExecute":false,"transactionFinalized":false});
            save("reopen-proof.json", &proof)?;
            println!("{proof}");
            return Ok(());
        }
        if owned {
            provision()?;
        }
        assert_eq!(
            if owned {
                service.reconcile_workloads()?
            } else {
                service.reconcile()?
            },
            vec![(id.clone(), State::RecoveryRequired)]
        );
        let mode = if owned {
            RecoveryMode::Owned
        } else {
            RecoveryMode::Unowned
        };
        let report = service.reconstruct(plan, mode)?;
        assert_eq!(
            report.restored.manifest_sha256,
            seed["prepared"]["recovery"]["receipt"]["manifestSha256"]
                .as_str()
                .unwrap()
        );
        assert_eq!(
            report.recovery_inputs.service_observation.file_sha256,
            seed["prepared"]["recovery"]["serviceBinding"]["fileSha256"]
                .as_str()
                .unwrap()
        );
        assert_eq!(
            service.inspect()?,
            vec![(id.clone(), State::RecoveryRequired)]
        );
        detached()?;
        let p = paths();
        let mut registry = Registry::open(&p[1], &p[2])?;
        let mut namespace = Namespace::enter()?;
        registry.with_recovery_plan(plan, |image| {
            namespace.with_mount(image, &p[3], |root, _| {
                assert!(!root.join("journal").exists());
                let observed =
                    package_candidate_tree::observe(&root.join(DESTINATION), plan.to_owned())
                        .map_err(io::Error::other)?;
                assert_eq!(observed.manifest_sha256, report.restored.manifest_sha256);
                if seed["scope"] == "configuredOwnedUpgradeInterruptionOnly" {
                    assert_eq!(
                        format!(
                            "{:x}",
                            Sha256::digest(fs::read(
                                root.join(DESTINATION).join("etc/config/rpcd")
                            )?)
                        ),
                        seed["sourceConfigSha256"].as_str().unwrap()
                    );
                }
                assert_eq!(
                    Coordinator::open(&p[0]).err().unwrap().kind(),
                    io::ErrorKind::WouldBlock
                );
                Ok(())
            })
        })?;
        drop(registry);
        detached()?;
        let repeat = service.reconstruct(plan, mode).err().unwrap();
        assert_eq!(repeat.kind(), io::ErrorKind::AlreadyExists);
        assert!(service.inspect().is_err());
        drop(service);
        assert_eq!(
            Service::open(&path("config"))?.inspect()?,
            vec![(id, State::RecoveryRequired)]
        );
        detached()?;
        assert_eq!(seed["nativeSha256"].as_str().unwrap(), native()?);
        let mut proof = json!({"status":"PASS","scope":if owned {"configuredOwnedExternalJournalRecoveryOnly"} else {"configuredExternalJournalPrivateRecoveryOnly"},"planSha256":plan,"recovery":report,"checks":{"newKernel":true,"originalConfigurationReopened":true,"externalJournalLockRetained":true,"openDoesNotReconcile":true,(if refusal { "preparedReconciled" } else { "applyingReconciled" }):true,"jointBindingVerified":true,"fullTreeReadback":true,"noImageJournal":true,"repeatRefusedWithoutReset":true,"recoveryRequiredRetained":true,"loopsDetached":true,"packageStateUnchanged":true},"canExecute":false,"transactionFinalized":false});
        if seed["scope"] == "configuredOwnedUpgradeInterruptionOnly" {
            proof["retainedCandidate"] = upgrade::verify_retained(&seed)?;
            proof["checks"]["failedCandidatePreservedReadonly"] = json!(true);
            proof["checks"]["customConfigurationRecovered"] = json!(true);
        }
        if seed["scope"] == "configuredOwnedRuntimeInodeRefusalOnly" {
            proof["retainedCandidate"] = runtime_inodes::verify_retained(&seed)?;
            proof["checks"]["failedCandidatePreservedReadonly"] = json!(true);
            proof["checks"]["fullCandidateBaselineRetained"] = json!(true);
            proof["checks"]["retainedHookBodiesVerified"] = json!(true);
            proof["checks"]
                .as_object_mut()
                .unwrap()
                .remove("applyingReconciled");
            proof["checks"]["recoveryRequiredRetainedAfterReboot"] = json!(true);
        }
        if seed["scope"] == "configuredOwnedHookFailureOnly"
            && matches!(
                seed["mode"].as_str(),
                Some(
                    "hook-memoryOom"
                        | "hook-nativeTimeout"
                        | "hook-outputLimit"
                        | "hook-traceOutput"
                        | "hook-sigsys"
                )
            )
        {
            // The verifier binds the original failed hook tree and workload;
            // it does not infer a memory fault from the candidate contents.
            proof["retainedCandidate"] = memory_oom::verify_retained(&seed)?;
            proof["checks"]["failedCandidatePreservedReadonly"] = json!(true);
            proof["checks"]["failedCandidateTreeRetained"] = json!(true);
        }
        if seed["mode"] == "hook-traceOutput" {
            proof["persistedTrace"] = native_limits::verify_persisted(&seed)?;
            proof["checks"]["persistedTraceRetained"] = json!(true);
        }
        if seed["mode"] == "hook-sigsys" {
            proof["persistedSigsys"] = native_limits::verify_sigsys_persisted(&seed)?;
            proof["checks"]["persistedSigsysRetained"] = json!(true);
        }
        save("reopen-proof.json", &proof)?;
        println!("{proof}");
        Ok(())
    }
}
