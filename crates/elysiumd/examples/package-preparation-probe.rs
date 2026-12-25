//! Explicit disposable OpenWrt adapter; no live package changes.
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("requires disposable Linux guest");
    std::process::exit(2);
}
#[cfg(target_os = "linux")]
fn main() {
    linux::run().unwrap();
}
#[cfg(target_os = "linux")]
mod linux {
    use elysiumd::{
        package_artifacts,
        package_backup::Backup,
        package_candidate_storage::{self, Configuration, Directories, Mountpoints, Sizes},
        package_candidate_tree,
        package_coordinator::Coordinator,
        package_native_lock::NativeApkLock,
        package_service_state::store::Stored,
        package_transaction::{Plan, State},
        package_workspace_mount::private::Namespace,
        package_workspace_registry::Registry,
    };
    use serde_json::{Value, json};
    use std::{
        fs, io,
        os::unix::fs::{MetadataExt, PermissionsExt},
        path::Path,
    };
    const ROOT: &str = "/root/package-mounted-preparation";
    fn native_files() -> io::Result<Vec<Vec<u8>>> {
        [
            "/etc/openwrt_release",
            "/lib/apk/db/installed",
            "/lib/apk/db/scripts.tar.gz",
            "/lib/apk/db/triggers",
            "/etc/apk/world",
        ]
        .map(fs::read)
        .into_iter()
        .collect()
    }
    fn private(path: &Path) -> io::Result<()> {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
    }
    fn detached() -> io::Result<()> {
        for entry in fs::read_dir("/sys/block")? {
            let path = entry?.path().join("loop/backing_file");
            match fs::read_to_string(path) {
                Ok(name) => assert!(
                    !name.contains("package-mounted-preparation"),
                    "image still attached: {name}"
                ),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    pub fn run() -> io::Result<()> {
        assert_eq!(
            std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref(),
            Ok("disposable-qemu")
        );
        assert!(fs::read_to_string("/etc/openwrt_release")?.contains("25.12.5"));
        let args: Vec<_> = std::env::args().collect();
        assert_eq!(args.len(), 3);
        let success = match args[1].as_str() {
            "success" => true,
            "failure" => false,
            _ => panic!("invalid mode"),
        };
        let outer = fs::symlink_metadata(ROOT)?;
        assert!(outer.is_dir() && outer.uid() == 0 && outer.mode() & 0o7777 == 0o700);
        assert!(fs::read_dir("/sys/block")?.filter_map(Result::ok).any(|e| {
            let path = e.path();
            fs::read_to_string(path.join("serial"))
                .unwrap_or_default()
                .trim()
                == "ely-preparation"
                && fs::read_to_string(path.join("size"))
                    .unwrap_or_default()
                    .trim()
                    == "1048576"
                && fs::read_to_string(path.join("dev"))
                    .unwrap_or_default()
                    .trim()
                    == format!("{}:{}", libc::major(outer.dev()), libc::minor(outer.dev()))
        }));
        let root = Path::new(ROOT).join(&args[1]);
        private(&root)?;
        let rc = root.join("recovery-catalog");
        let ri = root.join("recovery-images");
        let cc = root.join("candidate-catalog");
        let ci = root.join("candidate-images");
        let rr = root.join("recovery-root");
        let cr = root.join("candidate-root");
        private(&rr)?;
        private(&cr)?;
        drop(Registry::initialize(&rc, &ri)?);
        drop(Registry::initialize_candidate(&cc, &ci)?);
        let plan: Plan = serde_json::from_slice(&fs::read(&args[2])?).map_err(io::Error::other)?;
        let before = native_files()?;
        let mut artifacts = package_artifacts::prepare(
            &plan,
            Path::new("/root/package-artifact-cache"),
            &root.join("artifacts"),
        )
        .map_err(io::Error::other)?;
        // Diagnostics are deliberately false: only the private original plan is authoritative.
        artifacts.report.plan_sha256 = "0".repeat(64);
        let selected = Configuration::open(
            Directories {
                recovery_catalog: &rc,
                recovery_images: &ri,
                candidate_catalog: &cc,
                candidate_images: &ci,
            },
            Sizes {
                recovery_bytes: if success { 192 } else { 32 } * 1024 * 1024,
                candidate_bytes: if success { 128 } else { 32 } * 1024 * 1024,
            },
        )?;
        let journal = root.join("journal");
        let mut coordinator = Coordinator::initialize(&journal)?;
        let mut scope = coordinator.prepare(plan.clone())?;
        let old_namespace = fs::read_link("/proc/self/ns/mnt")?;
        let result = package_candidate_storage::prepare_install(
            &mut scope,
            selected,
            Mountpoints {
                recovery: &rr,
                candidate: &cr,
            },
            &artifacts,
        );
        assert_ne!(old_namespace, fs::read_link("/proc/self/ns/mnt")?);
        assert_eq!(
            NativeApkLock::acquire().err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            Coordinator::open(&journal).err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        for path in [&rr, &cr] {
            assert_eq!(fs::metadata(path)?.dev(), outer.dev());
            assert!(fs::read_dir(path)?.next().is_none());
        }
        detached()?;
        let mut proof = json!({"status":"PASS", "mode":args[1], "scope":"disposableMountedPreparationOnly", "canExecute":false, "transactionFinalized":false, "checks":{
            "privateNamespace":true, "coveredRootsRestored":true, "loopsDetached":true,
            "nativeLockRetained":true, "coordinatorLockRetained":true,
        }});
        if success {
            let report = result?;
            scope.validate()?;
            assert_eq!(report.candidate.inputs.input_files, 30);
            assert!(report.workspaces_unmounted && report.recovery.journal_bound);
            let mut recovery = Registry::open(&rc, &ri)?;
            let mut candidate = Registry::open_candidate(&cc, &ci)?;
            let mut namespace = Namespace::enter()?;
            let callback_error = recovery.with_recovery_plan(&plan.digest(), |recovery_image| {
                candidate.with_candidate_plan(&plan.digest(), |candidate_image| {
                    namespace.with_workspace_pair(
                        recovery_image,
                        &rr,
                        candidate_image,
                        &cr,
                        |_, _| {
                            assert_eq!(
                                Registry::open(&rc, &ri).err().unwrap().kind(),
                                io::ErrorKind::WouldBlock
                            );
                            assert_eq!(
                                Registry::open_candidate(&cc, &ci).err().unwrap().kind(),
                                io::ErrorKind::WouldBlock
                            );
                            let backup = Backup::open(
                                &rr.join("backup"),
                                &report.recovery.receipt.manifest_sha256,
                                &plan.digest(),
                            )
                            .map_err(io::Error::other)?;
                            assert_eq!(
                                backup
                                    .verified_receipt()
                                    .map_err(io::Error::other)?
                                    .manifest_sha256,
                                package_candidate_tree::observe(&cr, plan.digest())
                                    .map_err(io::Error::other)?
                                    .manifest_sha256
                            );
                            Stored::open(
                                &rr.join("service-baseline"),
                                &report.recovery.service_binding.file_sha256,
                                &plan.digest(),
                            )
                            .map_err(io::Error::other)?
                            .validate()
                            .map_err(io::Error::other)?;
                            assert!(rr.join("source-snapshot").is_dir());
                            Err::<(), _>(io::Error::other("injected paired callback failure"))
                        },
                    )
                })
            });
            assert_eq!(
                callback_error.unwrap_err().to_string(),
                "injected paired callback failure"
            );
            // A failed inner callback must still unmount the outer recovery root.
            detached()?;
            assert_eq!(fs::metadata(&rr)?.dev(), outer.dev());
            assert_eq!(fs::metadata(&cr)?.dev(), outer.dev());
            assert!(
                namespace
                    .with_workspace_pair(
                        &fs::File::open(&args[0])?,
                        &rr,
                        &fs::File::open(&args[0])?,
                        &cr,
                        |_, _| Ok(())
                    )
                    .is_err()
            );
            drop(candidate);
            drop(recovery);
            // Refusal before the second mount must also clean up the first.
            fs::write(cr.join("retained-obstruction"), b"do not delete")?;
            let mut recovery = Registry::open(&rc, &ri)?;
            let mut candidate = Registry::open_candidate(&cc, &ci)?;
            let mut namespace = Namespace::enter()?;
            let failed: io::Result<()> = recovery.with_recovery_plan(&plan.digest(), |r| {
                candidate.with_candidate_plan(&plan.digest(), |c| {
                    namespace.with_workspace_pair(r, &rr, c, &cr, |_, _| {
                        panic!("obstructed mount admitted")
                    })
                })
            });
            assert_eq!(
                failed.unwrap_err().to_string(),
                "fresh empty private mountpoint required"
            );
            detached()?;
            assert_eq!(fs::metadata(&rr)?.dev(), outer.dev());
            assert_eq!(fs::read(cr.join("retained-obstruction"))?, b"do not delete");
            proof["report"] = serde_json::to_value(report).map_err(io::Error::other)?;
            for name in [
                "samePlanImages",
                "jointBaselineReadback",
                "configurationLocksRetained",
                "callbackFailureCleanup",
                "secondMountFailureCleanup",
                "namespaceReuseRefused",
                "publicReportIgnored",
            ] {
                proof["checks"][name] = json!(true);
            }
        } else {
            let error = result
                .err()
                .expect("small workspace preparation must refuse");
            assert_eq!(error.to_string(), "insufficientCandidateBackupBudget");
            assert_eq!(
                scope.validate().unwrap_err().to_string(),
                "preparation requires reopen"
            );
            let mut recovery = Registry::open(&rc, &ri)?;
            let mut candidate = Registry::open_candidate(&cc, &ci)?;
            assert_eq!(recovery.inspect()?.len(), 1);
            assert_eq!(candidate.inspect()?.len(), 1);
            assert_eq!(recovery.assignment(&plan.digest())?.bytes, 32 * 1024 * 1024);
            assert_eq!(
                candidate.assignment(&plan.digest())?.bytes,
                32 * 1024 * 1024
            );
            proof["failure"] = json!(error.to_string());
            proof["checks"]["scopePoisoned"] = json!(true);
            proof["checks"]["assignedPairRetained"] = json!(true);
            proof["checks"]["capacityErrorPreserved"] = json!(true);
        }
        drop(scope);
        let record = coordinator.current().unwrap();
        assert_eq!(record.state, State::Prepared);
        assert!(record.workload.is_none());
        if success {
            let binding = record.backup.as_ref().unwrap();
            assert_eq!(
                binding.manifest_sha256,
                proof["report"]["recovery"]["receipt"]["manifestSha256"]
                    .as_str()
                    .unwrap()
            );
            assert_eq!(
                binding.service_observation.as_ref().unwrap().file_sha256,
                proof["report"]["recovery"]["serviceBinding"]["fileSha256"]
                    .as_str()
                    .unwrap()
            );
        } else {
            assert!(record.backup.is_none());
        }
        assert_eq!(before, native_files()?);
        proof["checks"]["preparedJournalVerified"] = json!(true);
        proof["checks"]["packageStateUnchanged"] = json!(true);
        proof["journal"] = serde_json::to_value(record).map_err(io::Error::other)?;
        let bytes = serde_json::to_vec(&proof).map_err(io::Error::other)?;
        fs::write(root.join("proof.json"), &bytes)?;
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(root.join("proof.json"))?)
                .map_err(io::Error::other)?,
            proof
        );
        println!("{}", String::from_utf8(bytes).map_err(io::Error::other)?);
        Ok(())
    }
}
