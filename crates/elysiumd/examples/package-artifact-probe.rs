#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("requires Linux");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
fn main() {
    use elysiumd::{
        package_artifacts::{FREE_FLOOR, STAGING_RESERVE, artifacts_for, prepare},
        package_transaction::Plan,
    };
    use std::{
        fs,
        os::unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, PermissionsExt, symlink},
        },
        path::Path,
        process::Command,
    };
    let args: Vec<_> = std::env::args().collect();
    let mode = &args[1];
    let root = Path::new(&args[2]);
    let cache = Path::new(&args[3]);
    if mode == "restore-backup" {
        let receipt: elysiumd::package_backup::Receipt =
            serde_json::from_slice(&fs::read(&args[4]).unwrap()).unwrap();
        let backup = elysiumd::package_backup::Backup::open(
            root,
            &receipt.manifest_sha256,
            &receipt.plan_sha256,
        )
        .unwrap();
        backup.reconstruct(cache).unwrap();
        for path in [
            "lib/apk/db/installed",
            "lib/apk/db/scripts.tar.gz",
            "lib/apk/db/triggers",
            "etc/apk/world",
        ] {
            assert_eq!(
                fs::read(cache.join(path)).unwrap(),
                fs::read(format!("/{path}")).unwrap()
            );
        }
        println!(
            "{}",
            serde_json::json!({"status":"PASS", "receipt":backup.receipt(), "liveRestore":false})
        );
        return;
    }
    let plan: Plan = serde_json::from_slice(&fs::read(&args[4]).unwrap()).unwrap();
    if mode == "allocation-failure" {
        unsafe {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            let limit = libc::rlimit {
                rlim_cur: 64,
                rlim_max: 64,
            };
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
        }
        assert_eq!(
            prepare(&plan, cache, root).err(),
            Some("stagingAllocationFailed")
        );
        std::process::exit(77);
    }
    assert_eq!(mode, "verify");
    fs::create_dir(root).unwrap();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let selected = artifacts_for(&plan).unwrap();
    let mut checks = vec![];
    let output = root.join("verified");
    let prepared = prepare(&plan, cache, &output).unwrap_or_else(|reason| {
        let mut diagnostic = Command::new("/usr/bin/apk");
        diagnostic.args([
            "--no-network",
            "--no-cache",
            "--no-progress",
            "--repositories-file",
            "/dev/null",
            "--keys-dir",
            "/etc/apk/keys",
        ]);
        for repo in ["target", "kmods", "base", "packages", "routing"] {
            diagnostic
                .arg("--repository")
                .arg(output.join(format!("{repo}.adb")));
        }
        let diagnostic = diagnostic
            .args([
                "fetch",
                "--stdout",
                "--match",
                "package",
                "--from",
                "repositories",
                "--",
            ])
            .args(selected.iter().map(|a| format!("{}-{}", a.name, a.version)))
            .stdout(std::process::Stdio::null())
            .output()
            .unwrap();
        panic!(
            "artifact preparation {reason}; direct verifier status {:?}, stdout {:?}, stderr {:?}",
            diagnostic.status.code(),
            String::from_utf8_lossy(&diagnostic.stdout),
            String::from_utf8_lossy(&diagnostic.stderr)
        );
    });
    assert_eq!(prepared.report.artifacts.len(), 23);
    assert!(!prepared.report.can_execute);
    assert_eq!(prepared.report.recovery, "unavailable");
    assert_eq!(prepared.report.space_scope, "stagingOnly");
    assert_eq!(prepared.report.installation_space, "notEvaluated");
    assert!(prepared.report.available_bytes_after >= FREE_FLOOR);
    let report = serde_json::to_value(&prepared.report).unwrap();
    let assessment = prepared
        .assess_installation()
        .expect("installation footprint");
    let recovery = prepared
        .assess_recovery()
        .expect("script recovery requirements");
    assert!(!recovery.report().target_hooks.is_empty());
    assert!(recovery.report().installed.archive_entries > 0);
    assert_eq!(
        recovery.report().trigger_selection,
        "allRegisteredConservative"
    );
    assert_eq!(
        recovery.report().required_recovery,
        "isolatedSystemAndServiceRecovery"
    );
    assert!(!recovery.report().can_execute);
    checks.push("authenticated target hooks and complete installed script archive require isolated system and service recovery");
    assert_eq!(assessment.packages.len(), 23);
    assert!(!assessment.can_execute);
    assert_eq!(assessment.recovery, "unavailable");
    assert!(assessment.payload_budget_bytes > prepared.report.payload_bytes);
    assert!(assessment.payload_budget_inodes > 23);
    assert!(assessment.backup_candidate_bytes > 0);
    assert!(assessment.known_budget_fits);
    assert!(assessment.blockers.contains(&"scriptSideEffectsUnbounded"));
    let mwan3 = assessment
        .packages
        .iter()
        .find(|p| p.name == "mwan3")
        .unwrap();
    assert_eq!(mwan3.declared_installed_bytes, 90781);
    assert_eq!(mwan3.regular_file_bytes, 90781);
    assert!(mwan3.service_paths.contains(&"etc/init.d/mwan3".into()));
    assert!(mwan3.script_hooks.contains(&"post-install".into()));
    assert_eq!(prepared.report.trust, "signedIndexAndContent");
    checks.push("23 frozen payloads verified through signed indexes and content digests; execution stays disabled");
    let metadata = fs::metadata(output.join("staging-reserve.bin")).unwrap();
    assert_eq!(metadata.len(), STAGING_RESERVE);
    assert!(metadata.blocks() * 512 >= STAGING_RESERVE);
    for artifact in &selected {
        let path = output.join(&artifact.filename);
        let metadata = fs::metadata(&path).unwrap();
        assert!(metadata.blocks() * 512 >= artifact.bytes);
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            fs::read(&path).unwrap(),
            fs::read(cache.join(&artifact.filename)).unwrap()
        );
    }
    checks.push("payload and reserve occupy real blocks; private copies match cache");
    // A staged file changed after initial verification must not yield a budget.
    let staged = output.join(&selected[0].filename);
    let original_stage = fs::read(&staged).unwrap();
    let mut damaged = original_stage.clone();
    damaged[0] ^= 1;
    fs::write(&staged, damaged).unwrap();
    assert_eq!(
        prepared.assess_installation().unwrap_err(),
        "artifactHashMismatch"
    );
    assert_eq!(
        prepared.assess_recovery().unwrap_err(),
        "artifactHashMismatch"
    );
    fs::write(&staged, original_stage).unwrap();
    checks.push("23 authenticated metadata footprints and existing-file budgets; scripts block recovery; changed staging rejected");
    let backup_budget = prepared.assess_backup(root).unwrap();
    assert!(backup_budget.known_budget_fits && backup_budget.same_filesystem);
    assert!(!backup_budget.can_execute);
    assert_eq!(backup_budget.plan_sha256, plan.digest());
    assert!(!root.join("backup").exists());
    checks.push("new and old candidates plus all APK states budgeted before backup creation");
    let backup = prepared
        .backup_candidates(&root.join("backup"))
        .expect("capture known targets");
    let backup_receipt = backup.receipt();
    assert_eq!(
        recovery.check_candidate_recovery(&backup),
        Err("scriptIsolationRequired")
    );
    checks.push("verified candidate backup is refused as recovery for script side effects");
    assert_eq!(backup_receipt.entries, backup_budget.entries);
    assert_eq!(backup_receipt.content_bytes, backup_budget.content_bytes);
    assert!(!backup_receipt.can_execute);
    assert!(backup_receipt.files >= 4);
    assert!(backup_receipt.missing > 0);
    backup
        .reconstruct(&root.join("reconstructed"))
        .expect("isolated reconstruction");
    for path in [
        "lib/apk/db/installed",
        "lib/apk/db/scripts.tar.gz",
        "lib/apk/db/triggers",
        "etc/apk/world",
    ] {
        assert_eq!(
            fs::read(root.join("reconstructed").join(path)).unwrap(),
            fs::read(format!("/{path}")).unwrap()
        );
    }
    assert!(backup.reconstruct(&root.join("reconstructed")).is_err());
    drop(backup);
    let reopened = elysiumd::package_backup::Backup::open(
        &root.join("backup"),
        &backup_receipt.manifest_sha256,
        &backup_receipt.plan_sha256,
    )
    .unwrap();
    assert_eq!(
        reopened.receipt().content_bytes,
        backup_receipt.content_bytes
    );
    drop(reopened);
    fs::write(
        root.join("backup-receipt.json"),
        serde_json::to_vec(&backup_receipt).unwrap(),
    )
    .unwrap();
    checks.push("candidate backup durable and verified; fresh-directory reconstruction matches package state, existing destination refused");
    drop(prepared);
    assert!(prepare(&plan, cache, &output).is_err());
    checks.push("existing stage cannot be reused as an execution ticket");
    let mut stale = plan.clone();
    stale.before_fingerprint = "0".repeat(64);
    assert_eq!(
        prepare(&stale, cache, &root.join("stale")).err(),
        Some("stalePreflight")
    );
    assert!(!root.join("stale").exists());
    checks.push("stale plan rejected before creating stage");
    let mut unknown = plan.clone();
    unknown.changes[0].to_version = Some("99.0-r1".into());
    assert_eq!(
        prepare(&unknown, cache, &root.join("unknown")).err(),
        Some("artifactNotFrozen")
    );
    checks.push("unfrozen package version rejected");

    let target = cache.join(&selected[0].filename);
    let original = fs::read(&target).unwrap();
    let mut changed = original.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    fs::write(&target, &changed).unwrap();
    assert_eq!(
        prepare(&plan, cache, &root.join("tampered")).err(),
        Some("artifactHashMismatch")
    );
    fs::write(&target, &original).unwrap();
    checks.push("same-length payload tampering rejected");
    fs::write(&target, &original[..original.len() / 2]).unwrap();
    assert_eq!(
        prepare(&plan, cache, &root.join("truncated")).err(),
        Some("artifactHashMismatch")
    );
    fs::write(&target, &original).unwrap();
    checks.push("truncated payload rejected");
    let saved = cache.join("saved-payload");
    fs::rename(&target, &saved).unwrap();
    assert_eq!(
        prepare(&plan, cache, &root.join("missing")).err(),
        Some("artifactUnavailable")
    );
    checks.push("missing payload rejected");
    symlink(&saved, &target).unwrap();
    assert_eq!(
        prepare(&plan, cache, &root.join("symlink")).err(),
        Some("artifactUnavailable")
    );
    fs::remove_file(&target).unwrap();
    checks.push("payload symlink rejected");
    let fifo = std::ffi::CString::new(target.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    assert_eq!(
        prepare(&plan, cache, &root.join("fifo")).err(),
        Some("artifactUnavailable")
    );
    fs::remove_file(&target).unwrap();
    fs::rename(&saved, &target).unwrap();
    checks.push("payload FIFO rejected without blocking");
    fs::set_permissions(cache, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        prepare(&plan, cache, &root.join("public-cache")).err(),
        Some("unsafeArtifactCache")
    );
    fs::set_permissions(cache, fs::Permissions::from_mode(0o700)).unwrap();
    checks.push("non-private cache rejected");
    symlink(cache, root.join("cache-alias")).unwrap();
    assert_eq!(
        prepare(&plan, &root.join("cache-alias"), &root.join("alias")).err(),
        Some("unsafeArtifactCache")
    );
    checks.push("cache directory symlink rejected");
    let result = Command::new(std::env::current_exe().unwrap())
        .arg("allocation-failure")
        .arg(root.join("allocation-failure"))
        .arg(cache)
        .arg(&args[4])
        .status()
        .unwrap();
    assert_eq!(result.code(), Some(77));
    checks.push("allocation error leaves no success report");
    let volatile = Path::new("/tmp/package-artifact-volatile");
    assert_eq!(
        prepare(&plan, cache, volatile).err(),
        Some("volatileStaging")
    );
    checks.push("tmpfs cannot stand in for persistent staging capacity");
    println!(
        "{}",
        serde_json::json!({"status":"PASS","checks":checks,"report":report,"assessment":assessment,"recoveryPolicy":recovery.report(),"backupBudget":backup_budget,"backup":backup_receipt,"packageMutation":false})
    );
}
