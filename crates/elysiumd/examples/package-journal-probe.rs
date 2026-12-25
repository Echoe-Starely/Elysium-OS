//! Runs only when explicitly invoked in the disposable OpenWrt guest. No APK calls.
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("package journal probe requires Linux");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
fn seed_owned(path: &std::path::Path, plan: &elysiumd::package_transaction::Plan) {
    use elysiumd::{
        package_transaction::{BackupBinding, ServiceObservationBinding, WorkloadBinding},
        package_transaction_store::Store,
    };
    use std::{
        fs::{File, OpenOptions},
        io::Write,
        os::unix::fs::OpenOptionsExt,
    };
    let first = Store::create(path, plan.clone()).unwrap();
    // Synthetic joint binding only tests durable ownership bookkeeping. It is
    // deliberately not a real workload, backup or permission to recover files.
    let bound = first
        .latest()
        .bind_backup(BackupBinding {
            manifest_sha256: "b".repeat(64),
            plan_sha256: plan.digest(),
            scope: "candidateFilesOnly".into(),
            service_observation: Some(ServiceObservationBinding {
                file_sha256: "c".repeat(64),
                plan_sha256: plan.digest(),
                bytes: 100,
                scope: "persistentProcdObservationOnly".into(),
            }),
        })
        .unwrap();
    drop(first);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path.join("002.json"))
        .unwrap();
    file.write_all(
        &serde_json::to_vec(&serde_json::json!({"record":bound,"digest":bound.digest()})).unwrap(),
    )
    .unwrap();
    file.sync_all().unwrap();
    drop(file);
    File::open(path).unwrap().sync_all().unwrap();
    let mut journal = Store::open(path).unwrap();
    journal
        .record_applying_with_workload(
            &plan.before_fingerprint,
            WorkloadBinding {
                schema_version: 1,
                plan_sha256: plan.digest(),
                run_id: "d".repeat(64),
                boot_id: std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                    .unwrap()
                    .trim()
                    .into(),
                cgroup_device: 28,
                cgroup_inode: 42,
            },
        )
        .unwrap();
}

#[cfg(target_os = "linux")]
fn main() {
    use elysiumd::package_transaction::{Plan, Record, State};
    use elysiumd::package_transaction_store::Store;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        path::Path,
        process::Command,
    };
    let args: Vec<_> = std::env::args().collect();
    let mode = args.get(1).expect("mode");
    let root = Path::new(args.get(2).expect("isolated directory"));
    let plan: Plan =
        serde_json::from_slice(&fs::read(args.get(3).expect("plan file")).unwrap()).unwrap();
    plan.validate().unwrap();
    if mode == "seed-reboot" {
        fs::create_dir(root).unwrap();
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
        drop(Store::create(&root.join("prepared"), plan.clone()).unwrap());
        let mut applying = Store::create(&root.join("applying"), plan.clone()).unwrap();
        applying.record_applying(&plan.before_fingerprint).unwrap();
        seed_owned(&root.join("owned"), &plan);
        println!("seeded");
        return;
    }
    if mode == "verify-reboot" {
        let mut prepared = Store::open(&root.join("prepared")).unwrap();
        let mut applying = Store::open(&root.join("applying")).unwrap();
        assert_eq!(prepared.latest().plan, plan);
        assert_eq!(applying.latest().plan, plan);
        assert_eq!(prepared.latest().state, State::Prepared);
        assert_eq!(applying.latest().state, State::Applying);
        assert_eq!(prepared.reconcile_interruption().unwrap(), State::Cancelled);
        assert_eq!(
            applying.reconcile_interruption().unwrap(),
            State::RecoveryRequired
        );
        drop(prepared);
        drop(applying);
        assert_eq!(
            Store::open(&root.join("prepared")).unwrap().latest().state,
            State::Cancelled
        );
        assert_eq!(
            Store::open(&root.join("applying")).unwrap().latest().state,
            State::RecoveryRequired
        );
        let mut owned = Store::open(&root.join("owned")).unwrap();
        let before = owned.latest().clone();
        assert_eq!(before.state, State::Applying);
        assert_eq!(before.workload.as_ref().unwrap().plan_sha256, plan.digest());
        assert!(
            owned
                .reconcile_interruption()
                .unwrap_err()
                .to_string()
                .contains("quiescence")
        );
        assert!(owned.record_verified_success("f".repeat(64)).is_err());
        assert_eq!(owned.latest(), &before);
        println!(
            "{}",
            serde_json::json!({"status":"PASS","prepared":"cancelled","applying":"recoveryRequired","ownedApplyingBlocked":true,"packageMutation":false})
        );
        return;
    }
    if mode == "crash-owned" {
        seed_owned(root, &plan);
        unsafe {
            libc::_exit(77);
        }
    }
    if mode == "locked" {
        assert!(Store::open(root).is_err());
        std::process::exit(77);
    }
    if mode == "crash-prepared" || mode == "crash-applying" || mode == "write-failure" {
        let mut journal = Store::create(root, plan.clone()).unwrap();
        if mode == "crash-applying" {
            journal.record_applying(&plan.before_fingerprint).unwrap();
        }
        if mode == "write-failure" {
            unsafe {
                libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                let limit = libc::rlimit {
                    rlim_cur: 64,
                    rlim_max: 64,
                };
                assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
            }
            assert!(journal.record_applying(&plan.before_fingerprint).is_err());
            assert_eq!(journal.latest().state, State::Prepared);
            assert!(journal.record_applying(&plan.before_fingerprint).is_err());
        }
        // Abrupt exit without Rust drop/cleanup, after the durable write boundary.
        unsafe {
            libc::_exit(77);
        }
    }
    assert_eq!(mode, "verify");
    fs::create_dir(root).unwrap();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let mut checks = Vec::new();
    let child = |mode: &str, path: &Path| {
        let result = Command::new(std::env::current_exe().unwrap())
            .arg(mode)
            .arg(path)
            .arg(&args[3])
            .status()
            .unwrap();
        assert_eq!(result.code(), Some(77));
    };

    let path = root.join("prepared");
    child("crash-prepared", &path);
    let mut journal = Store::open(&path).unwrap();
    assert_eq!(journal.latest().plan, plan);
    assert_eq!(journal.reconcile_interruption().unwrap(), State::Cancelled);
    drop(journal);
    let mut journal = Store::open(&path).unwrap();
    assert_eq!(journal.reconcile_interruption().unwrap(), State::Cancelled);
    assert!(journal.record_applying(&plan.before_fingerprint).is_err());
    checks.push("prepared process exit -> durable cancellation; repeat recovery idempotent");

    let path = root.join("applying");
    child("crash-applying", &path);
    let mut journal = Store::open(&path).unwrap();
    assert_eq!(
        journal.reconcile_interruption().unwrap(),
        State::RecoveryRequired
    );
    assert!(journal.record_applying(&plan.before_fingerprint).is_err());
    assert!(journal.record_verified_success("b".repeat(64)).is_err());
    drop(journal);
    let mut journal = Store::open(&path).unwrap();
    assert_eq!(
        journal.reconcile_interruption().unwrap(),
        State::RecoveryRequired
    );
    checks.push(
        "applying process exit -> durable recovery required; retry and forged completion denied",
    );

    let path = root.join("owned");
    child("crash-owned", &path);
    let mut owned = Store::open(&path).unwrap();
    let original = owned.latest().clone();
    assert_eq!(original.state, State::Applying);
    assert!(
        owned
            .reconcile_interruption()
            .unwrap_err()
            .to_string()
            .contains("quiescence")
    );
    assert!(owned.record_verified_success("f".repeat(64)).is_err());
    assert!(owned.record_applying(&plan.before_fingerprint).is_err());
    assert_eq!(owned.latest(), &original);
    assert_eq!(fs::read_dir(&path).unwrap().count(), 3);
    drop(owned);
    assert_eq!(Store::open(&path).unwrap().latest(), &original);
    checks.push(
        "owned applying survives process exit; no quiescence proof means no recovery or success",
    );

    let path = root.join("success");
    let mut journal = Store::create(&path, plan.clone()).unwrap();
    assert!(Store::open(&path).is_err());
    assert!(Store::create(&path, plan.clone()).is_err());
    child("locked", &path);
    checks.push("concurrent writer and directory reuse denied");
    assert!(journal.record_applying(&"f".repeat(64)).is_err());
    assert_eq!(journal.latest().state, State::Prepared);
    checks.push("stale preflight cannot start mutation");
    journal.record_applying(&plan.before_fingerprint).unwrap();
    journal.record_verified_success("b".repeat(64)).unwrap();
    drop(journal);
    let mut journal = Store::open(&path).unwrap();
    assert_eq!(journal.reconcile_interruption().unwrap(), State::Succeeded);
    assert!(journal.record_applying(&plan.before_fingerprint).is_err());
    checks.push("synthetic successful history survives reopen without repeat execution");

    let path = root.join("write-failure");
    child("write-failure", &path);
    assert!(Store::open(&path).is_err());
    checks.push("write failure poisons writer; partial pending record blocks reopen");

    let path = root.join("pending-complete");
    drop(Store::create(&path, plan.clone()).unwrap());
    fs::copy(path.join("001.json"), path.join(".pending")).unwrap();
    assert!(Store::open(&path).is_err());
    checks.push("complete but unpublished pending record blocks reopen");

    let path = root.join("pending-linked");
    drop(Store::create(&path, plan.clone()).unwrap());
    fs::hard_link(path.join("001.json"), path.join(".pending")).unwrap();
    assert!(Store::open(&path).is_err());
    checks.push("published record with pending hard link blocks reopen");

    let path = root.join("corrupt");
    drop(Store::create(&path, plan.clone()).unwrap());
    let record_path = path.join("001.json");
    let mut bytes = fs::read(&record_path).unwrap();
    bytes.truncate(bytes.len() / 2);
    fs::write(&record_path, bytes).unwrap();
    assert!(Store::open(&path).is_err());
    checks.push("truncated JSON rejected");

    let path = root.join("checksum");
    drop(Store::create(&path, plan.clone()).unwrap());
    let record_path = path.join("001.json");
    let mut envelope: serde_json::Value =
        serde_json::from_slice(&fs::read(&record_path).unwrap()).unwrap();
    envelope["record"]["plan"]["package"] = "changed".into();
    fs::write(&record_path, serde_json::to_vec(&envelope).unwrap()).unwrap();
    assert!(Store::open(&path).is_err());
    checks.push("modified plan checksum rejected");

    let path = root.join("schema");
    drop(Store::create(&path, plan.clone()).unwrap());
    let record_path = path.join("001.json");
    let mut record = Record::prepared(plan.clone()).unwrap();
    record.schema_version = 2;
    fs::write(
        &record_path,
        serde_json::to_vec(&serde_json::json!({"digest":record.digest(),"record":record})).unwrap(),
    )
    .unwrap();
    assert!(Store::open(&path).is_err());
    checks.push("unknown schema rejected even with valid checksum");

    let path = root.join("gap");
    let mut journal = Store::create(&path, plan.clone()).unwrap();
    journal.record_applying(&plan.before_fingerprint).unwrap();
    drop(journal);
    fs::remove_file(path.join("001.json")).unwrap();
    assert!(Store::open(&path).is_err());
    checks.push("missing history rejected");

    let path = root.join("symlink-file");
    drop(Store::create(&path, plan.clone()).unwrap());
    fs::rename(path.join("001.json"), root.join("original.json")).unwrap();
    symlink(root.join("original.json"), path.join("001.json")).unwrap();
    assert!(Store::open(&path).is_err());
    checks.push("record symlink rejected");
    symlink(root.join("prepared"), root.join("symlink-dir")).unwrap();
    assert!(Store::open(&root.join("symlink-dir")).is_err());
    assert!(Store::create(&root.join("symlink-dir/child"), plan.clone()).is_err());
    checks.push("directory and ancestor symlinks rejected");

    let path = root.join("fifo");
    drop(Store::create(&path, plan.clone()).unwrap());
    fs::remove_file(path.join("001.json")).unwrap();
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(path.join("001.json").as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    assert!(Store::open(&path).is_err());
    checks.push("FIFO rejected without blocking");

    let path = root.join("permissions");
    drop(Store::create(&path, plan.clone()).unwrap());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Store::open(&path).is_err());
    checks.push("non-private journal directory rejected");

    let path = root.join("empty");
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(Store::open(&path).is_err());
    assert!(Store::open(&root.join("missing")).is_err());
    checks.push("empty and missing journal cannot mean safe recovery");

    println!(
        "{}",
        serde_json::json!({"status":"PASS","checks":checks,"planChanges":plan.changes.len(),
        "packageMutation":false,"automaticRollback":false,"processCrashOnly":true})
    );
}
