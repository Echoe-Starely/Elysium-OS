//! Explicit disposable OpenWrt verification only. Never installs a package.
#[cfg(not(target_os = "linux"))]
fn main() {
    panic!("Linux required");
}

#[cfg(target_os = "linux")]
fn main() {
    use elysiumd::{
        package_candidate_service::{Layout, Service},
        package_candidate_storage::Sizes,
        package_candidate_worker::Paths,
        package_coordinator::Coordinator,
        package_native_lock::NativeApkLock,
        package_preflight::{Action, Intent, local_preflight},
        package_transaction::{Plan, State},
        package_workspace_registry::Registry,
    };
    use std::{fs, io, os::unix::fs::PermissionsExt, path::Path};
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(args.len(), 4);
    let mode = args[1].as_str();
    let root = Path::new(&args[2]);
    let expected = &args[3];
    assert!(elysiumd::package_plan_review::valid_id(expected));
    let intent = || Intent {
        action: Action::Install,
        package: "libxtables12".into(),
    };
    let observe = || Plan::from_preflight(&local_preflight(intent())).unwrap();
    if mode == "verify-reboot" {
        let mut service = Service::open(&root.join("config")).unwrap();
        assert_eq!(
            service.inspect().unwrap(),
            vec![(expected.clone(), State::Cancelled)]
        );
        assert_eq!(
            service
                .prepare_reviewed(intent(), expected)
                .err()
                .unwrap()
                .to_string(),
            "plan cannot be replayed"
        );
        assert_eq!(
            service.inspect().unwrap(),
            vec![(expected.clone(), State::Cancelled)]
        );
        println!(
            "{}",
            serde_json::json!({"status":"PASS","planId":expected,"cancelledHistoryPreserved":true,"replayRejected":true,"packageMutation":false,"canExecute":false})
        );
        return;
    }
    assert_eq!(mode, "prepare");
    assert_eq!(format!("tx-{}", observe().digest()), *expected);
    fs::create_dir(root).unwrap();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let paths = ["journal", "rc", "ri", "rr", "cc", "ci", "cr"].map(|n| root.join(n));
    drop(Coordinator::initialize(&paths[0]).unwrap());
    drop(Registry::initialize(&paths[1], &paths[2]).unwrap());
    drop(Registry::initialize_candidate(&paths[4], &paths[5]).unwrap());
    for p in [&paths[3], &paths[6]] {
        fs::create_dir(p).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut service = Service::initialize(
        &root.join("config"),
        Layout {
            journal: &paths[0],
            workspaces: Paths {
                recovery_catalog: &paths[1],
                recovery_images: &paths[2],
                recovery_root: &paths[3],
                candidate_catalog: &paths[4],
                candidate_images: &paths[5],
                candidate_root: &paths[6],
            },
        },
        Sizes {
            recovery_bytes: 192 * 1024 * 1024,
            candidate_bytes: 128 * 1024 * 1024,
        },
    )
    .unwrap();
    let mut checks = vec![];
    assert_eq!(
        service
            .prepare_reviewed(intent(), "tx-invalid")
            .err()
            .unwrap()
            .to_string(),
        "invalid_reviewed_plan_id"
    );
    assert!(service.inspect().unwrap().is_empty());
    checks.push("malformed identity leaves no transaction");
    let invalid = Intent {
        action: Action::Install,
        package: "--force".into(),
    };
    assert_eq!(
        service
            .prepare_reviewed(invalid, expected)
            .err()
            .unwrap()
            .to_string(),
        "invalid_intent"
    );
    assert!(service.inspect().unwrap().is_empty());
    checks.push("constructed invalid intent cannot bypass request validation");
    let external = NativeApkLock::acquire().unwrap();
    assert_eq!(
        service
            .prepare_reviewed(intent(), expected)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(service.inspect().unwrap().is_empty());
    drop(external);
    checks.push("native lock contention leaves no transaction");
    let other = format!(
        "tx-{}",
        if expected.ends_with(&"b".repeat(64)) {
            "c"
        } else {
            "b"
        }
        .repeat(64)
    );
    assert_eq!(
        service
            .prepare_reviewed(intent(), &other)
            .err()
            .unwrap()
            .to_string(),
        "reviewed_package_plan_changed"
    );
    assert!(service.inspect().unwrap().is_empty());
    drop(NativeApkLock::acquire().unwrap());
    checks.push("different valid identity rejected before publication and releases lock");
    let protected = Intent {
        action: Action::Remove,
        package: "dropbear".into(),
    };
    assert_eq!(
        service
            .prepare_reviewed(protected, expected)
            .err()
            .unwrap()
            .to_string(),
        "preflight_not_eligible"
    );
    assert!(service.inspect().unwrap().is_empty());
    checks.push("core system restriction survives reviewed admission");

    struct RestoreWorld(Vec<u8>);
    impl Drop for RestoreWorld {
        fn drop(&mut self) {
            fs::write("/etc/apk/world", &self.0).expect("restore original disposable guest world");
        }
    }
    let original = fs::read("/etc/apk/world").unwrap();
    {
        let restore = RestoreWorld(original.clone());
        let mut changed = restore.0.clone();
        changed.push(b'\n');
        fs::write("/etc/apk/world", changed).unwrap();
        assert_eq!(
            service
                .prepare_reviewed(intent(), expected)
                .err()
                .unwrap()
                .to_string(),
            "reviewed_package_plan_changed"
        );
        assert!(service.inspect().unwrap().is_empty());
    }
    assert_eq!(fs::read("/etc/apk/world").unwrap(), original);
    assert_eq!(format!("tx-{}", observe().digest()), *expected);
    checks.push("actual state drift rejected before publication and original world restored");

    let mut session = service.prepare_reviewed(intent(), expected).unwrap();
    session.validate().unwrap();
    assert_eq!(
        NativeApkLock::acquire().err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        Service::open(&root.join("config")).err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(session);
    drop(NativeApkLock::acquire().unwrap());
    checks.push("original configured session retains both locks until dropped");
    drop(service);
    let mut service = Service::open(&root.join("config")).unwrap();
    assert_eq!(
        service.inspect().unwrap(),
        vec![(expected.clone(), State::Prepared)]
    );
    assert_eq!(
        service.reconcile().unwrap(),
        vec![(expected.clone(), State::Cancelled)]
    );
    assert_eq!(
        service
            .prepare_reviewed(intent(), expected)
            .err()
            .unwrap()
            .to_string(),
        "plan cannot be replayed"
    );
    assert_eq!(
        service.inspect().unwrap(),
        vec![(expected.clone(), State::Cancelled)]
    );
    checks.push("prepared history survives reopen and explicit cancellation prevents replay");
    println!(
        "{}",
        serde_json::json!({"status":"PASS","scope":"reviewedConfiguredPreparationOnly","planId":expected,"checks":checks,"stateDriftRejectedBeforeJournal":true,"originalWorldRestored":true,"nativeLockRetained":true,"configurationLockRetained":true,"replayRejected":true,"packageMutation":false,"resourcesPrepared":false,"canExecute":false})
    );
}
