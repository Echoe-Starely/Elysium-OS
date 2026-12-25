//! Explicit disposable-guest tests only. Applying states are injected, never APK runs.
#[cfg(not(target_os = "linux"))]
fn main() {
    panic!("Linux required");
}

#[cfg(target_os = "linux")]
fn main() {
    use elysiumd::{
        package_backup::{Backup, Receipt},
        package_coordinator::Coordinator,
        package_native_lock::NativeApkLock,
        package_transaction::{Plan, State},
        package_transaction_store::Store,
    };
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        path::Path,
        process::Command,
    };
    let args: Vec<_> = std::env::args().collect();
    let mode = &args[1];
    let root = Path::new(&args[2]);
    let source = Path::new(&args[3]);
    let plan: Plan = serde_json::from_slice(&fs::read(source.join("plan.json")).unwrap()).unwrap();
    let id = format!("tx-{}", plan.digest());
    let backup_path = source.join("backup");
    let load_backup = || {
        let receipt: Receipt =
            serde_json::from_slice(&fs::read(source.join("receipt.json")).unwrap()).unwrap();
        Backup::open(&backup_path, &receipt.manifest_sha256, &plan.digest()).unwrap()
    };
    let mut other = plan.clone();
    other.before_fingerprint = if plan.before_fingerprint == "b".repeat(64) {
        "c"
    } else {
        "b"
    }
    .repeat(64);
    let child = |mode: &str, dir: &Path| {
        Command::new(std::env::current_exe().unwrap())
            .arg(mode)
            .arg(dir)
            .arg(source)
            .status()
            .unwrap()
            .code()
    };
    if mode == "locked" {
        assert!(Coordinator::open(root).is_err());
        std::process::exit(77);
    }
    if mode == "crash-preparation" {
        let mut coordinator = Coordinator::initialize(root).unwrap();
        let mut scope = coordinator.prepare(plan.clone()).unwrap();
        scope.bind_backup(&load_backup()).unwrap();
        unsafe { libc::_exit(77) }
    }
    if mode == "crash-candidate" {
        let mut coordinator = Coordinator::initialize(root).unwrap();
        let mut scope = coordinator.prepare(plan.clone()).unwrap();
        let services_path = root.with_extension("services");
        let observed = elysiumd::package_service_state::capture(&plan.digest()).unwrap();
        let services =
            elysiumd::package_service_state::store::Stored::create(&services_path, &observed)
                .unwrap();
        scope.bind_recovery(&load_backup(), &services).unwrap();
        drop(services);
        let _: std::io::Result<()> =
            scope.with_isolated_candidate(&backup_path, &services_path, |_| unsafe {
                libc::_exit(77)
            });
        unreachable!();
    }
    if mode == "prepare" {
        fs::create_dir(root).unwrap();
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
        let mut checks = vec![];
        let history = root.join("main");
        let mut coordinator = Coordinator::initialize(&history).unwrap();
        let external = NativeApkLock::acquire().unwrap();
        assert_eq!(
            coordinator.prepare(plan.clone()).err().unwrap().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(coordinator.inspect().unwrap().is_empty());
        drop(external);
        checks.push("native contention leaves no journal transaction");
        assert!(coordinator.prepare(other.clone()).is_err());
        assert!(coordinator.inspect().unwrap().is_empty());
        drop(NativeApkLock::acquire().unwrap());
        checks.push("stale plan rejected before journal creation and native lock released");
        let mut scope = coordinator.prepare(plan.clone()).unwrap();
        scope.validate().unwrap();
        assert_eq!(child("locked", &history), Some(77));
        assert_eq!(
            NativeApkLock::acquire().err().unwrap().kind(),
            std::io::ErrorKind::WouldBlock
        );
        checks.push("preparation retains coordinator and native locks together");
        let competitor = Command::new("/usr/bin/apk")
            .args([
                "--no-network",
                "--no-cache",
                "--no-progress",
                "add",
                "--",
                "busybox",
            ])
            .output()
            .unwrap();
        assert!(!competitor.status.success());
        assert!(String::from_utf8_lossy(&competitor.stderr).contains("Unable to lock database"));
        scope.validate().unwrap();
        checks.push("real APK competitor reports lock contention without package mutation");
        let observed = elysiumd::package_service_state::capture(&plan.digest()).unwrap();
        let services = elysiumd::package_service_state::store::Stored::create(
            &root.join("services"),
            &observed,
        )
        .unwrap();
        scope.bind_recovery(&load_backup(), &services).unwrap();
        scope.cancel().unwrap();
        let journal = Store::open(&history.join(&id)).unwrap();
        let binding = journal
            .latest()
            .backup
            .as_ref()
            .unwrap()
            .service_observation
            .as_ref()
            .unwrap()
            .clone();
        assert_eq!(binding.file_sha256, services.binding().file_sha256);
        assert_eq!(binding.plan_sha256, plan.digest());
        drop(journal);
        assert_eq!(
            coordinator.inspect().unwrap(),
            vec![(id.clone(), State::Cancelled)]
        );
        assert!(coordinator.prepare(plan.clone()).is_err());
        drop(NativeApkLock::acquire().unwrap());
        checks.push(
            "verified file and service binding plus cancellation preserve non-replay history",
        );
        let abandoned = root.join("abandoned");
        let mut abandoned_coordinator = Coordinator::initialize(&abandoned).unwrap();
        drop(abandoned_coordinator.prepare(plan.clone()).unwrap());
        assert_eq!(
            abandoned_coordinator.current().unwrap().state,
            State::Prepared
        );
        assert!(abandoned_coordinator.prepare(other.clone()).is_err());
        drop(NativeApkLock::acquire().unwrap());
        drop(abandoned_coordinator);
        assert_eq!(
            Coordinator::open(&abandoned).unwrap().reconcile().unwrap(),
            vec![(id.clone(), State::Cancelled)]
        );
        checks.push("scope drop releases native lock but preserves unresolved preparation");
        let dirty = root.join("changed");
        let mut changed = Coordinator::initialize(&dirty).unwrap();
        let mut scope = changed.prepare(plan.clone()).unwrap();
        let original = fs::read("/etc/apk/world").unwrap();
        let mut altered = original.clone();
        altered.extend_from_slice(b"preparation-test-only\n");
        fs::write("/etc/apk/world", altered).unwrap();
        let rejected = scope.validate().is_err();
        // Restore the isolated guest fixture before asserting the observation.
        fs::write("/etc/apk/world", &original).unwrap();
        assert!(rejected);
        assert!(scope.validate().is_err());
        drop(scope);
        assert!(changed.reconcile().is_err());
        drop(changed);
        assert_eq!(
            Coordinator::open(&dirty).unwrap().reconcile().unwrap(),
            vec![(id.clone(), State::Cancelled)]
        );
        checks.push("out-of-protocol state change poisons scope even after bytes are restored");
        let interrupted = root.join("interrupted");
        assert_eq!(child("crash-preparation", &interrupted), Some(77));
        drop(NativeApkLock::acquire().unwrap());
        let mut reopened = Coordinator::open(&interrupted).unwrap();
        assert_eq!(
            reopened.inspect().unwrap(),
            vec![(id.clone(), State::Prepared)]
        );
        assert_eq!(reopened.reconcile().unwrap(), vec![(id, State::Cancelled)]);
        reopened
            .open_backup(&format!("tx-{}", plan.digest()), &backup_path)
            .unwrap();
        checks.push("abrupt process exit releases locks and leaves bound preparation reconcilable");
        drop(services);
        let services_path = root.join("services");
        let open_services = || {
            elysiumd::package_service_state::store::Stored::open(
                &services_path,
                &binding.file_sha256,
                &plan.digest(),
            )
            .unwrap()
        };
        let fresh = root.join("fresh-candidate");
        let mut c = Coordinator::initialize(&fresh).unwrap();
        let mut scope = c.prepare(plan.clone()).unwrap();
        scope
            .bind_recovery(&load_backup(), &open_services())
            .unwrap();
        let value = scope
            .with_isolated_candidate(&backup_path, &services_path, |bound| {
                assert_eq!(bound.digest(), plan.digest());
                assert!(Coordinator::open(&fresh).is_err());
                assert!(Store::open(&fresh.join(format!("tx-{}", plan.digest()))).is_err());
                assert_eq!(
                    NativeApkLock::acquire().err().unwrap().kind(),
                    std::io::ErrorKind::WouldBlock
                );
                let blocked = Command::new("/usr/bin/apk")
                    .args(["--no-network", "--no-cache", "add", "--", "busybox"])
                    .output()?;
                assert!(!blocked.status.success());
                assert!(
                    String::from_utf8_lossy(&blocked.stderr).contains("Unable to lock database")
                );
                Ok(42)
            })
            .unwrap();
        assert_eq!(value, 42);
        assert_eq!(c.current().unwrap().state, State::Applying);
        drop(NativeApkLock::acquire().unwrap());
        drop(c);
        let mut c = Coordinator::open(&fresh).unwrap();
        assert!(c.prepare(plan.clone()).is_err());
        assert_eq!(c.reconcile().unwrap()[0].1, State::RecoveryRequired);
        checks.push(
            "fresh candidate retains native lock and joint journal scope without admitting replay",
        );
        for change_outer in [false, true] {
            let path = root.join(if change_outer {
                "candidate-outer-change"
            } else {
                "candidate-error"
            });
            let mut c = Coordinator::initialize(&path).unwrap();
            let mut scope = c.prepare(plan.clone()).unwrap();
            scope
                .bind_recovery(&load_backup(), &open_services())
                .unwrap();
            let world = fs::read("/etc/apk/world").unwrap();
            let outcome: std::io::Result<()> =
                scope.with_isolated_candidate(&backup_path, &services_path, |_| {
                    if change_outer {
                        let mut changed = world.clone();
                        changed.extend_from_slice(b"candidate-test-only\n");
                        fs::write("/etc/apk/world", changed)?;
                        Ok(())
                    } else {
                        Err(std::io::Error::other("injected callback failure"))
                    }
                });
            if change_outer {
                fs::write("/etc/apk/world", &world).unwrap();
            }
            assert!(outcome.is_err());
            assert_eq!(c.current().unwrap().state, State::Applying);
            assert!(c.reconcile().is_err());
            drop(NativeApkLock::acquire().unwrap());
            drop(c);
            assert_eq!(
                Coordinator::open(&path).unwrap().reconcile().unwrap()[0].1,
                State::RecoveryRequired
            );
            checks.push(if change_outer {
                "post-callback original state recheck poisons changed scope"
            } else {
                "failed candidate releases native lock but preserves recovery requirement"
            });
        }
        let crashed = root.join("candidate-crash");
        assert_eq!(child("crash-candidate", &crashed), Some(77));
        drop(NativeApkLock::acquire().unwrap());
        let mut c = Coordinator::open(&crashed).unwrap();
        assert_eq!(c.inspect().unwrap()[0].1, State::Applying);
        assert!(c.prepare(plan.clone()).is_err());
        assert_eq!(c.reconcile().unwrap()[0].1, State::RecoveryRequired);
        checks.push(
            "process exit during fresh candidate leaves durable Applying without a reusable scope",
        );

        println!(
            "{}",
            serde_json::json!({"status":"PASS", "checks":checks, "canExecute":false, "packageMutation":false, "fixtureWorldRestored":true})
        );
        return;
    }
    if mode == "seed-startup" || mode == "seed-provisioned" {
        let coordinator = if mode == "seed-provisioned" {
            Coordinator::open(root).unwrap()
        } else {
            Coordinator::initialize(root).unwrap()
        };
        assert!(coordinator.inspect().unwrap().is_empty());
        for (value, applying) in [(plan.clone(), false), (other.clone(), true)] {
            let path = root.join(format!("tx-{}", value.digest()));
            let mut store = Store::create(&path, value.clone()).unwrap();
            if applying {
                store.record_applying(&value.before_fingerprint).unwrap();
            }
        }
        println!(
            "{}",
            serde_json::json!({"status":"PASS","testOnly":true,"prepared":1,"applying":1,"canExecute":false})
        );
        return;
    }
    if mode == "crash-prepared" || mode == "crash-applying" {
        let mut coordinator = Coordinator::initialize(root).unwrap();
        coordinator.begin(plan.clone()).unwrap();
        coordinator.bind_backup(&load_backup()).unwrap();
        if mode == "crash-applying" {
            drop(coordinator);
            // Fault fixture: the coordinator deliberately has no execution method.
            let mut store = Store::open(&root.join(&id)).unwrap();
            store.record_applying(&plan.before_fingerprint).unwrap();
            unsafe { libc::_exit(77) }
        }
        unsafe { libc::_exit(77) }
    }
    if mode == "verify-reboot" {
        for (name, expected) in [
            ("reboot-prepared", State::Cancelled),
            ("reboot-applying", State::RecoveryRequired),
        ] {
            let mut coordinator = Coordinator::open(&root.join(name)).unwrap();
            assert!(coordinator.begin(other.clone()).is_err());
            assert_eq!(
                coordinator.reconcile().unwrap(),
                vec![(id.clone(), expected)]
            );
            assert_eq!(
                coordinator.reconcile().unwrap(),
                vec![(id.clone(), expected)]
            );
            let backup = coordinator.open_backup(&id, &backup_path).unwrap();
            backup
                .reconstruct(&root.join(format!("{name}-restored")))
                .unwrap();
            assert_eq!(
                fs::read(root.join(format!("{name}-restored/usr/bin/jsonfilter"))).unwrap(),
                fs::read("/usr/bin/jsonfilter").unwrap()
            );
            assert!(!backup.receipt().can_execute);
            if expected == State::RecoveryRequired {
                assert!(coordinator.begin(other.clone()).is_err());
            }
        }
        println!(
            "{}",
            serde_json::json!({"status":"PASS","prepared":"cancelled","applying":"recoveryRequired","journalBoundBackup":true,"liveRestore":false,"packageMutation":false})
        );
        return;
    }
    assert_eq!(mode, "verify");
    fs::create_dir(root).unwrap();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let mut checks = vec![];
    let history = root.join("main");
    let mut coordinator = Coordinator::initialize(&history).unwrap();
    assert_eq!(child("locked", &history), Some(77));
    checks.push("separate process cannot acquire shared service root");
    assert!(Coordinator::initialize(&history).is_err());
    assert!(Coordinator::open(&root.join("absent")).is_err());
    assert!(!root.join("absent").exists());
    checks.push("existing root cannot be reset and missing root cannot be silently recreated");
    assert_eq!(coordinator.begin(plan.clone()).unwrap(), id);
    assert!(coordinator.begin(other.clone()).is_err());
    checks.push("active transaction excludes a different plan");
    let backup = load_backup();
    coordinator.bind_backup(&backup).unwrap();
    assert_eq!(
        coordinator
            .current()
            .unwrap()
            .backup
            .as_ref()
            .unwrap()
            .manifest_sha256,
        backup.receipt().manifest_sha256
    );
    assert_eq!(coordinator.current().unwrap().revision, 2);
    checks.push("verified backup digest and plan durably bound");
    assert!(coordinator.bind_backup(&backup).is_err());
    assert!(coordinator.reconcile().is_err());
    drop(backup);
    drop(coordinator);
    checks.push("duplicate binding rejected and failed coordinator requires reopen");
    let mut coordinator = Coordinator::open(&history).unwrap();
    assert!(coordinator.begin(other.clone()).is_err());
    assert_eq!(
        coordinator.reconcile().unwrap(),
        vec![(id.clone(), State::Cancelled)]
    );
    assert_eq!(
        coordinator.reconcile().unwrap(),
        vec![(id.clone(), State::Cancelled)]
    );
    checks.push("persisted preparation blocks admission until explicit idempotent cancellation");
    coordinator
        .open_backup(&id, &backup_path)
        .unwrap()
        .reconstruct(&root.join("restored"))
        .unwrap();
    assert_eq!(
        fs::read(root.join("restored/usr/bin/jsonfilter")).unwrap(),
        fs::read("/usr/bin/jsonfilter").unwrap()
    );
    checks.push("journal digests reopen and reconstruct real old package backup");
    assert!(
        coordinator
            .open_backup(&id, &root.join("missing-backup"))
            .is_err()
    );
    assert!(
        coordinator
            .open_backup(&id, Path::new("/root/package-artifact-probe/backup"))
            .is_err()
    );
    checks.push("missing or different-plan backup refused");
    let manifest = backup_path.join("manifest.json");
    let original = fs::read(&manifest).unwrap();
    fs::write(&manifest, b"corrupt").unwrap();
    let rejected = coordinator.open_backup(&id, &backup_path).is_err();
    fs::write(&manifest, original).unwrap();
    assert!(rejected);
    checks.push("bound backup manifest tampering rejected");
    assert!(coordinator.begin(plan.clone()).is_err());
    coordinator.begin(other.clone()).unwrap();
    assert!(coordinator.bind_backup(&load_backup()).is_err());
    assert!(coordinator.current().unwrap().backup.is_none());
    drop(coordinator);
    checks.push("cancelled plan cannot replay and different plan cannot adopt its backup");
    let mut coordinator = Coordinator::open(&history).unwrap();
    coordinator.reconcile().unwrap();
    drop(coordinator);

    for (name, crash, expected) in [
        ("crashed-prepared", "crash-prepared", State::Cancelled),
        (
            "crashed-applying",
            "crash-applying",
            State::RecoveryRequired,
        ),
    ] {
        let path = root.join(name);
        assert_eq!(child(crash, &path), Some(77));
        let mut coordinator = Coordinator::open(&path).unwrap();
        assert!(coordinator.begin(other.clone()).is_err());
        assert_eq!(
            coordinator.reconcile().unwrap(),
            vec![(id.clone(), expected)]
        );
        assert_eq!(
            coordinator.reconcile().unwrap(),
            vec![(id.clone(), expected)]
        );
        assert_eq!(
            coordinator
                .open_backup(&id, &backup_path)
                .unwrap()
                .receipt()
                .plan_sha256,
            plan.digest()
        );
        if expected == State::RecoveryRequired {
            assert!(coordinator.begin(other.clone()).is_err());
        }
        checks.push(name);
    }
    let corrupt = root.join("corrupt");
    let mut coordinator = Coordinator::initialize(&corrupt).unwrap();
    coordinator.begin(plan.clone()).unwrap();
    drop(coordinator);
    fs::write(corrupt.join(&id).join("001.json"), b"corrupt").unwrap();
    assert!(Coordinator::open(&corrupt).is_err());
    checks.push("corrupt history blocks the entire service root");
    let unknown = root.join("unknown");
    drop(Coordinator::initialize(&unknown).unwrap());
    fs::write(unknown.join("ignored-file"), b"x").unwrap();
    assert!(Coordinator::open(&unknown).is_err());
    checks.push("unknown root entries rejected");
    let incomplete = root.join("incomplete");
    drop(Coordinator::initialize(&incomplete).unwrap());
    fs::create_dir(incomplete.join(&id)).unwrap();
    fs::set_permissions(incomplete.join(&id), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(Coordinator::open(&incomplete).is_err());
    checks.push("crash before first record cannot erase evidence or admit work");
    let pending = root.join("pending");
    let mut coordinator = Coordinator::initialize(&pending).unwrap();
    coordinator.begin(plan.clone()).unwrap();
    drop(coordinator);
    fs::write(pending.join(&id).join(".pending"), b"partial").unwrap();
    assert!(Coordinator::open(&pending).is_err());
    checks.push("unfinished publication blocks admission");
    symlink(&history, root.join("alias")).unwrap();
    assert!(Coordinator::open(&root.join("alias")).is_err());
    let linked = root.join("linked");
    drop(Coordinator::initialize(&linked).unwrap());
    symlink(history.join(&id), linked.join(&id)).unwrap();
    assert!(Coordinator::open(&linked).is_err());
    checks.push("root and child symlinks rejected");
    assert!(Coordinator::initialize(Path::new("/tmp/coordinator-volatile-probe")).is_err());
    checks.push("volatile transaction root refused");
    let mismatch = root.join("mismatch");
    drop(Coordinator::initialize(&mismatch).unwrap());
    drop(
        Store::create(
            &mismatch.join(format!("tx-{}", other.digest())),
            plan.clone(),
        )
        .unwrap(),
    );
    assert!(Coordinator::open(&mismatch).is_err());
    checks.push("directory identity must match recorded plan");
    let changed = root.join("changed-backup");
    let mut coordinator = Coordinator::initialize(&changed).unwrap();
    coordinator.begin(plan.clone()).unwrap();
    let backup = load_backup();
    let payload = fs::read_dir(&backup_path)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|e| e == "bin"))
        .unwrap();
    let original = fs::read(&payload).unwrap();
    fs::write(&payload, b"corrupt").unwrap();
    let rejected = coordinator.bind_backup(&backup).is_err();
    fs::write(&payload, original).unwrap();
    assert!(rejected);
    assert!(coordinator.current().unwrap().backup.is_none());
    drop(backup);
    drop(coordinator);
    checks.push("binding rechecks payloads instead of trusting an earlier receipt");
    assert_eq!(
        child("crash-prepared", &root.join("reboot-prepared")),
        Some(77)
    );
    assert_eq!(
        child("crash-applying", &root.join("reboot-applying")),
        Some(77)
    );
    println!(
        "{}",
        serde_json::json!({"status":"PASS","checks":checks,"journalBoundBackup":true,"packageMutation":false,"processCrashOnly":true,"canExecute":false})
    );
}
