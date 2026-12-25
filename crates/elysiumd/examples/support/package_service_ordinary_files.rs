// Disposable guest only. The product's original session selects the new files.
use super::*;
use elysiumd::package_activation::Service as ActivationService;
use elysiumd::{
    package_file_publication::{Phase, Publication},
    package_inventory::{PackageManager, parse_database},
    package_preflight::{Action, Intent, local_preflight},
};
use std::collections::BTreeMap;
use std::fs::{File, FileTimes};
use std::os::fd::AsRawFd;
mod business {
    include!("package_service_business_health.rs");
}
pub(super) mod finalization {
    include!("package_service_file_finalization.rs");
}
pub(super) mod boot_recovery {
    include!("package_service_file_boot_recovery.rs");
}

const PACKAGE: &str = "libnl-tiny1";
const OLD_VERSION: &str = "2025.12.02~40493a65-r0";
const NEW_VERSION: &str = "2025.12.02~40493a65-r1";
const LIBRARY: &str = "libnl-tiny.so.1";
const ORIGINAL: &str = "/usr/lib/libnl-tiny.so.1";
const GET_FLAGS: libc::c_ulong = 0x80086601;
const SET_FLAGS: libc::c_ulong = 0x40086602;
const NOATIME: u32 = 0x80;
const APK_RECORDS: [(&str, &str, u64); 5] = [
    ("apk-record-installed", "lib/apk/db/installed", 1024 * 1024),
    (
        "apk-record-scripts",
        "lib/apk/db/scripts.tar.gz",
        1024 * 1024,
    ),
    ("apk-record-triggers", "lib/apk/db/triggers", 64 * 1024),
    ("apk-record-world", "etc/apk/world", 64 * 1024),
    (
        "apk-record-list",
        "lib/apk/packages/libnl-tiny1.list",
        64 * 1024,
    ),
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Ordinary,
    Bound,
    Joint,
    Active,
    ActiveJoint,
    Business,
    BusinessFailure,
    Finalize,
    FinalizeFailure,
    FinalizeInterrupted,
    BootRollback,
    BootComplete,
}

enum Consumer {
    Loader(LoaderConsumer),
    Business(business::BusinessConsumer),
}

impl Consumer {
    fn open(business: bool, fail: bool, initialize: bool) -> io::Result<Self> {
        if business {
            Ok(Self::Business(business::BusinessConsumer::open(
                fail, initialize,
            )?))
        } else {
            Ok(Self::Loader(LoaderConsumer::default()))
        }
    }
    fn checks(&self) -> Vec<Value> {
        match self {
            Self::Loader(c) => c.checks.clone(),
            Self::Business(c) => c.latest_checks(),
        }
    }
    fn business_proof(&self) -> io::Result<Value> {
        match self {
            Self::Loader(_) => Ok(Value::Null),
            Self::Business(c) => c.proof(),
        }
    }
}

impl elysiumd::package_activation::Service for Consumer {
    fn stop(&mut self) -> io::Result<()> {
        match self {
            Self::Loader(c) => c.stop(),
            Self::Business(c) => c.stop(),
        }
    }
    fn prepare_switch(&mut self, active: &str, candidate: &str) -> io::Result<()> {
        match self {
            Self::Loader(c) => c.prepare_switch(active, candidate),
            Self::Business(c) => c.prepare_switch(active, candidate),
        }
    }
    fn start(&mut self, release: &str) -> io::Result<()> {
        match self {
            Self::Loader(c) => c.start(release),
            Self::Business(c) => c.start(release),
        }
    }
    fn check_health(&mut self, release: &str) -> io::Result<()> {
        match self {
            Self::Loader(c) => c.check_health(release),
            Self::Business(c) => c.check_health(release),
        }
    }
    fn sync_switch(&mut self, candidate: &str) -> io::Result<()> {
        match self {
            Self::Loader(c) => c.sync_switch(candidate),
            Self::Business(c) => c.sync_switch(candidate),
        }
    }
}

// A bounded, transient dynamic-loader consumer. It has no persistent writers.
// This checks native library resolution. Application business health and other
// affected services still require their corresponding adapters.
#[derive(Default)]
struct LoaderConsumer {
    checks: Vec<Value>,
    started: Option<String>,
}

impl elysiumd::package_activation::Service for LoaderConsumer {
    fn stop(&mut self) -> io::Result<()> {
        self.started = None;
        Ok(())
    }
    fn start(&mut self, release: &str) -> io::Result<()> {
        let output = elysiumd::package_command::capture(
            std::process::Command::new("/lib/ld-musl-x86_64.so.1").args(["--list", "/sbin/netifd"]),
            8192,
            std::time::Duration::from_secs(5),
            false,
        )
        .map_err(io::Error::other)?;
        let text = String::from_utf8(output.stdout).map_err(io::Error::other)?;
        if !output.status.success() || !text.contains(LIBRARY) {
            return Err(io::Error::other(
                "native consumer could not resolve the library",
            ));
        }
        let native_held = NativeApkLock::acquire()
            .err()
            .is_some_and(|e| e.kind() == io::ErrorKind::WouldBlock);
        let coordinator_held = Coordinator::open(&path("journal"))
            .err()
            .is_some_and(|e| e.kind() == io::ErrorKind::WouldBlock);
        let candidate_unmounted = !fs::read_to_string("/proc/self/mountinfo")?
            .contains(paths()[6].to_string_lossy().as_ref());
        self.checks.push(json!({"release":release,"loader":text,"file":observe(Path::new(ORIGINAL))?,
            "nativeLockHeld":native_held,"coordinatorLockHeld":coordinator_held,"candidateUnmounted":candidate_unmounted}));
        self.started = Some(release.into());
        Ok(())
    }
    fn check_health(&mut self, release: &str) -> io::Result<()> {
        assert_eq!(self.started.as_deref(), Some(release));
        assert_eq!(
            self.checks.last().unwrap()["file"],
            serde_json::to_value(observe(Path::new(ORIGINAL))?)?
        );
        Ok(())
    }
}

fn restore_selected(
    coordinator: &mut Coordinator,
    id: &str,
    target: &Path,
    journal: &Path,
    active: bool,
    business: bool,
) -> io::Result<elysiumd::package_file_publication::Report> {
    if active {
        coordinator.restore_active_file_publication(
            id,
            journal,
            &mut Consumer::open(business, false, false)?,
        )
    } else {
        coordinator.restore_private_file_publication(id, target, journal)
    }
}

fn raw_flags(file: &File) -> io::Result<u32> {
    let mut flags = 0u32;
    if unsafe { libc::ioctl(file.as_raw_fd(), GET_FLAGS as _, &mut flags) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(flags)
}

#[derive(Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct FileObservation {
    inode: u64,
    mode: u32,
    mtime: i64,
    mtime_nsec: i64,
    sha256: String,
    inode_flags: u32,
}

fn observe(path: &Path) -> io::Result<FileObservation> {
    observe_bounded(path, 64 * 1024)
}

fn observe_bounded(path: &Path, limit: u64) -> io::Result<FileObservation> {
    let metadata = fs::symlink_metadata(path)?;
    assert!(metadata.is_file() && metadata.uid() == 0 && metadata.gid() == 0);
    assert_eq!(metadata.nlink(), 1);
    assert!(metadata.len() <= limit);
    Ok(FileObservation {
        inode: metadata.ino(),
        mode: metadata.mode() & 0o7777,
        mtime: metadata.mtime(),
        mtime_nsec: metadata.mtime_nsec(),
        sha256: format!("{:x}", Sha256::digest(fs::read(path)?)),
        inode_flags: raw_flags(&File::open(path)?)? & NOATIME,
    })
}

fn private_original(target: &Path, journal: &Path) -> io::Result<FileObservation> {
    for directory in [target, journal] {
        fs::DirBuilder::new().mode(0o700).create(directory)?;
    }
    let dest = target.join(LIBRARY);
    copy_record(Path::new(ORIGINAL), &dest)?;
    File::open(target)?.sync_all()?;
    observe(&dest)
}

fn copy_record(source: &Path, dest: &Path) -> io::Result<()> {
    let metadata = fs::metadata(source)?;
    fs::copy(source, dest)?;
    let file = File::options().write(true).open(dest)?;
    file.set_times(FileTimes::new().set_modified(metadata.modified()?))?;
    let old_flags = raw_flags(&File::open(source)?)?;
    let new_flags = raw_flags(&file)?;
    let copied = (new_flags & !NOATIME) | (old_flags & NOATIME);
    if new_flags != copied && unsafe { libc::ioctl(file.as_raw_fd(), SET_FLAGS as _, &copied) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    file.sync_all()
}

fn observe_accounting(target: &Path) -> io::Result<Value> {
    observe_accounting_at(target, false)
}

fn observe_accounting_at(target: &Path, native: bool) -> io::Result<Value> {
    let mut files = BTreeMap::new();
    let mut state = BTreeMap::new();
    for (leaf, path, limit) in APK_RECORDS {
        let image = observe_bounded(&target.join(if native { path } else { leaf }), limit)?;
        if leaf != "apk-record-list" {
            state.insert(path, image.sha256.clone());
        }
        files.insert(leaf, image);
    }
    let installed = fs::read_to_string(target.join(if native {
        "lib/apk/db/installed"
    } else {
        "apk-record-installed"
    }))?;
    let packages = parse_database(PackageManager::Apk, &installed).map_err(io::Error::other)?;
    let package = packages
        .iter()
        .find(|p| p.name == PACKAGE)
        .ok_or_else(|| io::Error::other("private package record missing"))?;
    Ok(
        json!({"files":files,"stateSha256":format!("{:x}",Sha256::digest(serde_json::to_vec(&state)?)),"version":package.version}),
    )
}

fn check_accounting_drift(
    coordinator: &mut Coordinator,
    id: &str,
    target: &Path,
    journal: &Path,
    active: bool,
    business: bool,
) -> io::Result<()> {
    // The guard in recover() restricts this change to the disposable guest.
    let world = Path::new("/etc/apk/world");
    let before = fs::read(world)?;
    let time = fs::metadata(world)?.modified()?;
    let mut changed = before.clone();
    if !changed.ends_with(b"\n") {
        changed.push(b'\n');
    }
    changed.extend_from_slice(b"elysium-ordinary-accounting-probe\n");
    fs::write(world, changed)?;
    let refused = restore_selected(coordinator, id, target, journal, active, business);
    fs::write(world, &before)?;
    let file = File::options().write(true).open(world)?;
    file.set_times(FileTimes::new().set_modified(time))?;
    file.sync_all()?;
    let error = refused.expect_err("changed APK world must stop file recovery");
    assert!(
        error
            .to_string()
            .contains("APK accounting differs from file publication"),
        "{error}"
    );
    Ok(())
}

fn finish_business_failure(
    id: &str,
    journal: &Path,
    before: &FileObservation,
    accounting: &Value,
    native_before: &str,
    consumer: &mut Consumer,
) -> io::Result<()> {
    assert_eq!(
        serde_json::to_value(observe(Path::new(ORIGINAL))?)?,
        serde_json::to_value(before)?
    );
    assert_eq!(observe_accounting_at(Path::new("/"), true)?, *accounting);
    assert_eq!(native()?, native_before);
    consumer.stop()?;
    let mut coordinator = Coordinator::open(&path("journal"))?;
    assert_eq!(coordinator.inspect()?, vec![(id.into(), State::Applying)]);
    assert_eq!(
        coordinator.reconcile_kernel_workloads()?,
        vec![(id.into(), State::RecoveryRequired)]
    );
    let restored = coordinator.restore_active_file_publication(id, journal, consumer)?;
    assert_eq!(restored.phase, Phase::Restored);
    consumer.stop()?;
    let business = consumer.business_proof()?;
    assert_eq!(business["originalCounter"], "41\n");
    assert_eq!(business["candidateCounter"], "42\n");
    assert_eq!(business["synced"], false);
    assert_eq!(observe_accounting_at(Path::new("/"), true)?, *accounting);
    let proof = json!({"status":"PASS","planId":id,"business":business,
        "restoredFile":observe(Path::new(ORIGINAL))?,"before":before,
        "restoredPublication":restored,"accountingBefore":accounting,
        "accountingRestored":observe_accounting_at(Path::new("/"), true)?,
        "nativeUnchanged":native()?==native_before,"packageState":"recoveryRequired"});
    save("ordinary-business-failure.json", &proof)
}

pub(super) fn run(mode: Mode) -> io::Result<()> {
    guard()?;
    let native_before = native()?;
    let installed_before = observe(Path::new(ORIGINAL))?;
    let intent = Intent {
        action: Action::Upgrade,
        package: PACKAGE.into(),
    };
    let preview = local_preflight(Intent {
        action: intent.action,
        package: intent.package.clone(),
    });
    save("ordinary-preflight.json", &serde_json::to_value(&preview)?)?;
    let plan = Plan::from_preflight(&preview).map_err(io::Error::other)?;
    let [change] = plan.changes.as_slice() else {
        return Err(io::Error::other("expected a single package change"));
    };
    assert_eq!(change.package, PACKAGE);
    assert_eq!(change.from_version.as_deref(), Some(OLD_VERSION));
    assert_eq!(change.to_version.as_deref(), Some(NEW_VERSION));
    let id = format!("tx-{}", plan.digest());
    let directories = paths();
    drop(Coordinator::initialize(&directories[0])?);
    drop(Registry::initialize(&directories[1], &directories[2])?);
    drop(Registry::initialize_candidate(
        &directories[4],
        &directories[5],
    )?);
    for directory in [&directories[3], &directories[6]] {
        fs::DirBuilder::new().mode(0o700).create(directory)?;
    }
    let mut service = Service::initialize(
        &path("config"),
        Layout {
            journal: &directories[0],
            workspaces: workspaces(&directories),
        },
        Sizes {
            recovery_bytes: 192 * 1024 * 1024,
            candidate_bytes: 128 * 1024 * 1024,
        },
    )?;
    let mut session = service.prepare_reviewed(intent, &id)?;
    let prepared = session.prepare_frozen_update(
        Path::new("/root/package-artifact-cache"),
        &path("artifacts"),
    )?;
    save("ordinary-prepared.json", &serde_json::to_value(&prepared)?)?;
    provision()?;
    let source = Path::new("/tmp/package-review/elysiumd");
    let runtime = File::open(source)?;
    let digest = format!("{:x}", Sha256::digest(fs::read(source)?));
    let rollback_target = path("ordinary-rollback-files");
    let rollback_journal = path("ordinary-rollback-log");
    let business = matches!(
        mode,
        Mode::Business
            | Mode::BusinessFailure
            | Mode::Finalize
            | Mode::FinalizeFailure
            | Mode::FinalizeInterrupted
            | Mode::BootRollback
            | Mode::BootComplete
    );
    let active = matches!(mode, Mode::Active | Mode::ActiveJoint) || business;
    let rollback_before = if active {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&rollback_journal)?;
        observe(Path::new(ORIGINAL))?
    } else {
        private_original(&rollback_target, &rollback_journal)?
    };
    if mode != Mode::Ordinary {
        let joint = matches!(mode, Mode::Joint | Mode::ActiveJoint) || business;
        let accounting_before = if active && joint {
            observe_accounting_at(Path::new("/"), true)?
        } else if joint {
            for (leaf, name, limit) in APK_RECORDS {
                let path = Path::new("/").join(name);
                observe_bounded(&path, limit)?;
                copy_record(&path, &rollback_target.join(leaf))?;
            }
            File::open(&rollback_target)?.sync_all()?;
            observe_accounting(&rollback_target)?
        } else {
            Value::Null
        };
        let mut consumer = Consumer::open(
            business,
            matches!(mode, Mode::BusinessFailure | Mode::FinalizeFailure),
            business,
        )?;
        if business {
            use elysiumd::package_activation::Service;
            consumer.start("original")?;
            consumer.check_health("original")?;
        }
        if matches!(mode, Mode::BootRollback | Mode::BootComplete) {
            let proof = boot_recovery::seed(
                session,
                &runtime,
                &digest,
                mode == Mode::BootRollback,
                json!({"planId":id,"before":rollback_before,"accountingBefore":accounting_before}),
                &mut consumer,
            )?;
            drop(service);
            return boot_recovery::save_seed(proof);
        }
        if matches!(
            mode,
            Mode::Finalize | Mode::FinalizeFailure | Mode::FinalizeInterrupted
        ) {
            let proof = finalization::seed(
                session,
                &runtime,
                &digest,
                mode,
                json!({"planId":id,"before":rollback_before,"accountingBefore":accounting_before}),
                &mut consumer,
            )?;
            drop(service);
            return finalization::save_seed(proof);
        }
        let attempted = if active && joint {
            session.publish_bound_active_joint_upgrade(
                &runtime,
                &digest,
                &rollback_journal,
                &mut consumer,
            )
        } else if active {
            session.publish_bound_active_ordinary_upgrade(
                &runtime,
                &digest,
                &rollback_journal,
                &mut consumer,
            )
        } else if joint {
            session.publish_bound_private_joint_upgrade(
                &runtime,
                &digest,
                &rollback_target,
                &rollback_journal,
            )
        } else {
            session.publish_bound_private_ordinary_upgrade(
                &runtime,
                &digest,
                &rollback_target,
                &rollback_journal,
            )
        };
        if mode == Mode::BusinessFailure {
            let error = attempted
                .err()
                .expect("candidate business health must fail");
            assert!(error.to_string().contains("business HTTP health failed"));
            drop(service);
            return finish_business_failure(
                &id,
                &rollback_journal,
                &rollback_before,
                &accounting_before,
                &native_before,
                &mut consumer,
            );
        }
        let (completed, report) = attempted?;
        assert_eq!(report.phase, Phase::Applied);
        let applied = observe(&if active {
            PathBuf::from(ORIGINAL)
        } else {
            rollback_target.join(LIBRARY)
        })?;
        assert_ne!(rollback_before.sha256, applied.sha256);
        assert_ne!(rollback_before.inode, applied.inode);
        let accounting_after = if joint {
            let after = if active {
                observe_accounting_at(Path::new("/"), true)?
            } else {
                observe_accounting(&rollback_target)?
            };
            let binding = report
                .release
                .as_ref()
                .unwrap()
                .accounting
                .as_ref()
                .unwrap();
            assert_eq!(
                report.scope,
                if active {
                    "activePayloadAndApkPublication"
                } else {
                    "privatePayloadAndApkPublication"
                }
            );
            assert_eq!(report.files, 6);
            assert_eq!(accounting_before["version"], OLD_VERSION);
            assert_eq!(after["version"], NEW_VERSION);
            assert_eq!(
                accounting_before["stateSha256"],
                binding.original_state_sha256
            );
            assert_eq!(after["stateSha256"], binding.candidate_state_sha256);
            assert_eq!(
                after["files"]["apk-record-list"]["sha256"],
                binding.candidate_list_sha256
            );
            after
        } else {
            Value::Null
        };
        drop(service);
        detached()?;
        if !(active && joint) {
            assert_eq!(native_before, native()?);
        }
        if !active {
            assert_eq!(installed_before, observe(Path::new(ORIGINAL))?);
        }
        if business {
            use elysiumd::package_activation::Service;
            consumer.stop()?;
        }
        let proof = json!({"pid":std::process::id(),"planId":id,"parent":completed.report,
            "publication":report,"before":rollback_before,"applied":applied,"nativeSha256":native_before,
            "accountingBefore":accounting_before,"accountingApplied":accounting_after,
            "activeSystemTarget":active,"consumerChecks":consumer.checks(),"business":consumer.business_proof()?,
            "bootId":fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim()});
        return save("ordinary-bound-applied.json", &proof);
    }
    let commit_target = path("ordinary-confirm-files");
    let commit_journal = path("ordinary-confirm-log");
    let commit_before = private_original(&commit_target, &commit_journal)?;
    let (completed, files) = session.with_ordinary_file_upgrade(&runtime, &digest, |release| {
        assert_eq!(Coordinator::open(&directories[0]).err().unwrap().kind(), io::ErrorKind::WouldBlock);
        assert_eq!(NativeApkLock::acquire().err().unwrap().kind(), io::ErrorKind::WouldBlock);
        assert_eq!(native_before, native()?);
        let mut rollback = release.prepare_private(&rollback_target, &rollback_journal)?;
        let mut commit = release.prepare_private(&commit_target, &commit_journal)?;
        let manifest = rollback.manifest_sha256().to_owned();
        save("ordinary-file-binding.json", &json!({"planId":id,"manifestSha256":manifest,"source":release.report()}))?;
        rollback.apply()?;
        commit.apply()?;
        let applied = observe(&rollback_target.join(LIBRARY))?;
        assert_ne!(applied.sha256, rollback_before.sha256);
        assert_ne!(applied.inode, rollback_before.inode);
        drop(rollback);
        let mut rollback = Publication::open(&rollback_target, &rollback_journal, &plan, &manifest)?;
        assert_eq!(rollback.report()?.phase, Phase::Applied);
        assert!(rollback.confirm().is_err());
        rollback.restore()?;
        assert_eq!(rollback.report()?.phase, Phase::Restored);
        let restored = observe(&rollback_target.join(LIBRARY))?;
        assert_eq!(restored, rollback_before);
        commit.confirm()?;
        assert_eq!(commit.report()?.phase, Phase::Committed);
        assert!(commit.restore().is_err());
        let confirmed = observe(&commit_target.join(LIBRARY))?;
        assert_ne!(confirmed.inode, commit_before.inode);
        assert_eq!(confirmed.sha256, applied.sha256);
        assert_eq!(fs::read_dir(&rollback_target)?.count(), 1);
        assert_eq!(fs::read_dir(&commit_target)?.count(), 1);
        Ok(json!({"before":rollback_before,"applied":applied,"restored":restored,"confirmed":confirmed,
            "rollbackJournal":rollback.report()?,"confirmJournal":commit.report()?,"source":release.report()}))
    })?;
    save("ordinary-file-outcome.json", &files)?;
    detached()?;
    assert!(fs::read_dir(&directories[3])?.next().is_none());
    assert!(fs::read_dir(&directories[6])?.next().is_none());
    drop(service);
    let reopened = Service::open(&path("config"))?;
    assert_eq!(reopened.inspect()?, vec![(id.clone(), State::Applying)]);
    drop(reopened);
    assert_eq!(native_before, native()?);
    assert_eq!(installed_before, observe(Path::new(ORIGINAL))?);
    let output = completed.output.map_err(io::Error::other)?;
    let supervisor: Value = serde_json::from_slice(&output.stdout)?;
    let worker: Value = serde_json::from_str(supervisor["workerStdout"].as_str().unwrap())?;
    let result = json!({"status":"PASS","plan":plan,"planId":id,"parent":completed.report,
        "worker":worker,"files":files,"nativeUnchanged":true,"privateTerminalOnly":true});
    save("ordinary-proof.json", &result)?;
    println!("{result}");
    Ok(())
}

pub(super) fn recover() -> io::Result<()> {
    guard()?;
    let seed: Value = serde_json::from_slice(&fs::read(path("ordinary-bound-applied.json"))?)?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let new_kernel = seed["bootId"] != boot.trim();
    let active = seed["activeSystemTarget"] == true;
    let business = seed["business"].is_object();
    assert!(
        !active || !new_kernel,
        "active startup ordering requires its separate integration"
    );
    if new_kernel {
        provision()?;
    } else {
        assert_ne!(seed["pid"], std::process::id());
    }
    let mut coordinator = Coordinator::open(&path("journal"))?;
    let histories = coordinator.inspect()?;
    let [(id, State::Applying)] = histories.as_slice() else {
        return Err(io::Error::other(
            "expected the original Applying transaction",
        ));
    };
    assert_eq!(seed["planId"], *id);
    let target = if active {
        PathBuf::from("/usr/lib")
    } else {
        path("ordinary-rollback-files")
    };
    let journal = path("ordinary-rollback-log");
    assert!(restore_selected(&mut coordinator, id, &target, &journal, active, business).is_err());
    assert_eq!(
        serde_json::to_value(observe(&target.join(LIBRARY))?)?,
        seed["applied"]
    );
    assert_eq!(
        coordinator.reconcile_kernel_workloads()?,
        vec![(id.clone(), State::RecoveryRequired)]
    );
    assert!(
        restore_selected(
            &mut coordinator,
            id,
            &target,
            &path("missing-file-journal"),
            active,
            business
        )
        .is_err()
    );
    check_accounting_drift(&mut coordinator, id, &target, &journal, active, business)?;
    assert_eq!(
        serde_json::to_value(observe(&target.join(LIBRARY))?)?,
        seed["applied"]
    );
    let joint = seed["publication"]["scope"] == "privatePayloadAndApkPublication"
        || seed["publication"]["scope"] == "activePayloadAndApkPublication";
    if joint {
        let accounting = if active {
            observe_accounting_at(Path::new("/"), true)?
        } else {
            observe_accounting(&target)?
        };
        assert_eq!(accounting, seed["accountingApplied"]);
    }
    let restored = restore_selected(&mut coordinator, id, &target, &journal, active, business)?;
    let repeated = restore_selected(&mut coordinator, id, &target, &journal, active, business)?;
    assert_eq!(restored.phase, Phase::Restored);
    assert_eq!(repeated.phase, Phase::Restored);
    assert_eq!(restored.manifest_sha256, repeated.manifest_sha256);
    assert_eq!(
        seed["publication"]["manifestSha256"],
        restored.manifest_sha256
    );
    let body = serde_json::to_value(observe(&target.join(LIBRARY))?)?;
    assert_eq!(body, seed["before"]);
    let accounting_restored = if joint {
        let accounting = if active {
            observe_accounting_at(Path::new("/"), true)?
        } else {
            observe_accounting(&target)?
        };
        assert_eq!(accounting, seed["accountingBefore"]);
        accounting
    } else {
        Value::Null
    };
    assert_eq!(seed["nativeSha256"], native()?);
    assert_eq!(
        coordinator.inspect()?,
        vec![(id.clone(), State::RecoveryRequired)]
    );
    let mut consumer = Consumer::open(business, false, false)?;
    if active {
        use elysiumd::package_activation::Service;
        consumer.start("original")?;
        consumer.check_health("original")?;
        consumer.stop()?;
    }
    let proof = json!({"status":"PASS","pid":std::process::id(),"planId":id,"seed":seed,
        "restoredFile":body,"restoredPublication":restored,"repeatPublication":repeated,"accountingRestored":accounting_restored,
        "packageState":"recoveryRequired","nativeUnchanged":true,"apkAccountingDriftRejected":true,
        "bootId":boot.trim(),"newKernel":new_kernel,"activeSystemTarget":active,"restoredConsumerChecks":consumer.checks(),"business":consumer.business_proof()?});
    save("ordinary-bound-proof.json", &proof)
}
