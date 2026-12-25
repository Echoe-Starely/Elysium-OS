//! Fixed runtime/configuration tree reconstruction; no arbitrary copy commands,
//! execution grant, live-root snapshot or active-system restore.
use crate::{
    package_backup::{Backup, TreeSnapshot},
    package_candidate_tree::{runtime_destination, runtime_paths, verify_runtime_paths},
    package_transaction::Plan,
    package_transaction_store::{directory, directory_at},
};
use serde::Serialize;
use std::{
    fs::{self, File},
    os::{fd::AsRawFd, unix::fs::PermissionsExt},
    path::Path,
};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub manifest_sha256: String,
    pub entries: usize,
    pub content_bytes: u64,
    pub source_reverified: bool,
    pub can_execute: bool,
}
fn fresh(path: &Path) -> Result<(), &'static str> {
    if !path.is_absolute() || path == Path::new("/") || path.file_name().is_none() {
        return Err("unsafeRuntimeDestination");
    }
    directory(path.parent().ok_or("unsafeRuntimeDestination")?, false)
        .map_err(|_| "unsafeRuntimeDestination")?;
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err("runtimeDestinationExists"),
    }
}
fn empty_root(path: &Path) -> Result<File, &'static str> {
    if path == Path::new("/") {
        return Err("unsafeRuntimeDestination");
    }
    let root = directory(path, false).map_err(|_| "unsafeRuntimeDestination")?;
    if fs::read_dir(format!("/proc/self/fd/{}", root.as_raw_fd()))
        .map_err(|_| "unsafeRuntimeDestination")?
        .next()
        .is_some()
    {
        return Err("runtimeDestinationExists");
    }
    Ok(root)
}
fn skeleton(root: &File) -> Result<(), &'static str> {
    for name in ["proc", "sys", "dev", "root"] {
        let file = directory_at(root, name, true).map_err(|_| "runtimeSkeletonFailed")?;
        file.set_permissions(fs::Permissions::from_mode(0o755))
            .map_err(|_| "runtimeSkeletonFailed")?;
        file.sync_all().map_err(|_| "runtimeSkeletonFailed")?;
    }
    let tmp = directory_at(root, "tmp", true).map_err(|_| "runtimeSkeletonFailed")?;
    for name in ["run", "lock"] {
        let file = directory_at(&tmp, name, true).map_err(|_| "runtimeSkeletonFailed")?;
        file.set_permissions(fs::Permissions::from_mode(0o755))
            .map_err(|_| "runtimeSkeletonFailed")?;
        file.sync_all().map_err(|_| "runtimeSkeletonFailed")?;
    }
    tmp.set_permissions(fs::Permissions::from_mode(0o755))
        .map_err(|_| "runtimeSkeletonFailed")?;
    tmp.sync_all().map_err(|_| "runtimeSkeletonFailed")?;
    if unsafe { libc::symlinkat(c"tmp".as_ptr(), root.as_raw_fd(), c"var".as_ptr()) } != 0 {
        return Err("runtimeSkeletonFailed");
    }
    root.sync_all().map_err(|_| "runtimeSkeletonFailed")
}
fn reverify(
    source: &File,
    plan: &Plan,
    selected: &std::collections::BTreeSet<String>,
    expected: &str,
) -> Result<(), &'static str> {
    if !verify_runtime_paths(source, selected)? {
        return Err("runtimeSourceChanged");
    }
    let matches =
        TreeSnapshot::capture_borrowed(source, plan.digest(), selected)?.digest() == expected;
    if !verify_runtime_paths(source, selected)? || !matches {
        return Err("runtimeSourceChanged");
    }
    Ok(())
}
pub(super) fn build(
    source: &File,
    plan: &Plan,
    snapshot: &Path,
    destination: &Path,
) -> Result<Report, &'static str> {
    crate::package_candidate_entry::validate_plan(plan).map_err(|_| "unsupportedRuntimePlan")?;
    if snapshot == destination {
        return Err("unsafeRuntimeDestination");
    }
    fresh(snapshot)?;
    let target = empty_root(destination)?;
    runtime_destination(source, snapshot)?;
    runtime_destination(source, destination)?;
    let selected = runtime_paths(source)?;
    let backup =
        Backup::capture_selected(source, snapshot, Some(&target), plan.digest(), &selected)?;
    let receipt = backup.verified_receipt()?;
    if !verify_runtime_paths(source, &selected)? {
        return Err("candidateTreeChanged");
    }
    backup.reconstruct_empty(&target)?;
    // A restored byte copy cannot hide a source mutation or a newly added path.
    reverify(source, plan, &selected, &receipt.manifest_sha256)?;
    skeleton(&target)?;
    Ok(Report {
        scope: "fixedCandidateRuntimeTreeOnly",
        plan_sha256: plan.digest(),
        manifest_sha256: receipt.manifest_sha256,
        entries: receipt.entries,
        content_bytes: receipt.content_bytes,
        source_reverified: true,
        can_execute: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        package_preflight::Action,
        package_transaction::{ChangeAction, PlannedChange},
    };
    use std::{
        os::unix::fs::{MetadataExt, symlink},
        time::{SystemTime, UNIX_EPOCH},
    };
    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            let base = std::env::var_os("ELYSIUM_BACKUP_TEST_ROOT")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let path = base.join(format!(
                "candidate-build-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            fs::create_dir(path.join("source")).unwrap();
            fs::create_dir(path.join("candidate")).unwrap();
            fs::set_permissions(path.join("candidate"), fs::Permissions::from_mode(0o700)).unwrap();
            for name in ["bin", "sbin", "lib", "usr", "etc", "tmp", "dev"] {
                fs::create_dir(path.join("source").join(name)).unwrap();
            }
            symlink("lib", path.join("source/lib64")).unwrap();
            fs::write(path.join("source/bin/tool"), b"fixed runtime").unwrap();
            fs::set_permissions(
                path.join("source/bin/tool"),
                fs::Permissions::from_mode(0o751),
            )
            .unwrap();
            fs::hard_link(path.join("source/bin/tool"), path.join("source/usr/alias")).unwrap();
            fs::write(path.join("source/etc/config"), b"fixed config").unwrap();
            fs::write(path.join("source/tmp/live"), b"excluded").unwrap();
            Self(path)
        }
        fn build(&self) -> Result<Report, &'static str> {
            build(
                &File::open(self.0.join("source")).unwrap(),
                &plan(),
                &self.0.join("snapshot"),
                &self.0.join("candidate"),
            )
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn plan() -> Plan {
        Plan {
            action: Action::Install,
            package: "mwan3".into(),
            before_fingerprint: "a".repeat(64),
            changes: vec![PlannedChange {
                action: ChangeAction::Install,
                package: "mwan3".into(),
                from_version: None,
                to_version: Some("2.12.0-r3".into()),
            }],
        }
    }
    #[test]
    fn reconstructs_fixed_trees_links_modes_and_empty_runtime_without_replay() {
        let f = Fixture::new();
        let report = f.build().unwrap();
        let root = f.0.join("candidate");
        assert_eq!(report.scope, "fixedCandidateRuntimeTreeOnly");
        assert!(report.source_reverified && !report.can_execute);
        assert_eq!(report.plan_sha256, plan().digest());
        assert_eq!(fs::read(root.join("etc/config")).unwrap(), b"fixed config");
        assert_eq!(
            fs::metadata(root.join("bin/tool")).unwrap().mode() & 0o7777,
            0o751
        );
        assert_eq!(
            fs::metadata(root.join("bin/tool")).unwrap().ino(),
            fs::metadata(root.join("usr/alias")).unwrap().ino()
        );
        assert_eq!(fs::read_link(root.join("lib64")).unwrap(), Path::new("lib"));
        assert_eq!(fs::read_link(root.join("var")).unwrap(), Path::new("tmp"));
        assert!(!root.join("tmp/live").exists());
        for name in ["dev", "proc", "sys", "tmp/run", "tmp/lock"] {
            assert_eq!(fs::read_dir(root.join(name)).unwrap().count(), 0);
        }
        assert!(f.build().is_err());
        assert_eq!(fs::read(root.join("etc/config")).unwrap(), b"fixed config");
    }

    #[test]
    fn held_restore_target_budget_allows_tiny_readonly_source_and_rejects_small_destination() {
        use std::ffi::CString;
        use std::os::unix::fs::MetadataExt;
        const MARKER: &str = "ELYSIUM_BUILD_RESTORE_VOLUME_TEST";
        if std::env::var(MARKER).as_deref() != Ok("child") {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "package_artifacts::build::tests::held_restore_target_budget_allows_tiny_readonly_source_and_rejects_small_destination",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(MARKER, "child")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert_eq!(stdout.matches("actual_restore_budget_proof=").count(), 1);
            let proof = stdout
                .split_once("actual_restore_budget_proof=")
                .unwrap()
                .1
                .lines()
                .next()
                .unwrap();
            println!("actual_restore_budget_proof={proof}");
            return;
        }
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNS) }, 0);
        assert_eq!(
            unsafe {
                libc::mount(
                    std::ptr::null(),
                    c"/".as_ptr(),
                    std::ptr::null(),
                    libc::MS_REC | libc::MS_PRIVATE,
                    std::ptr::null(),
                )
            },
            0
        );
        struct Mount(CString);
        impl Drop for Mount {
            fn drop(&mut self) {
                assert_eq!(unsafe { libc::umount2(self.0.as_ptr(), 0) }, 0);
            }
        }
        fn tiny(path: &Path) -> Mount {
            let target = CString::new(path.to_str().unwrap()).unwrap();
            assert_eq!(
                unsafe {
                    libc::mount(
                        c"tmpfs".as_ptr(),
                        target.as_ptr(),
                        c"tmpfs".as_ptr(),
                        libc::MS_NOSUID | libc::MS_NODEV,
                        c"size=1048576,nr_inodes=1024,mode=0700".as_ptr().cast(),
                    )
                },
                0
            );
            Mount(target)
        }
        let f = Fixture::new();
        let source_path = f.0.join("tiny-source");
        fs::create_dir(&source_path).unwrap();
        let mounted_source = tiny(&source_path);
        for name in ["bin", "sbin", "lib", "usr", "etc"] {
            fs::create_dir(source_path.join(name)).unwrap();
        }
        std::os::unix::fs::symlink("lib", source_path.join("lib64")).unwrap();
        fs::write(source_path.join("bin/tool"), b"small readonly source").unwrap();
        fs::hard_link(source_path.join("bin/tool"), source_path.join("usr/alias")).unwrap();
        fs::write(source_path.join("etc/config"), b"keep source unchanged").unwrap();
        let source = File::open(&source_path).unwrap();
        let selected = runtime_paths(&source).unwrap();
        let snapshot = f.0.join("snapshot");
        let original =
            Backup::observe_candidates(&source, plan().digest(), selected.clone()).unwrap();
        let old =
            Backup::assess_candidates(&source, &f.0, plan().digest(), selected.clone()).unwrap();
        assert!(!old.known_budget_fits);
        assert!(old.available_restore_bytes <= 1048576);
        assert!(old.available_restore_bytes < old.required_restore_volume_bytes);
        assert_eq!(
            Backup::capture(&source, &snapshot, plan().digest(), selected.clone()).err(),
            Some("insufficientCandidateBackupBudget")
        );
        assert!(!snapshot.exists());
        let target_path = f.0.join("candidate");
        let target = File::open(&target_path).unwrap();
        assert_ne!(
            source.metadata().unwrap().dev(),
            target.metadata().unwrap().dev()
        );
        let actual = Backup::assess_candidates_for_restore(
            &source,
            &f.0,
            &target,
            plan().digest(),
            selected.clone(),
        )
        .unwrap();
        assert!(actual.known_budget_fits && actual.same_filesystem && !actual.can_execute);
        assert_eq!(actual.free_floor_bytes, 16 * 1024 * 1024);
        assert_eq!(actual.inode_reserve, 128);
        drop(target);
        assert_eq!(
            unsafe {
                libc::mount(
                    std::ptr::null(),
                    mounted_source.0.as_ptr(),
                    std::ptr::null(),
                    libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
                    std::ptr::null(),
                )
            },
            0
        );
        let mut readonly = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        assert_eq!(
            unsafe { libc::fstatvfs(source.as_raw_fd(), readonly.as_mut_ptr()) },
            0
        );
        assert_ne!(
            unsafe { readonly.assume_init() }.f_flag & libc::ST_RDONLY,
            0
        );
        let result = build(&source, &plan(), &snapshot, &target_path).unwrap();
        assert!(result.source_reverified && !result.can_execute);
        assert_eq!(
            fs::read(target_path.join("bin/tool")).unwrap(),
            b"small readonly source"
        );
        assert_eq!(
            fs::read(target_path.join("etc/config")).unwrap(),
            b"keep source unchanged"
        );
        assert_eq!(
            fs::metadata(target_path.join("bin/tool")).unwrap().ino(),
            fs::metadata(target_path.join("usr/alias")).unwrap().ino()
        );
        assert_eq!(
            Backup::observe_candidates(&source, plan().digest(), selected.clone()).unwrap(),
            original
        );
        let invalid_destination = f.0.join("invalid-target-snapshot");
        let regular_target = File::open(source_path.join("bin/tool")).unwrap();
        assert_eq!(
            Backup::capture_for_restore(
                &source,
                &invalid_destination,
                &regular_target,
                plan().digest(),
                selected,
            )
            .err(),
            Some("unsafeRestoreDirectory")
        );
        assert!(!invalid_destination.exists());
        drop(regular_target);
        let low_target_path = f.0.join("low-target");
        fs::create_dir(&low_target_path).unwrap();
        let low_target = tiny(&low_target_path);
        let refused_snapshot = f.0.join("low-target-snapshot");
        assert_eq!(
            build(&source, &plan(), &refused_snapshot, &low_target_path).err(),
            Some("insufficientCandidateBackupBudget")
        );
        assert!(!refused_snapshot.exists());
        assert!(fs::read_dir(&low_target_path).unwrap().next().is_none());
        println!(
            "actual_restore_budget_proof={}",
            serde_json::json!({"status":"PASS","scope":"heldActualRestoreVolumeOnly","sourceBytes":old.available_restore_bytes,"sourceInodes":old.available_restore_inodes,"actualTargetBytes":actual.available_restore_bytes,"actualTargetRequiredBytes":actual.required_restore_volume_bytes,"sourceDevice":source.metadata().unwrap().dev(),"actualTargetDevice":fs::metadata(&target_path).unwrap().dev(),"sourceReadonly":true,"oldSourceBudgetRefused":true,"actualTargetReconstructed":true,"sourceUnchanged":true,"lowActualTargetRefused":true,"nonDirectoryTargetRefused":true,"freeFloorBytes":actual.free_floor_bytes,"inodeReserve":actual.inode_reserve,"canExecute":false})
        );
        drop(low_target);
        drop(source);
        drop(mounted_source);
    }
    #[test]
    fn special_objects_and_incomplete_links_are_rejected_before_publication() {
        for special in [true, false] {
            let f = Fixture::new();
            if special {
                use std::os::unix::ffi::OsStrExt;
                let fifo =
                    std::ffi::CString::new(f.0.join("source/etc/fifo").as_os_str().as_bytes())
                        .unwrap();
                assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
            } else {
                fs::hard_link(f.0.join("source/etc/config"), f.0.join("outside")).unwrap();
            }
            assert!(f.build().is_err());
            assert_eq!(fs::read_dir(f.0.join("candidate")).unwrap().count(), 0);
            assert!(!f.0.join("snapshot").exists());
        }
    }
    #[test]
    fn unsafe_existing_and_source_nested_destinations_are_refused() {
        let f = Fixture::new();
        let source = File::open(f.0.join("source")).unwrap();
        assert!(build(&source, &plan(), &f.0.join("snapshot"), Path::new("/")).is_err());
        fs::create_dir(f.0.join("source/etc/private")).unwrap();
        fs::set_permissions(
            f.0.join("source/etc/private"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::create_dir(f.0.join("source/etc/private/candidate")).unwrap();
        fs::set_permissions(
            f.0.join("source/etc/private/candidate"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        assert!(
            build(
                &source,
                &plan(),
                &f.0.join("snapshot"),
                &f.0.join("source/etc/private/candidate")
            )
            .is_err()
        );
        assert!(!f.0.join("snapshot").exists());
        fs::remove_dir(f.0.join("candidate")).unwrap();
        symlink("missing", f.0.join("candidate")).unwrap();
        assert!(f.build().is_err());
        assert!(!f.0.join("snapshot").exists());
    }
    #[test]
    fn source_reverification_detects_content_changes_and_new_paths() {
        let f = Fixture::new();
        let source = File::open(f.0.join("source")).unwrap();
        let selected = runtime_paths(&source).unwrap();
        let original = Backup::observe_candidates(&source, plan().digest(), selected.clone())
            .unwrap()
            .0;
        reverify(&source, &plan(), &selected, &original).unwrap();
        fs::write(f.0.join("source/etc/config"), b"changed").unwrap();
        assert!(reverify(&source, &plan(), &selected, &original).is_err());
        let changed = Backup::observe_candidates(&source, plan().digest(), selected.clone())
            .unwrap()
            .0;
        fs::write(f.0.join("source/etc/extra"), b"new").unwrap();
        assert!(reverify(&source, &plan(), &selected, &changed).is_err());
    }
}
