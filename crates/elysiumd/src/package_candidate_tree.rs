//! Bounded capture of a quiescent private candidate's contents, never a live root.
//! This does not preserve the enclosing container directory or authorize activation.
use crate::{
    package_backup::{Backup, PathBudget, TreeSnapshot},
    package_transaction_store::directory,
};
use std::{
    collections::BTreeSet,
    ffi::CString,
    fs::{self, File},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::Path,
};

type Result<T> = std::result::Result<T, &'static str>;
const MAX_ENTRIES: usize = 16384;
const MAX_DEPTH: usize = 64;

fn mount_id(file: &File) -> Result<u64> {
    crate::package_workspace_mount::mount_id(file).map_err(|_| "candidateMountIdentityUnavailable")
}

fn child(parent: &File, name: &str) -> Result<File> {
    let name = CString::new(name).map_err(|_| "unsafeCandidateName")?;
    let raw = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err("candidateTreeChanged");
    }
    Ok(unsafe { File::from_raw_fd(raw) })
}

fn stamp(file: &File) -> Result<(u64, u64, i64, i64)> {
    let m = file.metadata().map_err(|_| "candidateTreeUnavailable")?;
    Ok((m.dev(), m.ino(), m.ctime(), m.ctime_nsec()))
}

// The original collector owns strings. A fresh comparison borrows unchanged
// expected keys and retains text only for newly observed foreign paths.
trait Selection {
    fn len(&self) -> usize;
    fn insert_path(&mut self, path: &str) -> bool;
}
impl Selection for BTreeSet<String> {
    fn len(&self) -> usize {
        BTreeSet::len(self)
    }
    fn insert_path(&mut self, path: &str) -> bool {
        self.insert(path.to_owned())
    }
}
struct Verification<'a> {
    expected: &'a BTreeSet<String>,
    missing: BTreeSet<&'a str>,
    foreign: BTreeSet<String>,
    observed: usize,
}
impl<'a> Verification<'a> {
    fn new(expected: &'a BTreeSet<String>) -> Self {
        Self {
            expected,
            missing: expected.iter().map(String::as_str).collect(),
            foreign: BTreeSet::new(),
            observed: 0,
        }
    }
    fn matches(&self) -> bool {
        self.missing.is_empty() && self.foreign.is_empty()
    }
}
impl Selection for Verification<'_> {
    fn len(&self) -> usize {
        self.observed
    }
    fn insert_path(&mut self, path: &str) -> bool {
        if self.missing.remove(path) {
            self.observed += 1;
            true
        } else if self.expected.contains(path) {
            false
        } else if self.foreign.insert(path.to_owned()) {
            self.observed += 1;
            true
        } else {
            false
        }
    }
}

fn walk(
    dir: &File,
    prefix: &str,
    depth: usize,
    mount: u64,
    paths: &mut impl Selection,
    budget: &mut PathBudget,
) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err("candidateTreeTooDeep");
    }
    if mount_id(dir)? != mount {
        return Err("candidateMountBoundary");
    }
    let before = stamp(dir)?;
    // read_dir opens the held directory inode; entries are opened relative to
    // that same descriptor, not the caller's mutable pathname.
    let entries = fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))
        .map_err(|_| "candidateTreeUnavailable")?;
    for entry in entries {
        let name = entry
            .map_err(|_| "candidateTreeUnavailable")?
            .file_name()
            .into_string()
            .map_err(|_| "unsafeCandidateName")?;
        if name.is_empty()
            || name == "."
            || name == ".."
            || name
                .chars()
                .any(|c| c.is_control() || c == '\\' || c == '/')
        {
            return Err("unsafeCandidateName");
        }
        let path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if path.len() > 4096 || paths.len() >= MAX_ENTRIES {
            return Err("candidateTreeTooLarge");
        }
        budget.charge(&path).map_err(|_| "candidateTreeTooLarge")?;
        if !paths.insert_path(&path) {
            return Err("candidateTreeChanged");
        }
        let file = child(dir, &name)?;
        if mount_id(&file)? != mount {
            return Err("candidateMountBoundary");
        }
        let metadata = file.metadata().map_err(|_| "candidateTreeUnavailable")?;
        if metadata.is_dir() {
            walk(&file, &path, depth + 1, mount, paths, budget)?;
        } else if !metadata.is_file() && !metadata.is_symlink() {
            return Err("unsupportedCandidateObject");
        }
        if stamp(&file)? != stamp(&child(dir, &name)?)? {
            return Err("candidateTreeChanged");
        }
    }
    if stamp(dir)? != before {
        return Err("candidateTreeChanged");
    }
    Ok(())
}

fn paths(root: &File) -> Result<BTreeSet<String>> {
    crate::package_backup_flags::read(root)?;
    let mut paths = BTreeSet::new();
    let mut budget = PathBudget::default();
    walk(root, "", 0, mount_id(root)?, &mut paths, &mut budget)?;
    if paths.is_empty() {
        return Err("emptyCandidateTree");
    }
    Ok(paths)
}

fn verify_paths(root: &File, expected: &BTreeSet<String>) -> Result<bool> {
    crate::package_backup_flags::read(root)?;
    let mut paths = Verification::new(expected);
    let mut budget = PathBudget::default();
    // Do not stop at a membership difference: later scan errors retain their
    // original precedence, including special objects and changed identities.
    walk(root, "", 0, mount_id(root)?, &mut paths, &mut budget)?;
    if paths.len() == 0 {
        return Err("emptyCandidateTree");
    }
    Ok(paths.matches())
}

// Fixed source selection for candidate construction. Unlike paths(), this
// deliberately excludes the live root's proc/dev/sys/tmp/run and service data.
pub(crate) fn runtime_paths(root: &File) -> Result<BTreeSet<String>> {
    let mut selected = BTreeSet::new();
    walk_runtime_paths(root, &mut selected)?;
    Ok(selected)
}

pub(crate) fn verify_runtime_paths(root: &File, expected: &BTreeSet<String>) -> Result<bool> {
    let mut selected = Verification::new(expected);
    walk_runtime_paths(root, &mut selected)?;
    Ok(selected.matches())
}

fn walk_runtime_paths(root: &File, selected: &mut impl Selection) -> Result<()> {
    const TREES: [&str; 6] = ["bin", "sbin", "lib", "lib64", "usr", "etc"];
    let mount = mount_id(root)?;
    let mut budget = PathBudget::default();
    for name in TREES {
        if selected.len() >= MAX_ENTRIES {
            return Err("candidateTreeTooLarge");
        }
        let file = child(root, name)?;
        if mount_id(&file)? != mount {
            return Err("candidateMountBoundary");
        }
        let before = stamp(&file)?;
        let metadata = file.metadata().map_err(|_| "candidateTreeUnavailable")?;
        budget.charge(name).map_err(|_| "candidateTreeTooLarge")?;
        selected.insert_path(name);
        if metadata.is_dir() {
            walk(&file, name, 1, mount, selected, &mut budget)?;
        } else if !metadata.is_symlink() {
            return Err("unsupportedRuntimeRoot");
        }
        if stamp(&file)? != before || stamp(&file)? != stamp(&child(root, name)?)? {
            return Err("candidateTreeChanged");
        }
    }
    Ok(())
}

pub(crate) fn runtime_destination(root: &File, destination: &Path) -> Result<()> {
    for name in ["bin", "sbin", "lib", "lib64", "usr", "etc"] {
        let file = child(root, name)?;
        if file
            .metadata()
            .map_err(|_| "candidateTreeUnavailable")?
            .is_dir()
        {
            reject_nested_destination(&file, destination)?;
        }
    }
    Ok(())
}

fn reject_nested_destination(root: &File, destination: &Path) -> Result<()> {
    let parent = destination.parent().ok_or("unsafeCandidateDestination")?;
    let mut ancestor = directory(parent, false).map_err(|_| "unsafeCandidateDestination")?;
    let identity = |file: &File| -> Result<(u64, u64)> {
        let meta = file.metadata().map_err(|_| "candidateTreeUnavailable")?;
        Ok((meta.dev(), meta.ino()))
    };
    let source_id = identity(root)?;
    for _ in 0..=MAX_DEPTH {
        let current = identity(&ancestor)?;
        if current == source_id {
            return Err("candidateDestinationInsideSource");
        }
        let parent = child(&ancestor, "..")?;
        if identity(&parent)? == current {
            return Ok(());
        }
        ancestor = parent;
    }
    Err("candidateTreeTooDeep")
}

/// Caller must terminate the entire candidate workload and retain exclusive
/// ownership. flock coordinates cooperating callers, not arbitrary writers.
/// Include every path, including script-generated files; never follow links,
/// cross a mount (including same-device bind mounts), or skip unknown objects.
/// Read-only assessment; does not create the destination or reserve capacity.
pub fn assess(
    source: &Path,
    destination: &Path,
    plan_sha256: String,
) -> Result<crate::package_backup_budget::Budget> {
    assess_inner(source, destination, None, plan_sha256)
}

/// Compute each restored object and its attributes using the actual target
/// filesystem, which may differ from the source. The held directory is an
/// observation only; reconstruction still validates its destination afresh.
pub fn assess_for_restore(
    source: &Path,
    destination: &Path,
    restore_directory: &File,
    plan_sha256: String,
) -> Result<crate::package_backup_budget::Budget> {
    assess_inner(source, destination, Some(restore_directory), plan_sha256)
}

fn assess_inner(
    source: &Path,
    destination: &Path,
    restore_directory: Option<&File>,
    plan_sha256: String,
) -> Result<crate::package_backup_budget::Budget> {
    let root = directory(source, false).map_err(|_| "unsafeCandidateRoot")?;
    if root
        .metadata()
        .map_err(|_| "candidateTreeUnavailable")?
        .mode()
        & 0o7777
        != 0o700
    {
        return Err("unsafeCandidateRoot");
    }
    reject_nested_destination(&root, destination)?;
    let before = stamp(&root)?;
    let selected = paths(&root)?;
    let storage = destination.parent().ok_or("unsafeCandidateDestination")?;
    let report = Backup::assess_selected(
        &root,
        storage,
        restore_directory.unwrap_or(&root),
        plan_sha256,
        &selected,
    )?;
    if stamp(&root)? != before || !verify_paths(&root, &selected)? {
        return Err("candidateTreeChanged");
    }
    Ok(report)
}

#[derive(Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub manifest_sha256: String,
    pub plan_sha256: String,
    pub entries: usize,
    pub content_bytes: u64,
    pub scope: &'static str,
    pub can_execute: bool,
}

/// Observe all supported contents of a stopped private tree without writing a
/// backup. Callers must exclude writers. The enclosing root is not in the digest.
pub fn observe(source: &Path, plan_sha256: String) -> Result<Observation> {
    let snapshot = snapshot(source, plan_sha256)?;
    Ok(observation(&snapshot))
}

pub(crate) fn observation(snapshot: &TreeSnapshot) -> Observation {
    Observation {
        manifest_sha256: snapshot.digest().into(),
        plan_sha256: snapshot.plan().into(),
        entries: snapshot.entries(),
        content_bytes: snapshot.content_bytes(),
        scope: "quiescentCandidateContentsObservationOnly",
        can_execute: false,
    }
}

// New execution preparation admits known metadata before collecting any paths.
// Keep ordinary observation and recovery on their original snapshot entry.
pub(crate) fn snapshot_for_preparation(source: &Path, plan_sha256: String) -> Result<TreeSnapshot> {
    let memory_error = |error: std::io::Error| {
        if error.raw_os_error() == Some(libc::ENOMEM) {
            "insufficientCandidateSnapshotMemory"
        } else {
            "candidateSnapshotMemoryUnavailable"
        }
    };
    let admission = crate::package_workload::memory::preparation::Capture::native_snapshot()
        .map_err(memory_error)?;
    let snapshot = snapshot(source, plan_sha256)?;
    admission.after_read().map_err(memory_error)?;
    Ok(snapshot)
}

// Internal original manifest only; public observations cannot supply entries.
pub(crate) fn snapshot(source: &Path, plan_sha256: String) -> Result<TreeSnapshot> {
    let root = directory(source, false).map_err(|_| "unsafeCandidateRoot")?;
    if root
        .metadata()
        .map_err(|_| "candidateTreeUnavailable")?
        .mode()
        & 0o7777
        != 0o700
    {
        return Err("unsafeCandidateRoot");
    }
    let before = stamp(&root)?;
    let selected = paths(&root)?;
    let snapshot = TreeSnapshot::capture_borrowed(&root, plan_sha256, &selected)?;
    if stamp(&root)? != before || !verify_paths(&root, &selected)? {
        return Err("candidateTreeChanged");
    }
    Ok(snapshot)
}

/// Capture a quiescent, exclusively managed private tree. Performs a fresh scan;
/// a previous assessment does not authorize or replace any capture check.
pub fn capture(source: &Path, destination: &Path, plan_sha256: String) -> Result<Backup> {
    capture_inner(source, destination, None, plan_sha256)
}

/// Original caller-held recovery filesystem; an assessment never grants restore
/// authority or replaces the fresh checks when reconstruction actually writes.
pub(crate) fn capture_for_restore(
    source: &Path,
    destination: &Path,
    restore_directory: &File,
    plan_sha256: String,
) -> Result<Backup> {
    capture_inner(source, destination, Some(restore_directory), plan_sha256)
}

fn capture_inner(
    source: &Path,
    destination: &Path,
    restore_directory: Option<&File>,
    plan_sha256: String,
) -> Result<Backup> {
    let root = directory(source, false).map_err(|_| "unsafeCandidateRoot")?;
    let metadata = root.metadata().map_err(|_| "candidateTreeUnavailable")?;
    if metadata.mode() & 0o7777 != 0o700 {
        return Err("unsafeCandidateRoot");
    }
    reject_nested_destination(&root, destination)?;
    let before = stamp(&root)?;
    let selected = paths(&root)?;
    let backup = Backup::capture_selected(
        &root,
        destination,
        restore_directory,
        plan_sha256,
        &selected,
    )?;
    if stamp(&root)? != before || !verify_paths(&root, &selected)? {
        return Err("candidateTreeChanged");
    }
    // The backup's digest remains bound to the existing candidateFilesOnly
    // scope. Whole contents are not a whole-system/service recovery permit.
    Ok(backup)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        time::{SystemTime, UNIX_EPOCH},
    };
    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            let base = std::env::var_os("ELYSIUM_BACKUP_TEST_ROOT")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let path = base.join(format!(
                "candidate-tree-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            fs::create_dir(path.join("source")).unwrap();
            fs::set_permissions(path.join("source"), fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
        fn capture(&self) -> Result<Backup> {
            capture(
                &self.0.join("source"),
                &self.0.join("backup"),
                "a".repeat(64),
            )
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn held_recovery_filesystem_counts_both_copies_for_a_tiny_readonly_candidate() {
        const MARKER: &str = "ELYSIUM_JOINT_RECOVERY_BUDGET_TEST";
        if std::env::var(MARKER).as_deref() != Ok("child") {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "package_candidate_tree::tests::held_recovery_filesystem_counts_both_copies_for_a_tiny_readonly_candidate",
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
            assert_eq!(stdout.matches("joint_recovery_target_proof=").count(), 1);
            let proof = stdout
                .split_once("joint_recovery_target_proof=")
                .unwrap()
                .1
                .lines()
                .next()
                .unwrap();
            println!("joint_recovery_target_proof={proof}");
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
        let source = f.0.join("source");
        let mounted_source = tiny(&source);
        fs::create_dir(source.join("etc")).unwrap();
        fs::write(source.join("data"), b"frozen candidate").unwrap();
        fs::hard_link(source.join("data"), source.join("alias")).unwrap();
        symlink("data", source.join("link")).unwrap();
        fs::write(source.join("etc/config"), b"preserve source").unwrap();
        let recovery_path = f.0.join("recovery");
        fs::create_dir(&recovery_path).unwrap();
        fs::set_permissions(&recovery_path, fs::Permissions::from_mode(0o700)).unwrap();
        let recovery = File::open(&recovery_path).unwrap();
        let destination = recovery_path.join("baseline");
        let old = assess(&source, &destination, "a".repeat(64)).unwrap();
        assert!(!old.known_budget_fits && old.available_restore_bytes <= 1048576);
        assert!(old.available_restore_inodes > old.required_restore_volume_inodes);
        assert_eq!(
            capture(&source, &destination, "a".repeat(64)).err(),
            Some("insufficientCandidateBackupBudget")
        );
        assert!(!destination.exists());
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
        let source_file = File::open(&source).unwrap();
        let mut readonly = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        assert_eq!(
            unsafe { libc::fstatvfs(source_file.as_raw_fd(), readonly.as_mut_ptr()) },
            0
        );
        assert_ne!(
            unsafe { readonly.assume_init() }.f_flag & libc::ST_RDONLY,
            0
        );
        assert_ne!(
            source_file.metadata().unwrap().dev(),
            recovery.metadata().unwrap().dev()
        );
        let before = observe(&source, "a".repeat(64)).unwrap();
        let budget = assess_for_restore(&source, &destination, &recovery, "a".repeat(64)).unwrap();
        assert!(budget.known_budget_fits && budget.same_filesystem && !budget.can_execute);
        assert_eq!(
            budget.required_backup_volume_bytes,
            budget.backup_bytes + budget.restore_bytes + 16777216
        );
        assert_eq!(
            budget.required_restore_volume_bytes,
            budget.required_backup_volume_bytes
        );
        assert_eq!(
            budget.required_backup_volume_inodes,
            budget.backup_inodes + budget.restore_inodes + 128
        );
        let backup = capture_for_restore(&source, &destination, &recovery, "a".repeat(64)).unwrap();
        let receipt = backup.verified_receipt().unwrap();
        assert_eq!(receipt.manifest_sha256, before.manifest_sha256);
        assert!(!receipt.can_execute);
        let restored = recovery_path.join("restored");
        backup.reconstruct(&restored).unwrap();
        assert_eq!(
            fs::read(restored.join("data")).unwrap(),
            b"frozen candidate"
        );
        assert_eq!(
            fs::read(restored.join("etc/config")).unwrap(),
            b"preserve source"
        );
        assert_eq!(
            fs::metadata(restored.join("data")).unwrap().ino(),
            fs::metadata(restored.join("alias")).unwrap().ino()
        );
        assert_eq!(
            fs::read_link(restored.join("link")).unwrap(),
            Path::new("data")
        );
        let low_path = f.0.join("low-recovery");
        fs::create_dir(&low_path).unwrap();
        let low_mount = tiny(&low_path);
        let low = File::open(&low_path).unwrap();
        let refused = recovery_path.join("low-recovery-baseline");
        assert_eq!(
            capture_for_restore(&source, &refused, &low, "a".repeat(64)).err(),
            Some("insufficientCandidateBackupBudget")
        );
        assert!(!refused.exists());
        let volatile = low_path.join("baseline");
        assert_eq!(
            capture_for_restore(&source, &volatile, &recovery, "a".repeat(64)).err(),
            Some("volatileBackup")
        );
        assert!(!volatile.exists());
        assert!(fs::read_dir(&low_path).unwrap().next().is_none());
        let regular = File::open(source.join("data")).unwrap();
        let invalid = recovery_path.join("invalid-target");
        assert_eq!(
            capture_for_restore(&source, &invalid, &regular, "a".repeat(64)).err(),
            Some("unsafeRestoreDirectory")
        );
        assert!(!invalid.exists());
        assert_eq!(
            observe(&source, "a".repeat(64)).unwrap().manifest_sha256,
            before.manifest_sha256
        );
        println!(
            "joint_recovery_target_proof={}",
            serde_json::json!({"status":"PASS","scope":"heldRecoveryFilesystemCaptureOnly","sourceBytes":old.available_restore_bytes,"sourceDevice":source_file.metadata().unwrap().dev(),"recoveryDevice":recovery.metadata().unwrap().dev(),"recoveryAvailableBytes":budget.available_restore_bytes,"requiredRecoveryBytes":budget.required_backup_volume_bytes,"backupBytes":budget.backup_bytes,"restoreBytes":budget.restore_bytes,"requiredRecoveryInodes":budget.required_backup_volume_inodes,"backupInodes":budget.backup_inodes,"restoreInodes":budget.restore_inodes,"freeFloorBytes":budget.free_floor_bytes,"inodeReserve":budget.inode_reserve,"sourceReadonly":true,"legacySourceRefused":true,"backupAndReconstructionCounted":true,"sourceUnchanged":true,"restoredHardlinksAndSymlink":true,"lowRecoveryRefused":true,"volatileBackupRefused":true,"nonDirectoryRecoveryRefused":true,"canExecute":false})
        );
        drop(regular);
        drop(low);
        drop(low_mount);
        drop(source_file);
        drop(mounted_source);
    }

    #[test]
    fn actual_deep_tree_refuses_path_bytes_before_backup_or_manifest_growth() {
        let f = Fixture::new();
        let root = f.0.join("source");
        let prefix = vec!["a".repeat(255); 12].join("/");
        fs::create_dir_all(root.join(&prefix)).unwrap();
        let mut path_bytes = 0usize;
        for n in 0..3000 {
            let path = format!("{prefix}/f{n:06}");
            path_bytes += path.len();
            File::create(root.join(path)).unwrap();
        }
        assert!(path_bytes > 8 * 1024 * 1024);
        assert_eq!(
            observe(&root, "a".repeat(64)).err(),
            Some("candidateTreeTooLarge")
        );
        assert!(!f.0.join("backup").exists());
        println!(
            "manifest_tree_preflight_proof={}",
            serde_json::json!({
                "status":"PASS", "scope":"privateFilesystemPathBudgetOnly", "filesCreated":3000,
                "rawFilePathBytes":path_bytes, "originalManifestLimitBytes":8*1024*1024,
                "error":"candidateTreeTooLarge", "backupAbsent":true, "canExecute":false
            })
        );
    }

    fn borrowed_path_verification_matches_fresh_owned_walk() {
        let f = Fixture::new();
        let root = f.0.join("source");
        let held = directory(&root, false).unwrap();
        let empty = BTreeSet::new();
        assert_eq!(
            verify_paths(&held, &empty),
            paths(&held).map(|p| p == empty)
        );
        fs::create_dir(root.join("d")).unwrap();
        fs::write(root.join("d/file"), b"data").unwrap();
        fs::write(root.join("plain"), b"").unwrap();
        symlink("d/file", root.join("link")).unwrap();
        let all = paths(&held).unwrap();
        let mut missing = all.clone();
        missing.remove("plain");
        let mut extra = all.clone();
        extra.insert("absent".into());
        let mut renamed = all.clone();
        renamed.remove("plain");
        renamed.insert("other".into());
        let mut unicode = all.clone();
        unicode.insert("中文/é".into());
        for expected in [&empty, &all, &missing, &extra, &renamed, &unicode] {
            assert_eq!(
                verify_paths(&held, expected),
                paths(&held).map(|p| p == *expected)
            );
        }
        let expected: BTreeSet<String> = ["a".into(), "b".into()].into();
        let mut check = Verification::new(&expected);
        assert_eq!(check.len(), 0);
        assert!(check.insert_path("a"));
        assert_eq!(check.len(), 1);
        assert!(!check.insert_path("a"));
        assert_eq!(check.len(), 1);
        assert!(check.insert_path("foreign"));
        assert_eq!(check.len(), 2);
        assert!(!check.insert_path("foreign"));
        assert_eq!(check.len(), 2);
        assert!(check.insert_path("b"));
        assert_eq!(check.len(), 3);
        assert!(!check.matches());
        let fifo = CString::new(root.join("z-fifo").as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        // Even the first unsupported entry is a foreign membership difference.
        // It must still be inspected and give the original walk error.
        assert_eq!(paths(&held), Err("unsupportedCandidateObject"));
        assert_eq!(
            verify_paths(&held, &empty),
            Err("unsupportedCandidateObject")
        );
        println!(
            "candidate_path_verification_proof={}",
            serde_json::json!({
                "status":"PASS_BORROWED_PATH_SELECTION_ONLY","freshOwnedComparisons":8,
                "observedCountIndependentOfMissingSet":true,"knownAndForeignDuplicatesRefused":true,
                "scanErrorPrecedencePreserved":true,"fullTransactionMemoryBudget":false,
                "physicalMemoryMeasured":false,"canExecute":false
            })
        );
    }

    #[test]
    fn observation_matches_backup_and_detects_contents_links_attributes_and_membership() {
        borrowed_path_verification_matches_fresh_owned_walk();
        let f = Fixture::new();
        let root = f.0.join("source");
        fs::write(root.join("file"), b"data").unwrap();
        fs::hard_link(root.join("file"), root.join("alias")).unwrap();
        symlink("file", root.join("link")).unwrap();
        let initial = observe(&root, "a".repeat(64)).unwrap();
        assert_eq!(initial, observe(&root, "a".repeat(64)).unwrap());
        assert_eq!(initial.entries, 3);
        assert_eq!(initial.content_bytes, 4);
        assert!(!initial.can_execute);
        assert!(!f.0.join("backup").exists());
        let backup = f.capture().unwrap();
        assert_eq!(initial.manifest_sha256, backup.receipt().manifest_sha256);
        fs::write(root.join("file"), b"changed").unwrap();
        let content = observe(&root, "a".repeat(64)).unwrap();
        assert_ne!(initial.manifest_sha256, content.manifest_sha256);
        fs::set_permissions(root.join("file"), fs::Permissions::from_mode(0o600)).unwrap();
        let mode = observe(&root, "a".repeat(64)).unwrap();
        assert_ne!(content.manifest_sha256, mode.manifest_sha256);
        fs::remove_file(root.join("link")).unwrap();
        symlink("alias", root.join("link")).unwrap();
        let link = observe(&root, "a".repeat(64)).unwrap();
        assert_ne!(mode.manifest_sha256, link.manifest_sha256);
        fs::remove_file(root.join("alias")).unwrap();
        fs::write(root.join("alias"), b"changed").unwrap();
        let split = observe(&root, "a".repeat(64)).unwrap();
        assert_ne!(link.manifest_sha256, split.manifest_sha256);
        fs::create_dir(root.join("extra")).unwrap();
        let extra = observe(&root, "a".repeat(64)).unwrap();
        assert_ne!(split.manifest_sha256, extra.manifest_sha256);
        assert_ne!(
            extra.manifest_sha256,
            observe(&root, "b".repeat(64)).unwrap().manifest_sha256
        );
    }

    #[test]
    fn observation_rejects_unsafe_root_external_hardlinks_and_special_objects() {
        let f = Fixture::new();
        let root = f.0.join("source");
        fs::write(root.join("file"), b"data").unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            observe(&root, "a".repeat(64)).err(),
            Some("unsafeCandidateRoot")
        );
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::hard_link(root.join("file"), f.0.join("external")).unwrap();
        assert_eq!(
            observe(&root, "a".repeat(64)).err(),
            Some("incompleteHardlinkGroup")
        );
        fs::remove_file(f.0.join("external")).unwrap();
        let fifo = CString::new(root.join("fifo").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(
            observe(&root, "a".repeat(64)).err(),
            Some("unsupportedCandidateObject")
        );
        assert!(!f.0.join("backup").exists());
    }

    #[test]
    fn captures_generated_files_empty_directories_and_all_link_aliases() {
        let f = Fixture::new();
        fs::create_dir_all(f.0.join("source/unlisted/generated/empty")).unwrap();
        fs::write(
            f.0.join("source/unlisted/generated/state"),
            b"script side effect",
        )
        .unwrap();
        fs::hard_link(
            f.0.join("source/unlisted/generated/state"),
            f.0.join("source/alias"),
        )
        .unwrap();
        fs::write(f.0.join("outside"), b"never traversed").unwrap();
        symlink("../outside", f.0.join("source/outside-link")).unwrap();
        let report = assess(&f.0.join("source"), &f.0.join("backup"), "a".repeat(64)).unwrap();
        assert_eq!(report.entries, 6);
        assert_eq!(report.hardlinks, 1);
        assert!(!f.0.join("backup").exists());
        assert!(!report.can_execute);
        let destination = File::open(&f.0).unwrap();
        let actual = assess_for_restore(
            &f.0.join("source"),
            &f.0.join("backup"),
            &destination,
            "a".repeat(64),
        )
        .unwrap();
        assert_eq!(actual.restore_bytes, report.restore_bytes);
        assert!(!f.0.join("backup").exists());
        assert_eq!(
            assess_for_restore(
                &f.0.join("source"),
                &f.0.join("backup"),
                &File::open(f.0.join("outside")).unwrap(),
                "a".repeat(64),
            )
            .err(),
            Some("unsafeRestoreDirectory")
        );
        let backup = f.capture().unwrap();
        let receipt = backup.receipt();
        assert_eq!(
            (
                receipt.entries,
                receipt.files,
                receipt.hardlinks,
                receipt.symlinks
            ),
            (6, 1, 1, 1)
        );
        assert_eq!(receipt.scope, "candidateFilesOnly");
        assert!(!receipt.can_execute);
        drop(backup);
        let backup = Backup::open(
            &f.0.join("backup"),
            &receipt.manifest_sha256,
            &receipt.plan_sha256,
        )
        .unwrap();
        backup.reconstruct(&f.0.join("restored")).unwrap();
        assert!(f.0.join("restored/unlisted/generated/empty").is_dir());
        assert_eq!(
            fs::read(f.0.join("restored/alias")).unwrap(),
            b"script side effect"
        );
        assert_eq!(
            fs::metadata(f.0.join("restored/alias")).unwrap().ino(),
            fs::metadata(f.0.join("restored/unlisted/generated/state"))
                .unwrap()
                .ino()
        );
        assert_eq!(
            fs::read_link(f.0.join("restored/outside-link")).unwrap(),
            Path::new("../outside")
        );
    }

    #[test]
    fn private_root_nested_destination_and_special_objects_fail_before_capture() {
        let f = Fixture::new();
        fs::write(f.0.join("source/data"), b"data").unwrap();
        fs::set_permissions(f.0.join("source"), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(f.capture().err(), Some("unsafeCandidateRoot"));
        fs::set_permissions(f.0.join("source"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(f.0.join("source/nested")).unwrap();
        fs::set_permissions(f.0.join("source/nested"), fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            capture(
                &f.0.join("source"),
                &f.0.join("source/nested/backup"),
                "a".repeat(64)
            )
            .err(),
            Some("candidateDestinationInsideSource")
        );
        let fifo = CString::new(f.0.join("source/fifo").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(f.capture().err(), Some("unsupportedCandidateObject"));
        assert!(!f.0.join("backup").exists());
        assert!(!f.0.join("source/nested/backup").exists());
    }

    #[test]
    fn complete_tree_still_refuses_external_hardlinks_and_excessive_depth() {
        let f = Fixture::new();
        fs::write(f.0.join("outside"), b"shared outside").unwrap();
        fs::hard_link(f.0.join("outside"), f.0.join("source/alias")).unwrap();
        assert_eq!(f.capture().err(), Some("incompleteHardlinkGroup"));
        fs::remove_file(f.0.join("source/alias")).unwrap();
        let mut dir = f.0.join("source");
        for _ in 0..=MAX_DEPTH {
            dir = dir.join("d");
            fs::create_dir(&dir).unwrap();
        }
        assert_eq!(f.capture().err(), Some("candidateTreeTooDeep"));
        assert!(!f.0.join("backup").exists());
    }

    #[test]
    fn same_device_bind_mounts_are_rejected_in_a_private_mount_namespace() {
        const MARKER: &str = "ELYSIUM_CANDIDATE_TREE_MOUNT_TEST";
        if std::env::var(MARKER).as_deref() != Ok("child") {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "package_candidate_tree::tests::same_device_bind_mounts_are_rejected_in_a_private_mount_namespace", "--nocapture"])
                .env(MARKER, "child").output().unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        assert_eq!(
            unsafe { libc::unshare(libc::CLONE_NEWNS) },
            0,
            "private mount namespace required: {}",
            std::io::Error::last_os_error()
        );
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
        let f = Fixture::new();
        fs::create_dir(f.0.join("outside")).unwrap();
        fs::write(f.0.join("outside/data"), b"outside untouched").unwrap();
        fs::create_dir(f.0.join("source/mountpoint")).unwrap();
        fs::write(f.0.join("source/file-mount"), b"placeholder").unwrap();
        for name in ["bin", "sbin", "lib", "lib64", "usr", "etc"] {
            fs::create_dir(f.0.join("source").join(name)).unwrap();
        }
        fs::create_dir(f.0.join("source/bin/nested")).unwrap();
        for (from, to) in [
            ("outside", "source/mountpoint"),
            ("outside/data", "source/file-mount"),
            ("outside", "source/bin"),
            ("outside", "source/bin/nested"),
        ] {
            let source = CString::new(f.0.join(from).to_str().unwrap()).unwrap();
            let target = CString::new(f.0.join(to).to_str().unwrap()).unwrap();
            assert_eq!(
                unsafe {
                    libc::mount(
                        source.as_ptr(),
                        target.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND,
                        std::ptr::null(),
                    )
                },
                0
            );
            let mounted = Mount(target);
            assert_eq!(
                fs::metadata(f.0.join(to)).unwrap().dev(),
                fs::metadata(f.0.join("source")).unwrap().dev()
            );
            assert_eq!(f.capture().err(), Some("candidateMountBoundary"));
            if to.starts_with("source/bin") {
                assert_eq!(
                    runtime_paths(&File::open(f.0.join("source")).unwrap()).err(),
                    Some("candidateMountBoundary")
                );
            }
            assert!(!f.0.join("backup").exists());
            drop(mounted);
        }
        assert_eq!(
            fs::read(f.0.join("outside/data")).unwrap(),
            b"outside untouched"
        );
        assert_eq!(
            fs::read(f.0.join("source/file-mount")).unwrap(),
            b"placeholder"
        );
    }
}
