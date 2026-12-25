#[cfg(not(target_os = "linux"))]
fn main() {
    panic!("Linux required");
}

#[cfg(target_os = "linux")]
const ATTRIBUTE_TARGET: &str = "lib/apk/packages/dropbear.conffiles_static";
#[cfg(target_os = "linux")]
const ATTRIBUTE_VALUE: &[u8] = b"preserve\0binary\xff";

#[cfg(target_os = "linux")]
fn verify_extended_fixture(root: &std::path::Path) {
    use std::{fs::File, os::fd::AsRawFd};
    let file = File::open(root.join(ATTRIBUTE_TARGET)).unwrap();
    let mut value = [0u8; 64];
    let size = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"user.elysium-backup-probe".as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    assert_eq!(size, ATTRIBUTE_VALUE.len() as isize);
    assert_eq!(&value[..size as usize], ATTRIBUTE_VALUE);
}

#[cfg(target_os = "linux")]
struct AttributeFixture(std::fs::File);
#[cfg(target_os = "linux")]
impl AttributeFixture {
    fn install() -> Self {
        use std::{
            fs::OpenOptions,
            os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
        };
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(format!("/{ATTRIBUTE_TARGET}"))
            .unwrap();
        assert!(file.metadata().unwrap().is_file());
        assert_eq!(
            unsafe {
                libc::fsetxattr(
                    file.as_raw_fd(),
                    c"user.elysium-backup-probe".as_ptr(),
                    ATTRIBUTE_VALUE.as_ptr().cast(),
                    ATTRIBUTE_VALUE.len(),
                    libc::XATTR_CREATE,
                )
            },
            0
        );
        Self(file)
    }
}
#[cfg(target_os = "linux")]
impl Drop for AttributeFixture {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        let result = unsafe {
            libc::fremovexattr(self.0.as_raw_fd(), c"user.elysium-backup-probe".as_ptr())
        };
        if !std::thread::panicking() {
            assert_eq!(result, 0);
        }
    }
}

#[cfg(target_os = "linux")]
fn verify_reconstructed_objects(
    root: &std::path::Path,
    files: &std::collections::BTreeSet<String>,
) -> usize {
    use std::{fs, os::unix::fs::MetadataExt, path::Path};
    let mut links = 0;
    for path in files {
        let source = Path::new("/").join(path);
        let restored = root.join(path);
        let before = match fs::symlink_metadata(&source) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                assert_eq!(
                    fs::symlink_metadata(&restored).unwrap_err().kind(),
                    std::io::ErrorKind::NotFound
                );
                continue;
            }
            Err(error) => panic!("cannot inspect original {path}: {error}"),
        };
        let after = fs::symlink_metadata(&restored).unwrap();
        assert_eq!(
            (
                before.mode(),
                before.uid(),
                before.gid(),
                before.mtime(),
                before.mtime_nsec()
            ),
            (
                after.mode(),
                after.uid(),
                after.gid(),
                after.mtime(),
                after.mtime_nsec()
            )
        );
        if before.is_symlink() {
            assert!(after.is_symlink());
            assert_eq!(
                fs::read_link(&source).unwrap(),
                fs::read_link(&restored).unwrap()
            );
            links += 1;
        } else {
            assert_eq!(fs::read(&source).unwrap(), fs::read(&restored).unwrap());
        }
    }
    links
}

#[cfg(target_os = "linux")]
fn main() {
    use elysiumd::{
        package_backup::{Backup, Receipt},
        package_installed_scope::inspect,
        package_inventory::{PackageManager, parse_database},
        package_preflight::Action,
        package_transaction::{ChangeAction, Plan, PlannedChange},
    };
    use std::{
        collections::BTreeSet,
        fs,
        os::{fd::AsRawFd, unix::fs::PermissionsExt},
        path::Path,
        process::Command,
    };
    let args: Vec<_> = std::env::args().collect();
    let root = Path::new(&args[2]);
    if args[1] == "restore" {
        let plan: Plan =
            serde_json::from_slice(&fs::read(root.join("plan.json")).unwrap()).unwrap();
        let receipt: Receipt =
            serde_json::from_slice(&fs::read(root.join("receipt.json")).unwrap()).unwrap();
        // Recovery of an already verified backup must not depend on temporary
        // repository indexes surviving reboot. This does not reauthorize a plan.
        let scope = elysiumd::package_installed_scope::parse(
            &plan,
            &fs::read_to_string("/lib/apk/db/installed").unwrap(),
        )
        .unwrap();
        use sha2::{Digest, Sha256};
        let plan_sha256 = format!("{:x}", Sha256::digest(serde_json::to_vec(&plan).unwrap()));
        let backup =
            Backup::open(&root.join("backup"), &receipt.manifest_sha256, &plan_sha256).unwrap();
        let destination = root.join("reboot-restored");
        backup.reconstruct(&destination).unwrap();
        for file in scope.files() {
            assert_eq!(
                fs::read(destination.join(file)).unwrap(),
                fs::read(Path::new("/").join(file)).unwrap()
            );
        }
        let link_plan: Plan =
            serde_json::from_slice(&fs::read(root.join("link-plan.json")).unwrap()).unwrap();
        let link_receipt: Receipt =
            serde_json::from_slice(&fs::read(root.join("link-receipt.json")).unwrap()).unwrap();
        let link_scope = elysiumd::package_installed_scope::parse(
            &link_plan,
            &fs::read_to_string("/lib/apk/db/installed").unwrap(),
        )
        .unwrap();
        let link_backup = Backup::open(
            &root.join("link-backup"),
            &link_receipt.manifest_sha256,
            &link_plan.digest(),
        )
        .unwrap();
        link_backup
            .reconstruct(&root.join("link-reboot-restored"))
            .unwrap();
        let links =
            verify_reconstructed_objects(&root.join("link-reboot-restored"), link_scope.files());
        assert!(links > 0 && links == link_receipt.symlinks);
        verify_extended_fixture(&root.join("link-reboot-restored"));
        println!(
            "{}",
            serde_json::json!({"status":"PASS", "oldFiles":scope.files().len(), "liveRestore":false, "manifestSha256":receipt.manifest_sha256,"symlinks":links,"linkManifestSha256":link_receipt.manifest_sha256,"extendedAttributesRestored":true})
        );
        return;
    }
    assert_eq!(args[1], "verify");
    fs::create_dir(root).unwrap();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let baseline: Plan = serde_json::from_slice(&fs::read(&args[3]).unwrap()).unwrap();
    let database = fs::read_to_string("/lib/apk/db/installed").unwrap();
    let packages = parse_database(PackageManager::Apk, &database).unwrap();
    let package = packages.iter().find(|p| p.name == "jsonfilter").unwrap();
    let plan = Plan {
        action: Action::Remove,
        package: package.name.clone(),
        before_fingerprint: baseline.before_fingerprint,
        changes: vec![PlannedChange {
            action: ChangeAction::Remove,
            package: package.name.clone(),
            from_version: Some(package.version.clone()),
            to_version: None,
        }],
    };
    let scope = inspect(&plan).unwrap();
    let mut checks = vec![];
    let recovery = scope.assess_recovery().unwrap();
    assert_eq!(
        recovery.report().installed.installed_packages,
        packages.len()
    );
    assert!(recovery.report().installed.archive_entries > 0);
    assert!(!recovery.report().can_execute);
    checks.push("all installed script identities inspected and pure removal needs no target APK");
    let native_archive = Command::new("/bin/busybox")
        .args(["tar", "-tzf", "/lib/apk/db/scripts.tar.gz"])
        .output()
        .unwrap();
    assert!(native_archive.status.success());
    let native_records: Vec<_> = std::str::from_utf8(&native_archive.stdout)
        .unwrap()
        .lines()
        .collect();
    let native_entries: BTreeSet<_> = native_records.iter().copied().collect();
    assert_eq!(
        native_records.len(),
        recovery.report().installed.archive_entries
    );
    assert_eq!(
        native_entries.len(),
        recovery.report().installed.unique_hooks
    );
    assert_eq!(
        native_records.len() - native_entries.len(),
        recovery.report().installed.identical_duplicate_entries
    );
    for hook in &recovery.report().installed.affected_hooks {
        assert!(native_entries.iter().any(|p| {
            p.starts_with(&format!("{}-{}.", hook.package, hook.version))
                && p.ends_with(&format!(".{}", hook.hook))
        }));
    }
    checks.push("complete installed hook archive agrees with native tar enumeration");
    let native = Command::new("/usr/bin/apk")
        .args([
            "--no-network",
            "--no-cache",
            "--repositories-file",
            "/dev/null",
            "--legacy-info",
            "--quiet",
            "info",
            "--contents",
            "jsonfilter",
        ])
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    let expected: BTreeSet<String> = String::from_utf8(native.stdout)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.trim_start_matches('/').to_owned())
        .collect();
    assert!(!expected.is_empty());
    assert_eq!(scope.files(), &expected);
    checks.push("installed ownership matches APK native file list without target artifacts");
    let mut wrong = plan.clone();
    wrong.changes[0].from_version = Some("0-wrong".into());
    assert_eq!(inspect(&wrong).err(), Some("installedVersionMismatch"));
    checks.push("wrong old version rejected");
    for (i, path) in ["/lib/apk/db/scripts.tar.gz", "/lib/apk/db/triggers"]
        .iter()
        .enumerate()
    {
        let original = fs::read(path).unwrap();
        let mut changed = original.clone();
        changed.push(b'\n');
        fs::write(path, changed).unwrap();
        let inspect_error = inspect(&plan).err();
        let budget_error = scope.assess_removal(root).err();
        let recovery_error = scope.assess_recovery().err();
        let backup_error = scope.backup_removal(&root.join(format!("stale-{i}"))).err();
        fs::write(path, original).unwrap(); // restore before any assertion, even on failure
        assert_eq!(inspect_error, Some("stalePreflight"));
        assert_eq!(budget_error, Some("stalePreflight"));
        assert_eq!(recovery_error, Some("stalePreflight"));
        assert_eq!(backup_error, Some("stalePreflight"));
        assert!(!root.join(format!("stale-{i}")).exists());
        checks.push(if i == 0 {
            "changed installed scripts invalidate scope and backup"
        } else {
            "changed installed triggers invalidate scope and backup"
        });
    }
    let budget = scope.assess_removal(root).unwrap();
    let shadow = Path::new("/lib/apk/db/scripts.tar");
    assert!(!shadow.exists());
    fs::write(shadow, b"shadow database must not be ignored").unwrap();
    let shadow_error = inspect(&plan).err();
    fs::remove_file(shadow).unwrap();
    assert_eq!(shadow_error, Some("unsupportedScriptDatabaseLayout"));
    checks.push("APK preferred uncompressed script database is rejected before accepting a plan");
    let commit_directory = Path::new("/etc/apk/commit_hooks.d");
    let created_directory = !commit_directory.exists();
    fs::create_dir_all(commit_directory).unwrap();
    let hook = commit_directory.join("elysium-isolated-probe");
    assert!(!hook.exists());
    let marker = root.join("hook-must-not-run");
    fs::write(&hook, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    let stale_global = scope.assess_recovery().err();
    // Use the already validated zero-change busybox simulation solely to read
    // the fresh state fingerprint. jsonfilter is retained by other packages;
    // its removal diagnostic is not a supported numbered solver plan.
    let new_preflight =
        elysiumd::package_preflight::local_preflight(elysiumd::package_preflight::Intent {
            action: Action::Upgrade,
            package: "busybox".into(),
        });
    let mut fresh_plan = plan.clone();
    fresh_plan.before_fingerprint = new_preflight.state_fingerprint.clone().unwrap_or_else(|| {
        fs::remove_file(&hook).unwrap();
        if created_directory {
            fs::remove_dir(commit_directory).unwrap();
        }
        panic!("fresh hook preflight blocked: {:?}", new_preflight.blockers);
    });
    let hook_policy = inspect(&fresh_plan).unwrap().assess_recovery().unwrap();
    let observed_hook = hook_policy
        .report()
        .commit_hooks
        .iter()
        .find(|h| h.path.ends_with("elysium-isolated-probe"))
        .unwrap()
        .clone();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o644)).unwrap();
    let mode_error = inspect(&fresh_plan).err();
    fs::remove_file(hook).unwrap();
    if created_directory {
        fs::remove_dir(commit_directory).unwrap();
    }
    assert_eq!(stale_global, Some("stalePreflight"));
    assert_eq!(mode_error, Some("stalePreflight"));
    assert_eq!(observed_hook.mode, 0o755);
    assert!(
        hook_policy
            .report()
            .blockers
            .contains(&"scriptIsolationRequired")
    );
    assert!(!marker.exists());
    checks
        .push("global commit hooks and executable mode invalidate old plans without running hooks");
    assert_eq!(budget.plan_sha256, plan.digest());
    assert_eq!(budget.files, 6);
    assert_eq!(budget.entries, 14);
    assert!(budget.same_filesystem && budget.known_budget_fits);
    assert!(!budget.can_execute);
    assert!(!root.join("backup").exists());
    checks.push("old files plus four APK states fully scanned and budgeted before backup writes");
    // Leave positive free space but just below the combined candidate requirement.
    // This is a capacity shortfall, not a disk-full or write-failure experiment.
    let filler_path = root.join("budget-filler");
    let filler = fs::File::create(&filler_path).unwrap();
    let allocate = budget.available_backup_bytes - budget.required_backup_volume_bytes
        + 2 * budget.backup_allocation_unit;
    assert!(allocate > 0 && allocate <= i64::MAX as u64);
    assert_eq!(
        unsafe { libc::posix_fallocate(filler.as_raw_fd(), 0, allocate as i64) },
        0
    );
    filler.sync_all().unwrap();
    let short = scope.assess_removal(root).unwrap();
    let capture_error = scope.backup_removal(&root.join("insufficient")).err();
    drop(filler);
    fs::remove_file(&filler_path).unwrap(); // restore space before assertions
    assert!(!short.known_budget_fits);
    assert!(
        short
            .blockers
            .contains(&"insufficientCandidateBackupBudget")
    );
    assert_eq!(capture_error, Some("insufficientCandidateBackupBudget"));
    assert!(!root.join("insufficient").exists());
    checks.push("actual allocated capacity shortfall rejected before any backup directory");
    let backup = scope.backup_removal(&root.join("backup")).unwrap();
    let receipt = backup.receipt();
    let expected = if recovery
        .report()
        .blockers
        .contains(&"scriptIsolationRequired")
    {
        "scriptIsolationRequired"
    } else {
        "liveRecoveryUnavailable"
    };
    assert_eq!(recovery.check_candidate_recovery(&backup), Err(expected));
    assert_eq!(
        hook_policy.check_candidate_recovery(&backup),
        Err("backupPlanMismatch")
    );
    checks.push("candidate-only recovery refused and policy cannot consume another plan's backup");
    assert_eq!(receipt.content_bytes, budget.content_bytes);
    assert_eq!(receipt.entries, budget.entries);
    assert_eq!(receipt.files, budget.files);
    checks.push("actual captured bytes and objects agree with old-file budget");
    assert!(!receipt.can_execute);
    assert!(receipt.files > 4);
    checks.push("old package files and APK state durably captured");
    backup.reconstruct(&root.join("restored")).unwrap();
    for file in scope.files() {
        assert_eq!(
            fs::read(root.join("restored").join(file)).unwrap(),
            fs::read(Path::new("/").join(file)).unwrap()
        );
    }
    checks.push("old package contents reconstruct exactly into fresh directory");
    drop(backup);
    assert!(
        Backup::open(
            &root.join("backup"),
            &receipt.manifest_sha256,
            &"b".repeat(64)
        )
        .is_err()
    );
    checks.push("backup refuses a different transaction plan digest");
    fs::write(root.join("plan.json"), serde_json::to_vec(&plan).unwrap()).unwrap();
    fs::write(
        root.join("receipt.json"),
        serde_json::to_vec(&receipt).unwrap(),
    )
    .unwrap();
    let link_package = packages.iter().find(|p| p.name == "dropbear").unwrap();
    let link_plan = Plan {
        action: Action::Remove,
        package: link_package.name.clone(),
        before_fingerprint: plan.before_fingerprint.clone(),
        changes: vec![PlannedChange {
            action: ChangeAction::Remove,
            package: link_package.name.clone(),
            from_version: Some(link_package.version.clone()),
            to_version: None,
        }],
    };
    let link_scope = inspect(&link_plan).unwrap();
    let attribute_fixture = AttributeFixture::install();
    let link_budget = link_scope.assess_removal(root).unwrap();
    assert!(link_budget.symlinks > 0 && link_budget.known_budget_fits && !link_budget.can_execute);
    let link_backup = link_scope
        .backup_removal(&root.join("link-backup"))
        .unwrap();
    let link_receipt = link_backup.receipt();
    drop(attribute_fixture);
    assert_eq!(
        link_receipt.extended_attribute_bytes,
        link_budget.extended_attribute_bytes
    );
    assert!(
        link_receipt.extended_attribute_bytes > 0 && link_budget.restore_attribute_allocation > 0
    );
    assert_eq!(link_receipt.symlinks, link_budget.symlinks);
    assert_eq!(
        link_receipt.link_target_bytes,
        link_budget.link_target_bytes
    );
    assert_eq!(link_receipt.content_bytes, link_budget.content_bytes);
    assert_eq!(link_receipt.files, link_budget.files);
    checks
        .push("real dropbear symlinks are budgeted and durably captured without target traversal");
    link_backup
        .reconstruct(&root.join("link-restored"))
        .unwrap();
    verify_extended_fixture(&root.join("link-restored"));
    checks.push(
        "binary extended attribute persists in backup and restores after original fixture removal",
    );
    assert_eq!(
        verify_reconstructed_objects(&root.join("link-restored"), link_scope.files()),
        link_receipt.symlinks
    );
    assert!(
        link_scope
            .assess_recovery()
            .unwrap()
            .check_candidate_recovery(&link_backup)
            .is_err()
    );
    checks.push("real package symlink targets and attributes reconstruct exactly; recovery authorization stays refused");
    fs::write(
        root.join("link-plan.json"),
        serde_json::to_vec(&link_plan).unwrap(),
    )
    .unwrap();
    fs::write(
        root.join("link-receipt.json"),
        serde_json::to_vec(&link_receipt).unwrap(),
    )
    .unwrap();
    println!(
        "{}",
        serde_json::json!({"status":"PASS", "checks":checks, "scope":scope.report(), "recoveryPolicy":recovery.report(), "commitHookPolicy":hook_policy.report(), "budget":budget, "shortBudget":short, "backup":receipt,"linkBackup":link_receipt,"linkBudget":link_budget, "packageMutation":false})
    );
}
