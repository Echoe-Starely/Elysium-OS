//! Separate disposable execution disk. Never formats or opens a host disk.
//! The product writer and final disk layout remain disabled/undecided.
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::Path,
};

const ROOT: &str = "/tmp/elysium-package-candidate/rootfs";
const BYTES: u64 = 128 * 1024 * 1024;

pub fn enabled() -> bool {
    std::env::var("ELYSIUM_DURABLE_CANDIDATE").as_deref() == Ok("1")
}
fn guard() -> Result<(), String> {
    if !enabled() || std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu") {
        return Err("durable candidate requires disposable test opt-in".into());
    }
    Ok(())
}
pub(super) fn device() -> Result<File, String> {
    guard()?;
    let mut found = None;
    for entry in fs::read_dir("/sys/block").map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let name = name.to_str().ok_or("invalid block identity")?;
        if !name.starts_with("vd") || !name.bytes().all(|c| c.is_ascii_lowercase()) {
            continue;
        }
        if fs::read_to_string(entry.path().join("serial"))
            .map_err(|e| e.to_string())?
            .trim()
            != "ely-execution"
        {
            continue;
        }
        if found.is_some()
            || fs::read_to_string(entry.path().join("size"))
                .map_err(|e| e.to_string())?
                .trim()
                != "524288"
        {
            return Err("execution disk identity ambiguous or wrong size".into());
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(format!("/dev/{name}"))
            .map_err(|e| e.to_string())?;
        let meta = file.metadata().map_err(|e| e.to_string())?;
        let expected = fs::read_to_string(entry.path().join("dev")).map_err(|e| e.to_string())?;
        if !meta.file_type().is_block_device()
            || expected.trim()
                != format!("{}:{}", libc::major(meta.rdev()), libc::minor(meta.rdev()))
        {
            return Err("execution block node mismatch".into());
        }
        found = Some(file);
    }
    found.ok_or_else(|| "disposable execution disk missing".into())
}
pub fn create() -> Result<Value, String> {
    let prepared = super::execution_image::create()?;
    // Only a freshly formatted fixture with the single empty lost+found is accepted.
    let names: Vec<_> = fs::read_dir(ROOT)
        .map_err(|e| e.to_string())?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    if names.len() != 1 || names[0] != "lost+found" {
        return Err("execution fixture is not fresh".into());
    }
    fs::remove_dir(format!("{ROOT}/lost+found")).map_err(|e| e.to_string())?;
    fs::set_permissions(ROOT, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    let mut storage = inspect(false)?;
    storage["productPreparation"] = prepared;
    Ok(storage)
}
pub fn inspect(readonly: bool) -> Result<Value, String> {
    let registered = super::execution_image::inspect(readonly)?;
    let root = File::open(ROOT).map_err(|e| e.to_string())?;
    let meta = root.metadata().map_err(|e| e.to_string())?;
    if meta.mode() & 0o7777 != 0o700 {
        return Err("execution root is not selected private disk".into());
    }
    for external in [
        "/",
        "/tmp",
        "/root/package-candidate-store",
        "/root/package-candidate-backing",
    ] {
        if Path::new(external).exists()
            && fs::metadata(external).map_err(|e| e.to_string())?.dev() == meta.dev()
        {
            return Err("execution disk shares external or recovery filesystem".into());
        }
    }
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let mut flags: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(root.as_raw_fd(), &mut stat) } != 0
        || unsafe { libc::fstatvfs(root.as_raw_fd(), &mut flags) } != 0
    {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let capacity = stat
        .f_blocks
        .checked_mul(u64::try_from(i128::from(stat.f_bsize)).map_err(|_| "invalid block size")?)
        .ok_or("capacity overflow")?;
    let required = libc::ST_NOSUID | libc::ST_NODEV;
    if i128::from(stat.f_type) != i128::from(libc::EXT4_SUPER_MAGIC)
        || !(112 * 1024 * 1024..BYTES).contains(&capacity)
        || stat.f_files != 16384
        || flags.f_flag & required != required
        || (flags.f_flag & libc::ST_RDONLY != 0) != readonly
        || (flags.f_flag & libc::ST_NOEXEC != 0) != readonly
    {
        return Err(format!(
            "execution filesystem bounds or flags changed: type={}, bytes={capacity}, inodes={}, flags={}, readonly={readonly}",
            stat.f_type, stat.f_files, flags.f_flag
        ));
    }
    Ok(
        json!({"scope":"disposableCandidateExt4Only","registered":registered,"diskBytes":BYTES,"capacityBytes":capacity,
        "capacityInodes":stat.f_files,"availableBytes":stat.f_bavail * stat.f_bsize as u64,
        "availableInodes":stat.f_ffree,"readonly":readonly,"fullTransactionBudget":false,"canExecute":false}),
    )
}
/// Reject a stopped failed candidate while retaining its original evidence.
/// This fixed test disk is never remounted writable by this helper.
pub fn quarantine() -> Result<Value, String> {
    inspect(false)?;
    let root = File::open(ROOT).map_err(|e| e.to_string())?;
    if unsafe { libc::syncfs(root.as_raw_fd()) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    if unsafe {
        libc::mount(
            std::ptr::null(),
            c"/tmp/elysium-package-candidate/rootfs".as_ptr(),
            std::ptr::null(),
            libc::MS_REMOUNT
                | libc::MS_RDONLY
                | libc::MS_NOSUID
                | libc::MS_NODEV
                | libc::MS_NOEXEC
                | libc::MS_NOATIME,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().to_string());
    }
    verify_quarantine()
}

/// Verify an already read-only failed tree without ever reopening it writable.
pub fn verify_quarantine() -> Result<Value, String> {
    let storage = inspect(true)?;
    let error = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(format!("{ROOT}/quarantine-must-not-write"))
        .err();
    if error.and_then(|e| e.raw_os_error()) != Some(libc::EROFS) {
        return Err("failed candidate quarantine remained writable".into());
    }
    Ok(
        json!({"scope":"disposableFailedCandidateQuarantineOnly","storage":storage,
        "readonlyWriteRejected":true,"canExecute":false}),
    )
}

/// Caller has stopped and removed every candidate workload cgroup. No resume.
pub fn observe(mode: &str, plan: &str) -> Result<Value, String> {
    guard()?;
    if !["before", "rejected-before", "after"].contains(&mode) {
        return Err("unknown execution observation".into());
    }
    let reopened = mode == "after";
    let readonly = mode != "before";
    if reopened {
        fs::create_dir("/tmp/elysium-package-candidate").map_err(|e| e.to_string())?;
        fs::set_permissions(
            "/tmp/elysium-package-candidate",
            fs::Permissions::from_mode(0o700),
        )
        .map_err(|e| e.to_string())?;
        fs::create_dir(ROOT).map_err(|e| e.to_string())?;
        fs::set_permissions(ROOT, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
        super::execution_image::reopen(plan)?;
    }
    let storage = inspect(readonly)?;
    let root = File::open(ROOT).map_err(|e| e.to_string())?;
    if !reopened && unsafe { libc::syncfs(root.as_raw_fd()) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    // Independently validate no-follow bounded APK state; then expose the fixed
    // test's four APK hashes plus network configuration for host comparison.
    let ((hashes, tree), assignment) = super::execution_image::with_plan(plan, readonly, || {
        let _state = elysiumd::package_candidate_state::CandidateState::capture(Path::new(ROOT))
            .map_err(|e| e.to_string())?;
        let hashes = super::candidate::hashes(ROOT)?;
        let tree = elysiumd::package_candidate_tree::observe(Path::new(ROOT), plan.to_owned())
            .map_err(str::to_owned)?;
        Ok((hashes, tree))
    })?;
    if readonly {
        let error = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(format!("{ROOT}/must-not-write"))
            .err();
        if error.and_then(|e| e.raw_os_error()) != Some(libc::EROFS) {
            return Err("reopened execution root was writable".into());
        }
    }
    if reopened {
        drop(root);
        if unsafe { libc::umount2(c"/tmp/elysium-package-candidate/rootfs".as_ptr(), 0) } != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        fs::remove_dir(ROOT).map_err(|e| e.to_string())?;
    }
    Ok(
        json!({"scope":"disposableDurableCandidateObservationOnly","storage":storage,"stateHashes":hashes,"tree":tree,"assignment":assignment,
        "acknowledgedSync":!reopened,"readonlyWriteRejected":readonly,"canExecute":false}),
    )
}
