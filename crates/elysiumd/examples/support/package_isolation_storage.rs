//! Disposable candidate capacity, independent of the persistent recovery disk.
//! This test mount is not a product storage layout or an allocation guarantee.
use serde_json::{Value, json};
use std::{fs, io::Write, os::fd::AsRawFd, os::unix::fs::MetadataExt, path::Path};

const ROOT: &str = "/tmp/elysium-package-candidate/rootfs";
const BYTES: u64 = 128 * 1024 * 1024;
const INODES: u64 = 16384;

pub fn create() -> Result<Value, String> {
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu") {
        return Err("candidate storage requires disposable guest".into());
    }
    let metadata = fs::symlink_metadata(ROOT).map_err(|e| e.to_string())?;
    if !metadata.is_dir()
        || metadata.uid() != 0
        || metadata.mode() & 0o7777 != 0o700
        || fs::read_dir(ROOT)
            .map_err(|e| e.to_string())?
            .next()
            .is_some()
    {
        return Err("candidate mountpoint must be new, empty and private".into());
    }
    if super::durable::enabled() {
        return super::durable::create();
    }
    if unsafe {
        libc::mount(
            c"tmpfs".as_ptr(),
            c"/tmp/elysium-package-candidate/rootfs".as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_STRICTATIME,
            c"mode=0700,size=128m,nr_inodes=16384".as_ptr().cast(),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().to_string());
    }
    // The mount remains for subsequent isolated install/upgrade/remove stages.
    // It is owned by this disposable guest; no existing mount is reconfigured.
    inspect()
}

pub fn inspect() -> Result<Value, String> {
    if super::durable::enabled() {
        return super::durable::inspect(false);
    }
    let root = fs::File::open(ROOT).map_err(|e| e.to_string())?;
    let root_device = root.metadata().map_err(|e| e.to_string())?.dev();
    if root_device == fs::metadata("/tmp").map_err(|e| e.to_string())?.dev() {
        return Err("candidate must have its own filesystem".into());
    }
    if Path::new("/root/package-candidate-store").exists()
        && root_device
            == fs::metadata("/root/package-candidate-store")
                .map_err(|e| e.to_string())?
                .dev()
    {
        return Err("candidate shares recovery storage".into());
    }
    capacity(&root)
}

fn capacity(root: &fs::File) -> Result<Value, String> {
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(root.as_raw_fd(), &mut stat) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let unit =
        u64::try_from(i128::from(stat.f_bsize)).map_err(|_| "invalid candidate block size")?;
    let capacity = stat
        .f_blocks
        .checked_mul(unit)
        .ok_or("candidate capacity overflow")?;
    let available = stat
        .f_bavail
        .checked_mul(unit)
        .ok_or("candidate capacity overflow")?;
    if i128::from(stat.f_type) != i128::from(libc::TMPFS_MAGIC)
        || capacity != BYTES
        || stat.f_files != INODES
    {
        return Err("candidate storage capacity changed".into());
    }
    Ok(
        json!({"scope":"disposableCandidateTmpfsOnly","capacityBytes":capacity,
        "capacityInodes":stat.f_files,"availableBytes":available,"availableInodes":stat.f_ffree,
        "fullTransactionBudget":false}),
    )
}

/// Controlled post-commit hook workload, inside the already confined root only.
pub fn fill(mode: &str) -> Result<Value, String> {
    if !["bytes", "inodes"].contains(&mode) {
        return Err("unsupported storage exhaustion".into());
    }
    if std::env::var("IPKG_INSTROOT").as_deref() != Ok("/")
        || !fs::read_to_string("/proc/self/status")
            .map_err(|e| e.to_string())?
            .contains("Seccomp:\t2")
    {
        return Err("storage workload requires candidate jail".into());
    }
    capacity(&fs::File::open("/").map_err(|e| e.to_string())?)?;
    fs::create_dir("/tmp/elysium-storage-fill").map_err(|e| e.to_string())?;
    if mode == "inodes" {
        for index in 0..=INODES {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(format!("/tmp/elysium-storage-fill/{index}"))
            {
                Ok(file) => drop(file),
                Err(error) if error.raw_os_error() == Some(libc::ENOSPC) => {
                    return Ok(json!({"controlledInodeFillReachedEnospc":true}));
                }
                Err(error) => return Err(error.to_string()),
            }
        }
        return Err("candidate exceeded configured inode capacity".into());
    }
    let chunk = vec![0u8; 1024 * 1024];
    for index in 0..=128 {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(format!("/tmp/elysium-storage-fill/{index}"))
            .map_err(|e| e.to_string())?;
        if let Err(error) = file.write_all(&chunk) {
            if error.raw_os_error() == Some(libc::ENOSPC) {
                return Ok(json!({"controlledFillReachedEnospc":true}));
            }
            return Err(error.to_string());
        }
    }
    Err("candidate exceeded its configured storage capacity".into())
}

/// Independent parent check while the failed tree is still full, before discard.
pub fn verify_full(mode: &str) -> Result<(), String> {
    let report = inspect()?;
    if mode == "inodes" {
        if report["availableInodes"] != 0 {
            return Err("candidate inode capacity not exhausted".into());
        }
        let error = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(format!("{ROOT}/tmp/supervisor-enospc-check"))
            .err();
        if error.and_then(|e| e.raw_os_error()) != Some(libc::ENOSPC) {
            return Err("candidate inode creation did not return ENOSPC".into());
        }
        return Ok(());
    }
    if mode != "bytes" {
        return Err("unsupported storage verification mode".into());
    }
    if report["availableBytes"] != 0 {
        return Err("candidate did not exhaust its storage".into());
    }
    let path = format!("{ROOT}/tmp/supervisor-enospc-check");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| e.to_string())?;
    if file.write_all(b"x").err().and_then(|e| e.raw_os_error()) != Some(libc::ENOSPC) {
        return Err("candidate full-volume write was not rejected with ENOSPC".into());
    }
    Ok(())
}

pub fn discard() -> Result<(), String> {
    inspect()?;
    // A normal unmount must succeed after cgroup cleanup. Never force/lazy
    // unmount a busy candidate and never recursively delete through a mount.
    if unsafe { libc::umount2(c"/tmp/elysium-package-candidate/rootfs".as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    fs::remove_dir(ROOT).map_err(|e| e.to_string())
}
