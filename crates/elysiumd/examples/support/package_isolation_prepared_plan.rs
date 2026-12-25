//! Sealed plan transport for a child of the live preparation callback.
//! Disposable probe transport, not an independently reusable authorization.
use elysiumd::package_transaction::Plan;
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{fs::MetadataExt, process::CommandExt},
    },
    process::Command,
};
const SEALS: i32 = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
fn decode(file: &mut File, expected: &str) -> io::Result<Plan> {
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 0
        || meta.len() == 0
        || meta.len() > 65536
        || unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) } != SEALS
    {
        return Err(io::Error::other("unsealed or invalid plan transport"));
    }
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    file.take(65537).read_to_end(&mut bytes)?;
    let plan: Plan = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    plan.validate().map_err(io::Error::other)?;
    if plan.digest() != expected {
        return Err(io::Error::other("transport plan differs"));
    }
    Ok(plan)
}
pub fn prepare(plan: &Plan, command: &mut Command) -> io::Result<File> {
    plan.validate().map_err(io::Error::other)?;
    let bytes = serde_json::to_vec(plan).map_err(io::Error::other)?;
    if bytes.len() > 65536 {
        return Err(io::Error::other("plan transport too large"));
    }
    let fd = unsafe {
        libc::memfd_create(
            c"elysium-prepared-plan".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(&bytes)?;
    if decode(&mut file, &plan.digest()).is_ok() {
        return Err(io::Error::other("unsealed transport accepted"));
    }
    if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, SEALS) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if file
        .write_all(b"changed")
        .err()
        .and_then(|e| e.raw_os_error())
        != Some(libc::EPERM)
        || file.set_len(0).err().and_then(|e| e.raw_os_error()) != Some(libc::EPERM)
        || decode(&mut file, &"0".repeat(64)).is_ok()
    {
        return Err(io::Error::other("plan transport immutability not enforced"));
    }
    decode(&mut file, &plan.digest())?;
    command.arg(fd.to_string());
    // Clear CLOEXEC only in this owned child; all other inherited descriptors
    // retain their defaults. No allocation or locks in the pre-exec callback.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    Ok(file)
}
pub fn receive(raw: &str, expected: &str) -> Result<Plan, String> {
    let fd: i32 = raw.parse().map_err(|_| "invalid plan descriptor")?;
    if fd <= 2 {
        return Err("plan descriptor must not be standard IO".into());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    decode(&mut file, expected).map_err(|e| e.to_string())
}
