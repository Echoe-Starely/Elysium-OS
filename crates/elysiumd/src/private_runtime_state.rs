//! Private descriptor-bound state records shared by boot and container services.
use super::*;
use std::os::fd::FromRawFd;

pub(super) fn replace(directory: &File, name: &std::ffi::CStr, bytes: &[u8]) -> io::Result<()> {
    let temporary = CString::new(format!(
        "{}-{}.incoming",
        name.to_string_lossy(),
        std::process::id()
    ))
    .unwrap();
    replace_from(directory, name, &temporary, bytes)
}

// The caller serializes stale-file cleanup and replacement for this directory.
pub(crate) fn replace_recoverable(
    directory: &File,
    name: &std::ffi::CStr,
    temporary: &std::ffi::CStr,
    bytes: &[u8],
) -> io::Result<()> {
    if existing_record(directory, temporary)?
        && unsafe { libc::unlinkat(directory.as_raw_fd(), temporary.as_ptr(), 0) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    replace_from(directory, name, temporary, bytes)
}

fn existing_record(directory: &File, name: &std::ffi::CStr) -> io::Result<bool> {
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd >= 0 {
        let existing = unsafe { File::from_raw_fd(fd) };
        let meta = existing.metadata()?;
        if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o7777 != 0o600 || meta.nlink() != 1
        {
            return Err(refused("untrusted private state record"));
        }
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::NotFound {
        Ok(false)
    } else {
        Err(error)
    }
}
fn replace_from(
    directory: &File,
    name: &std::ffi::CStr,
    temporary: &std::ffi::CStr,
    bytes: &[u8],
) -> io::Result<()> {
    existing_record(directory, name)?;
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            temporary.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let result = (|| {
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(bytes)?;
        file.sync_all()?;
        if unsafe {
            libc::renameat(
                directory.as_raw_fd(),
                temporary.as_ptr(),
                directory.as_raw_fd(),
                name.as_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        directory.sync_all()
    })();
    if result.is_err() {
        unsafe { libc::unlinkat(directory.as_raw_fd(), temporary.as_ptr(), 0) };
    }
    result
}

/// Bounded reads never follow links or wait on FIFOs in a private directory.
pub(super) fn read(directory: &File, name: &std::ffi::CStr) -> io::Result<Option<Vec<u8>>> {
    read_bounded(directory, name, 1024)
}
pub(crate) fn read_bounded(
    directory: &File,
    name: &std::ffi::CStr,
    limit: u64,
) -> io::Result<Option<Vec<u8>>> {
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let error = io::Error::last_os_error();
        return if error.kind() == io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(error)
        };
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != 0
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
        || meta.len() > limit
    {
        return Err(refused("untrusted private state record"));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit || bytes.len() as u64 != meta.len() {
        return Err(refused("private state record changed"));
    }
    Ok(Some(bytes))
}
