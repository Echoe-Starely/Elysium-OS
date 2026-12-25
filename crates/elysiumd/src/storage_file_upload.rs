//! Publish complete user files atomically on the verified shared volume.
use super::*;
use std::os::fd::FromRawFd;

pub(crate) const MAX_UPLOAD_BYTES: u64 = crate::storage_file_policy::MAX_BYTES;
#[path = "storage_upload_reserve_policy.rs"]
mod policy;
#[path = "storage_upload_reservation.rs"]
mod reservations;
pub(crate) fn reserved_upload_bytes() -> Option<u64> {
    reservations::GLOBAL.observed()
}

#[derive(Debug)]
pub(crate) enum UploadError {
    InvalidPath,
    DirectoryAbsent,
    TooLarge,
    Busy,
    Exists,
    InsufficientSpace,
    SpaceReserved,
    ReserveProtected,
    InvalidReserve,
    Interrupted,
    Unavailable,
    Authorization(crate::auth::AuthHttpResponse),
}

pub(crate) fn reserve_application_import(bytes: u64) -> Result<impl Drop, UploadError> {
    let data = data::open_root().map_err(storage_error)?;
    reservations::GLOBAL.acquire_application_import(&data, bytes)
}

pub(crate) fn upload_reserve() -> Result<serde_json::Value, UploadError> {
    let data = data::open_root().map_err(storage_error)?;
    let minimum = policy::read(&data).map_err(storage_error)?;
    Ok(policy::response(minimum))
}

pub(crate) fn set_upload_reserve(minimum: u64) -> Result<serde_json::Value, UploadError> {
    if !policy::valid(minimum) {
        return Err(UploadError::InvalidReserve);
    }
    let guard = crate::system_mutation::PersistentData::acquire().map_err(storage_error)?;
    let data = data::open_root().map_err(storage_error)?;
    guard.validate().map_err(storage_error)?;
    reservations::GLOBAL.set_floor(&data, minimum)?;
    Ok(policy::response(minimum))
}

pub(crate) fn save_user_file(
    token: &str,
    length: u64,
    input: &mut impl Read,
    authorize: impl FnOnce() -> Result<(), crate::auth::AuthHttpResponse>,
) -> Result<serde_json::Value, UploadError> {
    use super::storage_files::{FILES_DIRECTORY, decode_relative_path, open_user_root};

    if length > MAX_UPLOAD_BYTES {
        return Err(UploadError::TooLarge);
    }
    let relative = decode_relative_path(token).map_err(|_| UploadError::InvalidPath)?;
    let (parent, name) = relative.rsplit_once('/').unwrap_or(("", relative.as_str()));
    let name = CString::new(name).map_err(|_| UploadError::InvalidPath)?;
    let data = data::open_root().map_err(storage_error)?;
    let root = open_user_root(&data).map_err(|_| UploadError::Unavailable)?;
    let directory = match (root, parent.is_empty()) {
        (Some(root), true) => Some(root),
        (Some(root), false) => Some(open_upload_directory(&root, parent)?),
        (None, true) => None,
        (None, false) => return Err(UploadError::DirectoryAbsent),
    };
    let staging = directory.as_ref().unwrap_or(&data);
    let pending =
        write_pending_with_registry(staging, &data, length, input, &reservations::GLOBAL)?;
    // Coordinate only the publication with Data maintenance and slot mutation.
    let guard = crate::system_mutation::PersistentData::acquire().map_err(storage_error)?;
    authorize().map_err(UploadError::Authorization)?;
    let current_data = data::open_root().map_err(storage_error)?;
    let mut current_root = open_user_root(&current_data).map_err(|_| UploadError::Unavailable)?;
    if current_root.is_none() && directory.is_none() {
        same_directory(&data, &current_data)?;
        if unsafe { libc::mkdirat(current_data.as_raw_fd(), FILES_DIRECTORY.as_ptr(), 0o700) } != 0
        {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(storage_error(error));
            }
        }
        current_root = open_user_root(&current_data).map_err(|_| UploadError::Unavailable)?;
    }
    let mut target = current_root.ok_or(UploadError::DirectoryAbsent)?;
    if !parent.is_empty() {
        target = open_upload_directory(&target, parent)?;
    }
    if let Some(original) = directory {
        same_directory(&original, &target)?;
    } else {
        same_directory(&data, &current_data)?;
    }
    guard.validate().map_err(storage_error)?;
    publish(&pending, &target, &name)?;
    target.sync_all().map_err(storage_error)?;
    current_data.sync_all().map_err(storage_error)?;
    Ok(serde_json::json!({"schemaVersion":1,"bytes":length,"file":token}))
}

fn publish(pending: &File, target: &File, name: &std::ffi::CStr) -> Result<(), UploadError> {
    if unsafe {
        libc::linkat(
            pending.as_raw_fd(),
            c"".as_ptr(),
            target.as_raw_fd(),
            name.as_ptr(),
            libc::AT_EMPTY_PATH,
        )
    } != 0
    {
        return Err(storage_error(io::Error::last_os_error()));
    }
    Ok(())
}

fn open_upload_directory(root: &File, path: &str) -> Result<File, UploadError> {
    let name = CString::new(path).map_err(|_| UploadError::InvalidPath)?;
    let directory =
        super::storage_files::open_beneath(root, &name, libc::O_RDONLY | libc::O_DIRECTORY)
            .map_err(|error| match error.raw_os_error() {
                Some(libc::ENOENT | libc::ENOTDIR | libc::EXDEV | libc::ELOOP) => {
                    UploadError::DirectoryAbsent
                }
                _ => storage_error(error),
            })?;
    let metadata = directory.metadata().map_err(storage_error)?;
    if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(UploadError::DirectoryAbsent);
    }
    Ok(directory)
}

fn same_directory(original: &File, current: &File) -> Result<(), UploadError> {
    let original = original.metadata().map_err(storage_error)?;
    let current = current.metadata().map_err(storage_error)?;
    if (original.dev(), original.ino()) != (current.dev(), current.ino()) {
        return Err(UploadError::DirectoryAbsent);
    }
    Ok(())
}

#[cfg(test)]
fn write_pending(
    directory: &File,
    length: u64,
    input: &mut impl Read,
) -> Result<File, UploadError> {
    write_pending_with_registry(directory, directory, length, input, &reservations::GLOBAL)
}
fn write_pending_with_registry(
    directory: &File,
    data: &File,
    mut remaining: u64,
    input: &mut impl Read,
    registry: &reservations::Registry,
) -> Result<File, UploadError> {
    // Keep credit through receiving and sync. After sync, the file's allocation
    // is already reflected in free space even before its name is published.
    let _reservation = registry.acquire(directory, data, remaining)?;
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            c".".as_ptr(),
            libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
            0o600 as libc::mode_t,
        )
    };
    if fd < 0 {
        return Err(storage_error(io::Error::last_os_error()));
    }
    let mut pending = unsafe { File::from_raw_fd(fd) };
    let mut bytes = [0; crate::storage_file_policy::BUFFER_BYTES];
    while remaining != 0 {
        let chunk = remaining.min(bytes.len() as u64) as usize;
        input
            .read_exact(&mut bytes[..chunk])
            .map_err(|_| UploadError::Interrupted)?;
        pending.write_all(&bytes[..chunk]).map_err(storage_error)?;
        remaining -= chunk as u64;
    }
    pending.sync_all().map_err(storage_error)?;
    Ok(pending)
}

fn storage_error(error: io::Error) -> UploadError {
    match error.kind() {
        io::ErrorKind::AlreadyExists => UploadError::Exists,
        io::ErrorKind::WouldBlock => UploadError::Busy,
        io::ErrorKind::StorageFull => UploadError::InsufficientSpace,
        _ => UploadError::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn partial_upload_is_unnamed_and_complete_publication_never_replaces_a_file() {
        let path = std::env::temp_dir().join(format!("elysium-file-upload-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        let directory = File::open(&path).unwrap();
        assert!(matches!(
            write_pending(&directory, 8, &mut Cursor::new(b"short")),
            Err(UploadError::Interrupted)
        ));
        assert_eq!(fs::read_dir(&path).unwrap().count(), 0);
        let pending = write_pending(&directory, 7, &mut Cursor::new(b"payload")).unwrap();
        assert_eq!(fs::read_dir(&path).unwrap().count(), 0);
        publish(&pending, &directory, c"file.txt").unwrap();
        let another = write_pending(&directory, 7, &mut Cursor::new(b"another")).unwrap();
        assert!(matches!(
            publish(&another, &directory, c"file.txt"),
            Err(UploadError::Exists)
        ));
        assert_eq!(fs::read(path.join("file.txt")).unwrap(), b"payload");
        let meta = fs::metadata(path.join("file.txt")).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o600);
        assert_eq!(meta.nlink(), 1);
        fs::remove_dir_all(path).unwrap();
    }
}
