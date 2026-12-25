//! Atomic moves within the installed user files area, without replacing data.
use super::storage_files::{decode_relative_path, open_beneath, open_user_root};
use super::*;

#[derive(Debug)]
pub(crate) enum MoveError {
    Invalid,
    Absent,
    Exists,
    Busy,
    Unavailable,
}

pub(crate) fn move_user_entry(
    source: &str,
    destination: &str,
) -> Result<serde_json::Value, MoveError> {
    let old = decode_relative_path(source).map_err(|_| MoveError::Invalid)?;
    let new = decode_relative_path(destination).map_err(|_| MoveError::Invalid)?;
    if old == new {
        return Err(MoveError::Invalid);
    }
    let guard = crate::system_mutation::PersistentData::acquire().map_err(storage_error)?;
    let data = data::open_root().map_err(|_| MoveError::Unavailable)?;
    let root = open_user_root(&data)
        .map_err(|_| MoveError::Unavailable)?
        .ok_or(MoveError::Absent)?;
    if unsafe { libc::flock(root.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(storage_error(io::Error::last_os_error()));
    }
    guard.validate().map_err(storage_error)?;
    move_at(&root, &old, &new)?;
    Ok(serde_json::json!({"schemaVersion":1,"source":source,"destination":destination}))
}

fn move_at(root: &File, source: &str, destination: &str) -> Result<(), MoveError> {
    let path = CString::new(source).map_err(|_| MoveError::Invalid)?;
    let original = open_beneath(root, &path, libc::O_PATH).map_err(storage_error)?;
    let metadata = original.metadata().map_err(storage_error)?;
    if !(metadata.is_dir() || metadata.is_file() && metadata.nlink() == 1) {
        return Err(MoveError::Absent);
    }
    let (old_parent, old_name) = parent_and_name(root, source)?;
    let (new_parent, new_name) = parent_and_name(root, destination)?;
    if unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            old_parent.as_raw_fd(),
            old_name.as_ptr(),
            new_parent.as_raw_fd(),
            new_name.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(storage_error(io::Error::last_os_error()));
    }
    old_parent.sync_all().map_err(storage_error)?;
    new_parent.sync_all().map_err(storage_error)
}

pub(super) fn parent_and_name(root: &File, relative: &str) -> Result<(File, CString), MoveError> {
    let (parent, name) = relative.rsplit_once('/').unwrap_or(("", relative));
    let name = CString::new(name).map_err(|_| MoveError::Invalid)?;
    let directory = if parent.is_empty() {
        root.try_clone().map_err(storage_error)?
    } else {
        let path = CString::new(parent).map_err(|_| MoveError::Invalid)?;
        open_beneath(root, &path, libc::O_RDONLY | libc::O_DIRECTORY).map_err(storage_error)?
    };
    let metadata = directory.metadata().map_err(storage_error)?;
    if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(MoveError::Absent);
    }
    Ok((directory, name))
}

fn storage_error(error: io::Error) -> MoveError {
    match error.raw_os_error() {
        Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP | libc::EXDEV) => MoveError::Absent,
        Some(libc::EEXIST | libc::ENOTEMPTY) => MoveError::Exists,
        Some(libc::EINVAL) => MoveError::Invalid,
        Some(libc::EAGAIN) => MoveError::Busy,
        _ => MoveError::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moves_keep_bytes_and_conflicts_keep_both_original_entries() {
        let path = std::env::temp_dir().join(format!("elysium-file-move-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        fs::create_dir(path.join("folder")).unwrap();
        fs::write(path.join("before.txt"), b"original bytes").unwrap();
        fs::write(path.join("existing.txt"), b"preserved destination").unwrap();
        let root = File::open(&path).unwrap();
        assert!(matches!(
            move_at(&root, "before.txt", "existing.txt"),
            Err(MoveError::Exists)
        ));
        assert_eq!(
            fs::read(path.join("before.txt")).unwrap(),
            b"original bytes"
        );
        assert_eq!(
            fs::read(path.join("existing.txt")).unwrap(),
            b"preserved destination"
        );
        move_at(&root, "before.txt", "folder/after.txt").unwrap();
        assert!(!path.join("before.txt").exists());
        assert_eq!(
            fs::read(path.join("folder/after.txt")).unwrap(),
            b"original bytes"
        );
        move_at(&root, "folder", "renamed").unwrap();
        assert_eq!(
            fs::read(path.join("renamed/after.txt")).unwrap(),
            b"original bytes"
        );
        fs::remove_dir_all(path).unwrap();
    }
}
