//! Explicit creation of a user folder within verified shared Data.
use super::storage_files::{FILES_DIRECTORY, decode_relative_path, open_beneath, open_user_root};
use super::*;

#[derive(Debug)]
pub(crate) enum DirectoryError {
    Invalid,
    Absent,
    Exists,
    Busy,
    Unavailable,
}

pub(crate) fn create_user_directory(token: &str) -> Result<serde_json::Value, DirectoryError> {
    let relative = decode_relative_path(token).map_err(|_| DirectoryError::Invalid)?;
    let (parent, name) = relative.rsplit_once('/').unwrap_or(("", relative.as_str()));
    let guard = crate::system_mutation::PersistentData::acquire().map_err(storage_error)?;
    let data = data::open_root().map_err(|_| DirectoryError::Unavailable)?;
    guard.validate().map_err(storage_error)?;
    create_at(&data, token, parent, name)
}

fn create_at(
    data: &File,
    token: &str,
    parent: &str,
    name: &str,
) -> Result<serde_json::Value, DirectoryError> {
    let mut root = open_user_root(data).map_err(|_| DirectoryError::Unavailable)?;
    if root.is_none() && parent.is_empty() {
        if unsafe { libc::mkdirat(data.as_raw_fd(), FILES_DIRECTORY.as_ptr(), 0o700) } != 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(storage_error(error));
            }
        }
        root = open_user_root(data).map_err(|_| DirectoryError::Unavailable)?;
        data.sync_all().map_err(storage_error)?;
    }
    let root = root.ok_or(DirectoryError::Absent)?;
    let parent = if parent.is_empty() {
        root
    } else {
        let path = CString::new(parent).map_err(|_| DirectoryError::Invalid)?;
        open_beneath(&root, &path, libc::O_RDONLY | libc::O_DIRECTORY).map_err(storage_error)?
    };
    let metadata = parent.metadata().map_err(storage_error)?;
    if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(DirectoryError::Absent);
    }
    create_child(&parent, name)?;
    Ok(serde_json::json!({"schemaVersion":1,"directory":token}))
}

fn create_child(parent: &File, name: &str) -> Result<(), DirectoryError> {
    let name = CString::new(name).map_err(|_| DirectoryError::Invalid)?;
    if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
        return Err(storage_error(io::Error::last_os_error()));
    }
    let child =
        open_beneath(parent, &name, libc::O_RDONLY | libc::O_DIRECTORY).map_err(storage_error)?;
    child.sync_all().map_err(storage_error)?;
    parent.sync_all().map_err(storage_error)
}

fn storage_error(error: io::Error) -> DirectoryError {
    match error.raw_os_error() {
        Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP | libc::EXDEV) => DirectoryError::Absent,
        Some(libc::EEXIST) => DirectoryError::Exists,
        Some(libc::EAGAIN) => DirectoryError::Busy,
        _ => DirectoryError::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_folder_and_file_conflicts_preserve_their_contents() {
        let path =
            std::env::temp_dir().join(format!("elysium-create-folder-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        let parent = File::open(&path).unwrap();
        create_at(&parent, "Zmlyc3Q", "", "first").unwrap();
        assert!(path.join("files/first").is_dir());
        assert_eq!(
            fs::metadata(path.join("files")).unwrap().mode() & 0o7777,
            0o700
        );
        create_child(&parent, "folder").unwrap();
        fs::write(path.join("folder/file"), b"preserved").unwrap();
        assert!(matches!(
            create_child(&parent, "folder"),
            Err(DirectoryError::Exists)
        ));
        fs::write(path.join("file"), b"original").unwrap();
        assert!(matches!(
            create_child(&parent, "file"),
            Err(DirectoryError::Exists)
        ));
        assert_eq!(fs::read(path.join("folder/file")).unwrap(), b"preserved");
        assert_eq!(fs::read(path.join("file")).unwrap(), b"original");
        assert_eq!(
            fs::metadata(path.join("folder")).unwrap().mode() & 0o7777,
            0o700
        );
        fs::remove_dir_all(path).unwrap();
    }
}
