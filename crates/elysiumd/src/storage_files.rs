//! Bounded directory metadata for the dedicated user files area on shared Data.
use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::ffi::CStr;
use std::os::fd::FromRawFd;

pub(super) const FILES_DIRECTORY: &CStr = c"files";
const MAX_DIRECTORY_BYTES: usize = 1024;
const MAX_DIRECTORY_TOKEN_BYTES: usize = MAX_DIRECTORY_BYTES.div_ceil(3) * 4;
const MAX_ENTRIES: usize = 512;
#[path = "storage_file_page.rs"]
mod page;
pub(crate) use page::{Page, PageError, browse_external_page, browse_user_page};

#[derive(Debug)]
pub(crate) enum FilesError {
    InvalidPath,
    DirectoryNotFound,
    DirectoryTooLarge,
    FileTooLarge,
    Unavailable,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DirectoryListing {
    schema_version: u8,
    entries: Vec<Entry>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    name: String,
    kind: EntryKind,
    size_bytes: Option<u64>,
    directory: Option<String>,
    file: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum EntryKind {
    Directory,
    File,
}

pub(crate) fn browse_user_files(token: Option<&str>) -> Result<DirectoryListing, FilesError> {
    let relative = token.map(decode_relative_path).transpose()?;
    let data = data::open_root().map_err(|_| FilesError::Unavailable)?;
    browse_at(&data, relative.as_deref())
}

fn browse_at(data: &File, relative: Option<&str>) -> Result<DirectoryListing, FilesError> {
    let list = |entries| DirectoryListing {
        schema_version: 1,
        entries,
    };
    let root = match open_user_root(data)? {
        Some(root) => root,
        None if relative.is_none() => return Ok(list(Vec::new())),
        None => return Err(FilesError::DirectoryNotFound),
    };
    let directory = match relative {
        None => root,
        Some(relative) => {
            let path = CString::new(relative).map_err(|_| FilesError::InvalidPath)?;
            open_beneath(&root, &path, libc::O_RDONLY | libc::O_DIRECTORY)
                .map_err(|error| directory_error(&error))?
        }
    };
    let entries = read_entries(&directory, relative)?;
    Ok(list(entries))
}

pub(super) fn open_user_root(data: &File) -> Result<Option<File>, FilesError> {
    let root = match open_beneath(data, FILES_DIRECTORY, libc::O_RDONLY | libc::O_DIRECTORY) {
        Ok(root) => root,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(FilesError::Unavailable),
    };
    let metadata = root.metadata().map_err(|_| FilesError::Unavailable)?;
    if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(FilesError::Unavailable);
    }
    Ok(Some(root))
}

pub(crate) struct UserFile {
    pub file: File,
    pub name: String,
    pub size_bytes: u64,
    pub etag: String,
}

pub(crate) fn open_user_file(token: &str, limit: u64) -> Result<UserFile, FilesError> {
    let relative = decode_relative_path(token)?;
    let data = data::open_root().map_err(|_| FilesError::Unavailable)?;
    let root = open_user_root(&data)?.ok_or(FilesError::DirectoryNotFound)?;
    open_regular_file(&root, &relative, limit)
}

pub(super) fn open_regular_file(
    root: &File,
    relative: &str,
    limit: u64,
) -> Result<UserFile, FilesError> {
    let name = relative.rsplit('/').next().ok_or(FilesError::InvalidPath)?;
    let path = CString::new(relative).map_err(|_| FilesError::InvalidPath)?;
    let handle =
        open_beneath(root, &path, libc::O_PATH).map_err(|error| directory_error(&error))?;
    let before = handle.metadata().map_err(|_| FilesError::Unavailable)?;
    if !before.is_file() || before.nlink() != 1 {
        return Err(FilesError::DirectoryNotFound);
    }
    if before.len() > limit {
        return Err(FilesError::FileTooLarge);
    }
    // Reopen the held inode only after it has been identified as a regular file.
    let descriptor = format!("/proc/self/fd/{}", handle.as_raw_fd());
    let file = File::open(descriptor).map_err(|_| FilesError::Unavailable)?;
    let after = file.metadata().map_err(|_| FilesError::Unavailable)?;
    if (after.dev(), after.ino(), after.nlink(), after.len())
        != (before.dev(), before.ino(), before.nlink(), before.len())
    {
        return Err(FilesError::Unavailable);
    }
    // File writes through the native API publish an immutable inode. The
    // validator changes on replacement, and tracked filesystem metadata
    // changes also force a new full transfer.
    let identity = format!(
        "{}:{}:{}:{}:{}:{}:{}",
        after.dev(),
        after.ino(),
        after.len(),
        after.ctime(),
        after.ctime_nsec(),
        after.mtime(),
        after.mtime_nsec(),
    );
    Ok(UserFile {
        file,
        name: name.to_owned(),
        size_bytes: after.len(),
        etag: format!("\"{}\"", bundle::hex_sha256(identity.as_bytes())),
    })
}

fn read_entries(directory: &File, relative: Option<&str>) -> Result<Vec<Entry>, FilesError> {
    let mut entries = Vec::new();
    // The descriptor is held for the entire enumeration, including each child lookup.
    let descriptor = format!("/proc/self/fd/{}", directory.as_raw_fd());
    let children = fs::read_dir(descriptor).map_err(|_| FilesError::Unavailable)?;
    for (index, child) in children.enumerate() {
        if index >= MAX_ENTRIES {
            return Err(FilesError::DirectoryTooLarge);
        }
        let child = child.map_err(|_| FilesError::Unavailable)?;
        let Ok(name) = child.file_name().into_string() else {
            continue;
        };
        if let Some(entry) = read_entry(directory, relative, name)? {
            entries.push(entry);
        }
    }
    entries.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    Ok(entries)
}

fn read_entry(
    directory: &File,
    relative: Option<&str>,
    name: String,
) -> Result<Option<Entry>, FilesError> {
    if !valid_component(&name) {
        return Ok(None);
    }
    let child = CString::new(name.as_str()).map_err(|_| FilesError::Unavailable)?;
    let handle = match open_beneath(directory, &child, libc::O_PATH) {
        Ok(handle) => handle,
        Err(error) if matches!(directory_error(&error), FilesError::DirectoryNotFound) => {
            return Ok(None);
        }
        Err(_) => return Err(FilesError::Unavailable),
    };
    let metadata = handle.metadata().map_err(|_| FilesError::Unavailable)?;
    let path = relative.map_or_else(|| name.clone(), |parent| format!("{parent}/{name}"));
    if path.len() > MAX_DIRECTORY_BYTES {
        return Ok(None);
    }
    let token = URL_SAFE_NO_PAD.encode(path);
    let (kind, size_bytes, directory, file) = if metadata.is_dir() {
        (EntryKind::Directory, None, Some(token), None)
    } else if metadata.is_file() && metadata.nlink() == 1 {
        (EntryKind::File, Some(metadata.len()), None, Some(token))
    } else {
        return Ok(None);
    };
    Ok(Some(Entry {
        name,
        kind,
        size_bytes,
        directory,
        file,
    }))
}

pub(crate) fn decode_relative_path(token: &str) -> Result<String, FilesError> {
    if token.len() > MAX_DIRECTORY_TOKEN_BYTES {
        return Err(FilesError::InvalidPath);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| FilesError::InvalidPath)?;
    let path = String::from_utf8(bytes).map_err(|_| FilesError::InvalidPath)?;
    if path.len() > MAX_DIRECTORY_BYTES || !path.split('/').all(valid_component) {
        return Err(FilesError::InvalidPath);
    }
    Ok(path)
}

fn valid_component(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !matches!(name, "." | "..")
        && !name.contains(['/', '\\'])
        && !name.chars().any(char::is_control)
}

pub(super) fn open_beneath(parent: &File, path: &CStr, flags: libc::c_int) -> io::Result<File> {
    // open_how is a versioned ABI with reserved values required to be zero.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            parent.as_raw_fd(),
            path.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd as libc::c_int) })
}

fn directory_error(error: &io::Error) -> FilesError {
    match error.raw_os_error() {
        Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP | libc::EXDEV) => {
            FilesError::DirectoryNotFound
        }
        _ => FilesError::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn directory_tokens_reject_ambiguous_or_escaping_paths() {
        let valid = "照片/2026 备份";
        assert_eq!(
            decode_relative_path(&URL_SAFE_NO_PAD.encode(valid)).unwrap(),
            valid
        );
        for path in [
            "",
            "../etc",
            "/etc",
            "photos//old",
            "photos/.",
            "x\\y",
            "x\0y",
        ] {
            assert!(matches!(
                decode_relative_path(&URL_SAFE_NO_PAD.encode(path)),
                Err(FilesError::InvalidPath)
            ));
        }
    }

    #[test]
    fn installed_files_listing_is_read_only_and_omits_links_and_special_entries() {
        let path = std::env::temp_dir().join(format!("elysium-user-files-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        let data = File::open(&path).unwrap();
        assert!(browse_at(&data, None).unwrap().entries.is_empty());
        assert!(!path.join("files").exists());
        let files = path.join("files");
        fs::create_dir(&files).unwrap();
        fs::create_dir(files.join("子目录")).unwrap();
        fs::write(files.join("normal.txt"), b"file bytes").unwrap();
        fs::write(path.join("private.txt"), b"outside").unwrap();
        fs::hard_link(path.join("private.txt"), files.join("hardlink")).unwrap();
        symlink(&path, files.join("outside")).unwrap();
        let listing = serde_json::to_value(browse_at(&data, None).unwrap()).unwrap();
        assert_eq!(listing["entries"].as_array().unwrap().len(), 2);
        assert_eq!(listing["entries"][0]["sizeBytes"], 10);
        assert_eq!(
            listing["entries"][1]["directory"],
            URL_SAFE_NO_PAD.encode("子目录")
        );
        assert!(matches!(
            browse_at(&data, Some("outside")),
            Err(FilesError::DirectoryNotFound)
        ));
        let root = open_user_root(&data).unwrap().unwrap();
        let mut regular = open_regular_file(&root, "normal.txt", 10).unwrap();
        let mut bytes = Vec::new();
        regular.file.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"file bytes");
        assert!(matches!(
            open_regular_file(&root, "normal.txt", 9),
            Err(FilesError::FileTooLarge)
        ));
        for name in ["子目录", "hardlink", "outside", "absent"] {
            assert!(matches!(
                open_regular_file(&root, name, 100),
                Err(FilesError::DirectoryNotFound)
            ));
        }
        fs::remove_dir_all(&path).unwrap();
    }
}
