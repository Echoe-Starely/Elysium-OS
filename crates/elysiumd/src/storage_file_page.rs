//! Bounded, sorted directory pages with stateless continuation positions.
use super::*;
use std::collections::BTreeSet;
const PAGE_SIZE: usize = 128;
const MAX_SCANNED_NAMES: usize = 16384;
const MAX_CURSOR_BYTES: usize = 1024;
#[derive(Debug)]
pub(crate) enum PageError {
    Files(FilesError),
    Changed,
    InvalidCursor,
}
impl From<FilesError> for PageError {
    fn from(error: FilesError) -> Self {
        Self::Files(error)
    }
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Page {
    schema_version: u8,
    entries: Vec<Entry>,
    revision: String,
    next_cursor: Option<String>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    after: String,
    revision: String,
    directory: String,
}
fn hash_valid(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
}
fn parse_cursor(token: Option<&str>) -> Result<Option<Cursor>, PageError> {
    let Some(token) = token else { return Ok(None) };
    if token.len() > MAX_CURSOR_BYTES {
        return Err(PageError::InvalidCursor);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| PageError::InvalidCursor)?;
    let value: Cursor = serde_json::from_slice(&bytes).map_err(|_| PageError::InvalidCursor)?;
    if !valid_component(&value.after)
        || !hash_valid(&value.revision)
        || !hash_valid(&value.directory)
    {
        return Err(PageError::InvalidCursor);
    }
    Ok(Some(value))
}
fn revision(directory: &File) -> Result<String, FilesError> {
    let meta = directory.metadata().map_err(|_| FilesError::Unavailable)?;
    let data = serde_json::to_vec(&(
        meta.dev(),
        meta.ino(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
        meta.len(),
    ))
    .map_err(|_| FilesError::Unavailable)?;
    Ok(bundle::hex_sha256(&data))
}
pub(crate) fn browse_user_page(
    token: Option<&str>,
    cursor: Option<&str>,
) -> Result<Page, PageError> {
    let relative = token.map(decode_relative_path).transpose()?;
    let data = data::open_root().map_err(|_| FilesError::Unavailable)?;
    let Some(root) = open_user_root(&data)? else {
        if relative.is_some() {
            return Err(FilesError::DirectoryNotFound.into());
        }
        if cursor.is_some() {
            return Err(PageError::Changed);
        }
        return Ok(Page {
            schema_version: 1,
            entries: Vec::new(),
            revision: bundle::hex_sha256(b"files-area-absent"),
            next_cursor: None,
        });
    };
    let directory = match relative.as_deref() {
        None => root,
        Some(path) => open_beneath(
            &root,
            &CString::new(path).map_err(|_| FilesError::InvalidPath)?,
            libc::O_RDONLY | libc::O_DIRECTORY,
        )
        .map_err(|error| directory_error(&error))?,
    };
    page_at(&directory, relative.as_deref(), cursor)
}
pub(crate) fn browse_external_page(
    root: &File,
    token: Option<&str>,
    cursor: Option<&str>,
    scope: &str,
) -> Result<Page, PageError> {
    let relative = token.map(decode_relative_path).transpose()?;
    let directory = match relative.as_deref() {
        None => root.try_clone().map_err(|_| FilesError::Unavailable)?,
        Some(path) => open_beneath(
            root,
            &CString::new(path).map_err(|_| FilesError::InvalidPath)?,
            libc::O_RDONLY | libc::O_DIRECTORY,
        )
        .map_err(|error| directory_error(&error))?,
    };
    let binding = bundle::hex_sha256(
        &serde_json::to_vec(&(scope, relative.as_deref().unwrap_or("")))
            .map_err(|_| FilesError::Unavailable)?,
    );
    page_at_bound(&directory, relative.as_deref(), cursor, binding)
}

fn page_at(
    directory: &File,
    relative: Option<&str>,
    cursor: Option<&str>,
) -> Result<Page, PageError> {
    page_at_bound(
        directory,
        relative,
        cursor,
        bundle::hex_sha256(relative.unwrap_or("").as_bytes()),
    )
}

fn page_at_bound(
    directory: &File,
    relative: Option<&str>,
    cursor: Option<&str>,
    binding: String,
) -> Result<Page, PageError> {
    let cursor = parse_cursor(cursor)?;
    let before = revision(directory)?;
    if let Some(cursor) = cursor.as_ref() {
        if cursor.directory != binding {
            return Err(PageError::InvalidCursor);
        }
        if cursor.revision != before {
            return Err(PageError::Changed);
        }
    }
    let mut names = BTreeSet::new();
    for (index, child) in fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))
        .map_err(|_| FilesError::Unavailable)?
        .enumerate()
    {
        if index >= MAX_SCANNED_NAMES {
            return Err(FilesError::DirectoryTooLarge.into());
        }
        let child = child.map_err(|_| FilesError::Unavailable)?;
        let Ok(name) = child.file_name().into_string() else {
            continue;
        };
        if !valid_component(&name) || cursor.as_ref().is_some_and(|cursor| name <= cursor.after) {
            continue;
        }
        names.insert(name);
        if names.len() > PAGE_SIZE + 1 {
            names.pop_last();
        }
    }
    let more = names.len() > PAGE_SIZE;
    let mut after = None;
    let mut entries = Vec::new();
    for name in names.into_iter().take(PAGE_SIZE) {
        after = Some(name.clone());
        if let Some(entry) = read_entry(directory, relative, name)? {
            entries.push(entry);
        }
    }
    // This is a metadata change detector, not a cross-request filesystem snapshot.
    if revision(directory)? != before {
        return Err(PageError::Changed);
    }
    let next_cursor = if more {
        let cursor = Cursor {
            after: after.ok_or(FilesError::Unavailable)?,
            revision: before.clone(),
            directory: binding,
        };
        let token = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&cursor).map_err(|_| FilesError::Unavailable)?);
        if token.len() > MAX_CURSOR_BYTES {
            return Err(FilesError::Unavailable.into());
        }
        Some(token)
    } else {
        None
    };
    Ok(Page {
        schema_version: 1,
        entries,
        revision: before,
        next_cursor,
    })
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_page_cursor_is_bound_to_the_volume_sequence() {
        use std::os::unix::fs::symlink;
        let base =
            std::env::temp_dir().join(format!("elysium-external-pages-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        let directory = File::open(&base).unwrap();
        for index in 0..140 {
            fs::write(base.join(format!("file-{index:03}")), b"external file").unwrap();
        }
        symlink(base.parent().unwrap(), base.join("outside")).unwrap();
        let first = browse_external_page(&directory, None, None, "254:17@1").unwrap();
        assert_eq!(first.entries.len(), 128);
        let cursor = first.next_cursor.as_deref().unwrap();
        let tail = browse_external_page(&directory, None, Some(cursor), "254:17@1").unwrap();
        assert_eq!(tail.entries.len(), 12);
        assert!(tail.next_cursor.is_none());
        assert!(matches!(
            browse_external_page(&directory, None, Some(cursor), "254:17@2"),
            Err(PageError::InvalidCursor)
        ));
        let outside = URL_SAFE_NO_PAD.encode("outside");
        assert!(matches!(
            browse_external_page(&directory, Some(&outside), None, "254:17@1"),
            Err(PageError::Files(FilesError::DirectoryNotFound))
        ));
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn large_directory_pages_are_sorted_and_cursors_detect_change_and_directory_mismatch() {
        let base =
            std::env::temp_dir().join(format!("elysium-directory-page-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        for i in 0..1000 {
            fs::write(base.join(format!("entry-{i:04}.txt")), b"x").unwrap();
        }
        let directory = File::open(&base).unwrap();
        let mut cursor = None;
        let mut names = Vec::new();
        let mut pages = 0;
        loop {
            let page = page_at(&directory, None, cursor.as_deref()).unwrap();
            assert!(page.entries.len() <= PAGE_SIZE);
            pages += 1;
            names.extend(page.entries.into_iter().map(|entry| entry.name));
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(pages, 8);
        assert_eq!(
            names,
            (0..1000)
                .map(|i| format!("entry-{i:04}.txt"))
                .collect::<Vec<_>>()
        );
        let times = [libc::timespec {
            tv_sec: 1,
            tv_nsec: 0,
        }; 2];
        assert_eq!(
            unsafe { libc::futimens(directory.as_raw_fd(), times.as_ptr()) },
            0
        );
        let first = page_at(&directory, None, None).unwrap();
        let cursor = first.next_cursor.unwrap();
        assert!(matches!(
            page_at(&directory, Some("other"), Some(&cursor)),
            Err(PageError::InvalidCursor)
        ));
        fs::write(base.join("new.txt"), b"new").unwrap();
        assert!(matches!(
            page_at(&directory, None, Some(&cursor)),
            Err(PageError::Changed)
        ));
        let invalid = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&Cursor {
                after: "../escape".into(),
                revision: revision(&directory).unwrap(),
                directory: bundle::hex_sha256(b""),
            })
            .unwrap(),
        );
        assert!(matches!(
            page_at(&directory, None, Some(&invalid)),
            Err(PageError::InvalidCursor)
        ));
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn cursor_preserves_maximum_quoted_filename_without_exceeding_its_bound() {
        let cursor = Cursor {
            after: "\"".repeat(255),
            revision: "a".repeat(64),
            directory: "b".repeat(64),
        };
        let token = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&cursor).unwrap());
        assert!(token.len() <= MAX_CURSOR_BYTES);
        assert_eq!(
            parse_cursor(Some(&token)).unwrap().unwrap().after,
            cursor.after
        );
    }
}
