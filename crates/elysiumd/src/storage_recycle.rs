//! Reversible, journaled moves outside the visible files area on shared Data.
use super::storage_files::{decode_relative_path, open_beneath, open_user_root};
use super::*;
use crate::auth::{SecureRandom, SystemSecureRandom};
use std::ffi::CStr;

const DIRECTORY: &CStr = c"file-recycle";
const RECORD: &CStr = c"record.json";
const CONTENT: &CStr = c"content";
const MAX_ITEMS: usize = 512;
#[path = "storage_recycle_remove.rs"]
mod removal;
pub(crate) use removal::remove;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum Action {
    Recycling,
    Recycled,
    Restoring,
    Restored,
    Removing,
    Removed,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum Kind {
    File,
    Directory,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Record {
    schema_version: u8,
    original: String,
    inode: u64,
    kind: Kind,
    size_bytes: Option<u64>,
    recycled_at_epoch_seconds: u64,
    action: Action,
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid recycled file selection",
    )
}
fn absent() -> io::Error {
    io::Error::from(io::ErrorKind::NotFound)
}
fn relative(token: &str) -> io::Result<String> {
    decode_relative_path(token).map_err(|_| invalid())
}
fn valid_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn metadata(handle: &File) -> io::Result<fs::Metadata> {
    let meta = handle.metadata()?;
    if !(meta.is_dir() || (meta.is_file() && meta.nlink() == 1)) {
        return Err(absent());
    }
    Ok(meta)
}
fn maybe_entry(parent: &File, name: &CStr) -> io::Result<Option<File>> {
    match open_beneath(parent, name, libc::O_PATH) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}
fn open_private(parent: &File, name: &CStr) -> io::Result<File> {
    let directory = open_beneath(parent, name, libc::O_RDONLY | libc::O_DIRECTORY)?;
    let meta = directory.metadata()?;
    if meta.uid() != 0 || meta.mode() & 0o7777 != 0o700 {
        return Err(refused("untrusted recycle directory"));
    }
    Ok(directory)
}
fn hold_files(data: &File, write: bool) -> io::Result<File> {
    let root = open_user_root(data)
        .map_err(|_| refused("file area unavailable"))?
        .ok_or_else(absent)?;
    if unsafe {
        libc::flock(
            root.as_raw_fd(),
            (if write { libc::LOCK_EX } else { libc::LOCK_SH }) | libc::LOCK_NB,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(root)
}
fn item_ids(trash: &File) -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(format!("/proc/self/fd/{}", trash.as_raw_fd()))? {
        let name = entry?
            .file_name()
            .into_string()
            .map_err(|_| refused("invalid recycle entry"))?;
        if !valid_id(&name) {
            return Err(refused("unexpected recycle entry"));
        }
        names.push(name);
        if names.len() > MAX_ITEMS {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
    }
    names.sort_unstable();
    Ok(names)
}
fn read_record(item: &File) -> io::Result<Option<Record>> {
    let Some(bytes) = private_state::read_bounded(item, RECORD, 4096)? else {
        return Ok(None);
    };
    let record: Record = serde_json::from_slice(&bytes)?;
    if record.schema_version != 1
        || record.inode == 0
        || relative(&record.original).is_err()
        || record.recycled_at_epoch_seconds == 0
        || (record.kind == Kind::File) != record.size_bytes.is_some()
    {
        return Err(refused("invalid recycle record"));
    }
    Ok(Some(record))
}
fn write_record(item: &File, record: &Record) -> io::Result<()> {
    private_state::replace_recoverable(
        item,
        RECORD,
        c"record.incoming",
        &serde_json::to_vec(record)?,
    )
}
fn matches_record(file: &File, record: &Record) -> io::Result<bool> {
    let meta = metadata(file)?;
    Ok(meta.ino() == record.inode
        && meta.is_dir() == (record.kind == Kind::Directory)
        && (meta.is_dir() || Some(meta.len()) == record.size_bytes))
}
fn stored(item: &File, record: &Record) -> io::Result<bool> {
    if let Some(file) = maybe_entry(item, CONTENT)? {
        if !matches_record(&file, record)? {
            return Err(refused("recycled content identity changed"));
        }
        if matches!(record.action, Action::Restored | Action::Removed) {
            return Err(refused("restored record still owns content"));
        }
        return Ok(true);
    }
    Ok(false)
}
fn original_present(files: &File, record: &Record) -> io::Result<bool> {
    let path = CString::new(relative(&record.original)?).map_err(|_| invalid())?;
    match maybe_entry(files, &path)? {
        Some(file) => matches_record(&file, record),
        None => Ok(false),
    }
}
fn public_item(id: &str, record: &Record) -> io::Result<serde_json::Value> {
    let path = relative(&record.original)?;
    Ok(
        serde_json::json!({"id":id,"name":path.rsplit('/').next(),"original":record.original,"kind":record.kind,"sizeBytes":record.size_bytes,"recycledAtEpochSeconds":record.recycled_at_epoch_seconds}),
    )
}
fn remove_finished(trash: &File, id: &str, item: &File) -> io::Result<()> {
    for entry in fs::read_dir(format!("/proc/self/fd/{}", item.as_raw_fd()))? {
        let name = entry?.file_name();
        if name != "record.json" && name != "record.incoming" {
            return Err(refused("recycle item is not empty"));
        }
    }
    for name in [c"record.incoming", RECORD] {
        if private_state::read_bounded(item, name, 4096)?.is_some()
            && unsafe { libc::unlinkat(item.as_raw_fd(), name.as_ptr(), 0) } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    item.sync_all()?;
    let id = CString::new(id).map_err(|_| invalid())?;
    if unsafe { libc::unlinkat(trash.as_raw_fd(), id.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
        return Err(io::Error::last_os_error());
    }
    trash.sync_all()
}
fn clean_finished(files: &File, trash: &File) -> io::Result<()> {
    for id in item_ids(trash)? {
        let item = open_private(trash, &CString::new(id.as_str()).unwrap())?;
        let finished = match read_record(&item)? {
            None => maybe_entry(&item, CONTENT)?.is_none(),
            Some(record) if stored(&item, &record)? => false,
            Some(record) => match record.action {
                Action::Recycled => return Err(refused("recycled content is missing")),
                Action::Restored | Action::Removed => true,
                Action::Removing => false,
                Action::Recycling | Action::Restoring => original_present(files, &record)?,
            },
        };
        if finished {
            remove_finished(trash, &id, &item)?;
        }
    }
    Ok(())
}
pub(crate) fn list() -> io::Result<serde_json::Value> {
    listing(false)
}
pub(crate) fn pending_removals() -> io::Result<serde_json::Value> {
    listing(true)
}
fn listing(pending: bool) -> io::Result<serde_json::Value> {
    let _guard = crate::system_mutation::PersistentData::acquire()?;
    let data = data::open_root()?;
    let trash = match open_private(&data, DIRECTORY) {
        Ok(trash) => trash,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(serde_json::json!({"schemaVersion":1,"entries":[]}));
        }
        Err(error) => return Err(error),
    };
    let _files = hold_files(&data, false)?;
    let mut entries = Vec::new();
    for id in item_ids(&trash)? {
        let item = open_private(&trash, &CString::new(id.as_str()).unwrap())?;
        if let Some(record) = read_record(&item)? {
            let present = stored(&item, &record)?;
            if record.action == Action::Removing {
                if pending {
                    entries.push(public_item(&id, &record)?);
                }
            } else if present {
                if !pending {
                    entries.push(public_item(&id, &record)?);
                }
            } else if record.action == Action::Recycled {
                return Err(refused("recycled content is missing"));
            }
        }
    }
    Ok(serde_json::json!({"schemaVersion":1,"entries":entries}))
}
fn rename_without_replacement(from: &File, old: &CStr, to: &File, new: &CStr) -> io::Result<()> {
    if unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            from.as_raw_fd(),
            old.as_ptr(),
            to.as_raw_fd(),
            new.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    from.sync_all()?;
    to.sync_all()
}
fn parent_and_name(files: &File, path: &str) -> io::Result<(File, CString)> {
    super::file_move::parent_and_name(files, path).map_err(|error| match error {
        super::file_move::MoveError::Invalid => invalid(),
        super::file_move::MoveError::Absent => absent(),
        _ => refused("file parent unavailable"),
    })
}
pub(crate) fn recycle(token: &str) -> io::Result<serde_json::Value> {
    let path = relative(token)?;
    let guard = crate::system_mutation::PersistentData::acquire()?;
    let data = data::open_root()?;
    let files = hold_files(&data, true)?;
    let original = open_beneath(&files, &CString::new(path.as_str()).unwrap(), libc::O_PATH)?;
    let meta = metadata(&original)?;
    let trash = match open_private(&data, DIRECTORY) {
        Ok(trash) => trash,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            application_data::private_child(&data, "file-recycle")?
        }
        Err(error) => return Err(error),
    };
    clean_finished(&files, &trash)?;
    if item_ids(&trash)?.len() >= MAX_ITEMS {
        return Err(io::Error::from_raw_os_error(libc::ENOSPC));
    }
    let mut random = [0; 32];
    SystemSecureRandom.fill(&mut random)?;
    let id = bundle::hex_sha256(&random);
    let name = CString::new(id.as_str()).unwrap();
    if unsafe { libc::mkdirat(trash.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let item = open_private(&trash, &name)?;
    item.sync_all()?;
    trash.sync_all()?;
    let mut record = Record {
        schema_version: 1,
        original: token.into(),
        inode: meta.ino(),
        kind: if meta.is_dir() {
            Kind::Directory
        } else {
            Kind::File
        },
        size_bytes: meta.is_file().then_some(meta.len()),
        recycled_at_epoch_seconds: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs(),
        action: Action::Recycling,
    };
    write_record(&item, &record)?;
    let (parent, name) = parent_and_name(&files, &path)?;
    guard.validate()?;
    rename_without_replacement(&parent, &name, &item, CONTENT)?;
    if !stored(&item, &record)? {
        return Err(refused("recycled item did not appear"));
    }
    record.action = Action::Recycled;
    write_record(&item, &record)?;
    Ok(serde_json::json!({"schemaVersion":1,"entry":public_item(&id,&record)?}))
}
pub(crate) fn restore(id: &str) -> io::Result<serde_json::Value> {
    if !valid_id(id) {
        return Err(invalid());
    }
    let guard = crate::system_mutation::PersistentData::acquire()?;
    let data = data::open_root()?;
    let files = hold_files(&data, true)?;
    let trash = open_private(&data, DIRECTORY)?;
    let item = open_private(&trash, &CString::new(id).unwrap())?;
    let mut record = read_record(&item)?.ok_or_else(absent)?;
    restore_at(&files, &item, &mut record, || guard.validate())?;
    Ok(serde_json::json!({"schemaVersion":1,"id":id,"entry":record.original}))
}
fn restore_at(
    files: &File,
    item: &File,
    record: &mut Record,
    validate: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    if matches!(record.action, Action::Removing | Action::Removed) {
        return Err(io::Error::from_raw_os_error(libc::ECANCELED));
    }
    if !stored(item, record)? {
        if matches!(record.action, Action::Restoring | Action::Restored)
            && original_present(files, record)?
        {
            record.action = Action::Restored;
            write_record(item, record)?;
            return Ok(());
        }
        return Err(absent());
    }
    let path = relative(&record.original)?;
    let (parent, name) = parent_and_name(files, &path)?;
    record.action = Action::Restoring;
    write_record(item, record)?;
    validate()?;
    rename_without_replacement(item, CONTENT, &parent, &name)?;
    if !original_present(files, record)? {
        return Err(refused("restored item identity changed"));
    }
    record.action = Action::Restored;
    write_record(item, record)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    #[test]
    fn recovery_recognizes_both_atomic_move_boundaries_and_preserves_conflicts() {
        let base = std::env::temp_dir().join(format!("elysium-recycle-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let files = File::open(&base).unwrap();
        let trash = application_data::private_child(&files, "private-trash").unwrap();
        let id = "a".repeat(64);
        let item = application_data::private_child(&trash, &id).unwrap();
        fs::write(base.join("原文件.txt"), b"preserve these bytes").unwrap();
        let meta = fs::metadata(base.join("原文件.txt")).unwrap();
        let record = Record {
            schema_version: 1,
            original: URL_SAFE_NO_PAD.encode("原文件.txt"),
            inode: meta.ino(),
            kind: Kind::File,
            size_bytes: Some(meta.len()),
            recycled_at_epoch_seconds: 1,
            action: Action::Recycling,
        };
        write_record(&item, &record).unwrap();
        assert!(!stored(&item, &record).unwrap());
        assert!(original_present(&files, &record).unwrap());
        rename_without_replacement(&files, &CString::new("原文件.txt").unwrap(), &item, CONTENT)
            .unwrap();
        // The persisted intention still says recycling after the atomic move.
        let mut record = read_record(&item).unwrap().unwrap();
        assert!(stored(&item, &record).unwrap());
        fs::write(base.join("原文件.txt"), b"preserved conflict").unwrap();
        assert_eq!(
            restore_at(&files, &item, &mut record, || Ok(()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(
            fs::read(base.join("原文件.txt")).unwrap(),
            b"preserved conflict"
        );
        fs::remove_file(base.join("原文件.txt")).unwrap();
        // Simulate restart after restore's rename and before its terminal record.
        rename_without_replacement(&item, CONTENT, &files, &CString::new("原文件.txt").unwrap())
            .unwrap();
        let mut record = read_record(&item).unwrap().unwrap();
        assert_eq!(record.action, Action::Restoring);
        restore_at(&files, &item, &mut record, || Ok(())).unwrap();
        assert_eq!(record.action, Action::Restored);
        assert_eq!(
            fs::read(base.join("原文件.txt")).unwrap(),
            b"preserve these bytes"
        );
        clean_finished(&files, &trash).unwrap();
        assert!(item_ids(&trash).unwrap().is_empty());
        std::os::unix::fs::symlink("原文件.txt", base.join("link")).unwrap();
        assert!(maybe_entry(&files, c"link").is_err());
        fs::hard_link(base.join("原文件.txt"), base.join("hardlink")).unwrap();
        assert!(metadata(&File::open(base.join("hardlink")).unwrap()).is_err());
        fs::remove_dir_all(base).unwrap();
    }
}
