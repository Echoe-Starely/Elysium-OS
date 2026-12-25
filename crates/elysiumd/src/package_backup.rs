//! Durable candidate-file backups and isolated reconstruction, never live rollback.
use crate::{
    package_backup_attributes::{self as extended, ExtendedAttribute},
    package_backup_budget::{
        Budget, Content, Volume, calculate, calculate_with_content, restore_requirement,
    },
    package_backup_flags as file_flags,
    package_transaction::fingerprint,
    package_transaction_store::{directory, directory_at},
    package_workload::memory::preparation::Capture as SourceCapture,
    package_workspace_mount::output_memory::Layout as SourceLayout,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs::File,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::Path,
};

const MAX_FILE: u64 = 16 * 1024 * 1024;
const MAX_TOTAL: u64 = 64 * 1024 * 1024;
const MAX_MANIFEST: u64 = 8 * 1024 * 1024;
#[path = "package_backup_manifest_budget.rs"]
mod manifest_budget;
pub(crate) use manifest_budget::Paths as PathBudget;
#[path = "package_backup_effects.rs"]
mod effects;
pub use effects::ClassificationReport as EffectClassificationReport;
pub use effects::Report as EffectsReport;
pub(crate) use effects::Snapshot as TreeSnapshot;
pub(crate) use effects::{
    AttributesView as EffectAttributes, EffectView, ObjectView as EffectObject,
};
type Result<T> = std::result::Result<T, &'static str>;
#[path = "package_backup_manifest_reader.rs"]
mod manifest_reader;
#[path = "package_backup_object_reader.rs"]
mod object_reader;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attributes {
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: i64,
    mtime_nsec: i64,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "object_reader::extended"
    )]
    extended: Vec<ExtendedAttribute>,
    #[serde(default, skip_serializing_if = "zero_flags")]
    file_flags: u32,
}
fn zero_flags(flags: &u32) -> bool {
    *flags == 0
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum Object {
    Missing,
    Symlink {
        attributes: Attributes,
        target: Vec<u8>,
    },
    Hardlink {
        target: String,
    },
    Directory {
        attributes: Attributes,
    },
    File {
        attributes: Attributes,
        bytes: u64,
        sha256: String,
        #[serde(default = "one_link", skip_serializing_if = "is_one_link")]
        links: u64,
    },
}
fn one_link() -> u64 {
    1
}
fn is_one_link(links: &u64) -> bool {
    *links == 1
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    path: String,
    object: Object,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Manifest {
    schema_version: u8,
    plan_sha256: String,
    #[serde(deserialize_with = "manifest_reader::entries")]
    entries: Vec<Entry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Receipt {
    pub manifest_sha256: String,
    pub plan_sha256: String,
    pub entries: usize,
    pub files: usize,
    #[serde(default)]
    pub symlinks: usize,
    #[serde(default)]
    pub hardlinks: usize,
    #[serde(default)]
    pub link_target_bytes: u64,
    #[serde(default)]
    pub extended_attribute_bytes: u64,
    pub missing: usize,
    pub content_bytes: u64,
    pub scope: String,
    pub can_execute: bool,
}

pub struct Backup {
    directory: File,
    manifest: Manifest,
    digest: String,
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn name(value: &str) -> Result<CString> {
    CString::new(value).map_err(|_| "unsafeBackupPath")
}
fn fd(value: i32) -> Result<File> {
    if value < 0 {
        Err("backupIoFailed")
    } else {
        Ok(unsafe { File::from_raw_fd(value) })
    }
}
fn valid(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && !path.chars().any(|c| c.is_control() || c == '\\')
        && path
            .split('/')
            .all(|s| !s.is_empty() && s != "." && s != ".." && s.len() <= 255)
}
fn open(root: &File, path: &str) -> Result<Option<File>> {
    if !valid(path) {
        return Err("unsafeBackupPath");
    }
    let dev = root.metadata().map_err(|_| "backupIoFailed")?.dev();
    let mut parts = path.split('/').peekable();
    let mut parent = root.try_clone().map_err(|_| "backupIoFailed")?;
    while let Some(part) = parts.next() {
        let flags = libc::O_PATH
            | libc::O_NOFOLLOW
            | libc::O_CLOEXEC
            | if parts.peek().is_some() {
                libc::O_DIRECTORY
            } else {
                0
            };
        // valid() has checked UTF-8 byte length and NUL-free components.
        // openat consumes this bounded name before the next loop iteration.
        let mut component = [0u8; 256];
        component[..part.len()].copy_from_slice(part.as_bytes());
        let raw = unsafe { libc::openat(parent.as_raw_fd(), component.as_ptr().cast(), flags) };
        if raw < 0 {
            return if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
                Ok(None)
            } else {
                Err("unsafeOrUnavailableBackupTarget")
            };
        }
        parent = fd(raw)?;
        let metadata = parent.metadata().map_err(|_| "backupIoFailed")?;
        if metadata.dev() != dev {
            return Err("backupMountBoundary");
        }
        if !metadata.is_dir()
            && !metadata.is_file()
            && !(parts.peek().is_none() && metadata.is_symlink())
        {
            return Err("unsupportedBackupObject");
        }
    }
    if parent
        .metadata()
        .map_err(|_| "backupIoFailed")?
        .is_symlink()
    {
        return Ok(Some(parent)); // O_PATH: never reopen a link through its target.
    }
    // Reopen the held inode, not the mutable pathname; special files were already
    // rejected using O_PATH, so reading cannot invoke a device or FIFO open hook.
    let readable = File::open(format!("/proc/self/fd/{}", parent.as_raw_fd()))
        .map_err(|_| "backupIoFailed")?;
    Ok(Some(readable))
}
fn attrs(m: &std::fs::Metadata) -> Attributes {
    Attributes {
        mode: m.mode() & 0o7777,
        uid: m.uid(),
        gid: m.gid(),
        mtime: m.mtime(),
        mtime_nsec: m.mtime_nsec(),
        extended: vec![],
        file_flags: 0,
    }
}
#[derive(Clone, Copy)]
enum SourceMemory {
    Preparation,
    Recovery,
}
fn source_memory_error(error: std::io::Error) -> &'static str {
    if error.raw_os_error() == Some(libc::ENOMEM) {
        "insufficientBackupPreparationMemory"
    } else {
        "backupIoFailed"
    }
}
fn source_metadata(file: &Option<File>) -> Result<Option<std::fs::Metadata>> {
    file.as_ref()
        .map(File::metadata)
        .transpose()
        .map_err(|_| "backupIoFailed")
}

#[cfg(test)]
fn snapshot_source(root: &File, path: &str, memory: SourceMemory) -> Result<(Entry, Vec<u8>)> {
    let mut file = open(root, path)?;
    let before = source_metadata(&file)?;
    let mut scan = SourceScan::new(root, memory);
    snapshot_source_mode(
        &mut scan,
        path,
        file.as_mut().zip(before.as_ref()),
        None,
        Retention::Retain,
    )
}

struct SourceAlias<'a> {
    object: &'a Object,
    identity: (u64, u64),
    changed: (i64, i64),
}

struct SourceAdmission {
    layout: SourceLayout,
    capture: SourceCapture,
}
impl SourceAdmission {
    fn after_read(&self, file: &File) -> Result<()> {
        self.layout
            .verify_file(file)
            .map_err(|_| "unsafeBackupSourceLayout")?;
        self.capture.after_read().map_err(source_memory_error)
    }
}

struct SourceScan<'a> {
    root: &'a File,
    memory: SourceMemory,
    admission: Option<SourceAdmission>,
}
impl<'a> SourceScan<'a> {
    fn new(root: &'a File, memory: SourceMemory) -> Self {
        Self {
            root,
            memory,
            admission: None,
        }
    }

    fn before_read(&mut self, file: &File, bytes: u64) -> Result<Option<&SourceAdmission>> {
        if matches!(self.memory, SourceMemory::Recovery) {
            return Ok(None);
        }
        // Hold trusted observations for this pass. Recheck the source layout,
        // cgroup membership and every live memory limit for each original file.
        let admission = match &mut self.admission {
            Some(current) => {
                current
                    .layout
                    .verify_file(file)
                    .map_err(|_| "unsafeBackupSourceLayout")?;
                current
                    .capture
                    .before_backup_source(bytes, current.layout.copies())
                    .map_err(source_memory_error)?;
                current
            }
            slot @ None => {
                let layout =
                    SourceLayout::open(self.root).map_err(|_| "unsafeBackupSourceLayout")?;
                layout
                    .verify_file(file)
                    .map_err(|_| "unsafeBackupSourceLayout")?;
                let capture = SourceCapture::backup_source(bytes, layout.copies())
                    .map_err(source_memory_error)?;
                slot.insert(SourceAdmission { layout, capture })
            }
        };
        Ok(Some(admission))
    }
}

fn snapshot_source_mode(
    scan: &mut SourceScan<'_>,
    path: &str,
    source: Option<(&mut File, &std::fs::Metadata)>,
    original: Option<SourceAlias<'_>>,
    retention: Retention,
) -> Result<(Entry, Vec<u8>)> {
    let Some((file, before)) = source else {
        return Ok((
            Entry {
                path: path.into(),
                object: Object::Missing,
            },
            vec![],
        ));
    };
    if before.is_symlink() {
        if before.nlink() != 1
            || before.len() == 0
            || before.len() > 4096
            || before.mode() & 0o7777 != 0o777
        {
            return Err("unsupportedBackupObject");
        }
        // Probe the held inode with bounded scratch; retain only verified
        // target bytes after all original source and identity checks below.
        let mut target = [0u8; 4097];
        let length = unsafe {
            libc::readlinkat(
                file.as_raw_fd(),
                c"".as_ptr(),
                target.as_mut_ptr().cast(),
                target.len(),
            )
        };
        if length <= 0 || length as usize >= target.len() {
            return Err("backupIoFailed");
        }
        let target = &target[..length as usize];
        if target.contains(&0) || target.len() as u64 != before.len() {
            return Err("backupSourceChanged");
        }
        // llistxattr acts on the final link itself. Retain its parent descriptor
        // and compare the named link with the held inode before/after querying.
        let (parent_path, leaf) = path.rsplit_once('/').unwrap_or(("", path));
        let parent = if parent_path.is_empty() {
            scan.root.try_clone().map_err(|_| "backupIoFailed")?
        } else {
            open(scan.root, parent_path)?.ok_or("backupSourceChanged")?
        };
        if !parent.metadata().map_err(|_| "backupIoFailed")?.is_dir() {
            return Err("backupSourceChanged");
        }
        let held = fd(unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name(leaf)?.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;
        let named = held.metadata().map_err(|_| "backupIoFailed")?;
        if (named.dev(), named.ino()) != (before.dev(), before.ino()) {
            return Err("backupSourceChanged");
        }
        let link_path = name(&format!("/proc/self/fd/{}/{leaf}", parent.as_raw_fd()))?;
        if unsafe { libc::llistxattr(link_path.as_ptr(), std::ptr::null_mut(), 0) } != 0 {
            return Err("unsupportedBackupAttributes");
        }
        let after = file.metadata().map_err(|_| "backupIoFailed")?;
        let current = fd(unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name(leaf)?.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;
        let current = current.metadata().map_err(|_| "backupIoFailed")?;
        if attrs(before) != attrs(&after)
            || before.len() != after.len()
            || (before.ctime(), before.ctime_nsec()) != (after.ctime(), after.ctime_nsec())
            || (current.dev(), current.ino()) != (before.dev(), before.ino())
        {
            return Err("backupSourceChanged");
        }
        return Ok((
            Entry {
                path: path.into(),
                object: Object::Symlink {
                    attributes: attrs(before),
                    target: target.to_vec(),
                },
            },
            vec![],
        ));
    }
    if (!before.is_file() && !before.is_dir())
        || (before.is_file() && !(1..=16384).contains(&before.nlink()))
    {
        return Err("unsupportedBackupObject");
    }
    let mut attributes = attrs(before);
    attributes.extended = extended::read(file)?;
    attributes.file_flags = file_flags::read(file)?;
    let mut bytes = vec![];
    let object = if before.is_dir() {
        Object::Directory {
            attributes: attributes.clone(),
        }
    } else {
        if before.len() > MAX_FILE {
            return Err("backupTooLarge");
        }
        let sha256 = if let Some(original) = original {
            let Object::File {
                bytes: length,
                sha256,
                links,
                ..
            } = original.object
            else {
                return Err("backupSourceChanged");
            };
            if (before.dev(), before.ino()) != original.identity
                || (before.ctime(), before.ctime_nsec()) != original.changed
                || before.len() != *length
                || before.nlink() != *links
            {
                return Err("backupSourceChanged");
            }
            // The original no-writers contract still applies. Attributes are
            // read and checked below; a second scan hashes the canonical file.
            sha256.clone()
        } else {
            let admission = scan.before_read(file, before.len())?;
            let streamed_hash = match retention {
                Retention::Retain => {
                    bytes = read_fixed(file, before.len(), "backupSourceChanged")?;
                    None
                }
                Retention::Discard => Some(read_digest(file, before.len(), "backupSourceChanged")?),
            };
            // Keep the original late floor; a changed held source layout also
            // refuses before its bytes can contribute to a published receipt.
            if let Some(admission) = admission {
                admission.after_read(file)?;
            }
            streamed_hash.unwrap_or_else(|| digest(&bytes))
        };
        Object::File {
            attributes: attributes.clone(),
            bytes: before.len(),
            sha256,
            links: before.nlink(),
        }
    };
    let after = file.metadata().map_err(|_| "backupIoFailed")?;
    if attrs(before) != attrs(&after)
        || attributes.extended != extended::read(file)?
        || attributes.file_flags != file_flags::read(file)?
        || before.len() != after.len()
        || before.nlink() != after.nlink()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
    {
        return Err("backupSourceChanged");
    }
    Ok((
        Entry {
            path: path.into(),
            object,
        },
        bytes,
    ))
}
// Callers validate type and size limits on this newly opened file first. Do not
// grow a full buffer to discover EOF: a one-byte stack probe detects growth.
fn read_fixed(file: &mut File, bytes: u64, changed: &'static str) -> Result<Vec<u8>> {
    let count = usize::try_from(bytes).map_err(|_| "backupTooLarge")?;
    let mut data = Vec::new();
    data.try_reserve_exact(count)
        .map_err(|_| "backupIoFailed")?;
    data.resize(count, 0);
    file.read_exact(&mut data).map_err(|error| {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            changed
        } else {
            "backupIoFailed"
        }
    })?;
    let mut extra = [0u8; 1];
    loop {
        match file.read(&mut extra) {
            Ok(0) => return Ok(data),
            Ok(_) => return Err(changed),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("backupIoFailed"),
        }
    }
}
// Same exact-length/EOF contract as read_fixed; no complete body allocation.
fn read_digest(file: &mut File, bytes: u64, changed: &'static str) -> Result<String> {
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 8192];
    let mut remaining = bytes;
    while remaining != 0 {
        let count = remaining.min(buffer.len() as u64) as usize;
        file.read_exact(&mut buffer[..count]).map_err(|error| {
            if error.kind() == std::io::ErrorKind::UnexpectedEof {
                changed
            } else {
                "backupIoFailed"
            }
        })?;
        hash.update(&buffer[..count]);
        remaining -= count as u64;
    }
    let mut extra = [0u8; 1];
    loop {
        match file.read(&mut extra) {
            Ok(0) => return Ok(format!("{:x}", hash.finalize())),
            Ok(_) => return Err(changed),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("backupIoFailed"),
        }
    }
}
fn create_new(dir: &File, filename: &str, bytes: u64) -> Result<File> {
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(dir.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
        return Err("backupIoFailed");
    }
    let stats = unsafe { stats.assume_init() };
    let available = stats
        .f_bavail
        .checked_mul(stats.f_frsize)
        .ok_or("backupTooLarge")?;
    let required = bytes
        .checked_add(MAX_MANIFEST)
        .and_then(|n| n.checked_add(crate::package_artifacts::FREE_FLOOR))
        .ok_or("backupTooLarge")?;
    if available < required || stats.f_favail < 128 {
        return Err("insufficientBackupSpace");
    }
    let file = fd(unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name(filename)?.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    })?;
    if bytes != 0 && unsafe { libc::posix_fallocate(file.as_raw_fd(), 0, bytes as i64) } != 0 {
        return Err("backupAllocationFailed");
    }
    Ok(file)
}
fn write_new(dir: &File, filename: &str, bytes: &[u8]) -> Result<File> {
    let mut file = create_new(dir, filename, bytes.len() as u64)?;
    file.write_all(bytes).map_err(|_| "backupIoFailed")?;
    file.sync_all().map_err(|_| "backupIoFailed")?;
    Ok(file)
}
#[cfg(test)]
fn write_manifest(dir: &File, manifest: &Manifest) -> Result<String> {
    // Count before file creation/fallocate, using the original canonical limit.
    let bytes = manifest_budget::encoded_bytes(manifest)?;
    write_manifest_length(dir, manifest, bytes)
}
fn write_manifest_length(dir: &File, manifest: &Manifest, bytes: u64) -> Result<String> {
    let mut file = create_new(dir, "manifest.json", bytes)?;
    let digest = manifest_budget::publish(manifest, &mut file, bytes)?;
    file.sync_all().map_err(|_| "backupIoFailed")?;
    Ok(digest)
}
fn private_file(dir: &File, filename: &str, limit: u64) -> Result<(File, u64)> {
    let file = fd(unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name(filename)?.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    })?;
    let meta = file.metadata().map_err(|_| "backupIoFailed")?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.mode() & 0o077 != 0
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.len() > limit
    {
        return Err("unsafeBackupFile");
    }
    Ok((file, meta.len()))
}
fn read_private(dir: &File, filename: &str, limit: u64) -> Result<Vec<u8>> {
    let (mut file, bytes) = private_file(dir, filename, limit)?;
    read_fixed(&mut file, bytes, "backupChanged")
}
fn private_digest(dir: &File, filename: &str, limit: u64) -> Result<(u64, String)> {
    let (mut file, bytes) = private_file(dir, filename, limit)?;
    let sha256 = read_digest(&mut file, bytes, "backupChanged")?;
    Ok((bytes, sha256))
}
fn persistent(dir: &File) -> Result<()> {
    let mut stats = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(dir.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
        return Err("backupIoFailed");
    }
    if i128::from(unsafe { stats.assume_init() }.f_type) == i128::from(libc::TMPFS_MAGIC) {
        return Err("volatileBackup");
    }
    Ok(())
}

fn volume(dir: &File) -> Result<Volume> {
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(dir.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
        return Err("spaceUnavailable");
    }
    let stats = unsafe { stats.assume_init() };
    if stats.f_flag & libc::ST_RDONLY != 0 {
        return Err("readOnlyCandidateFilesystem");
    }
    Ok(Volume {
        device: dir.metadata().map_err(|_| "backupIoFailed")?.dev(),
        unit: stats.f_frsize,
        available_bytes: stats
            .f_bavail
            .checked_mul(stats.f_frsize)
            .ok_or("spaceOverflow")?,
        available_inodes: stats.f_favail,
    })
}
// Scan complete link groups only. The caller must hold the source quiescent;
// repeated scans detect replacement but do not substitute for exclusive ownership.
#[derive(Clone, Copy)]
enum Retention {
    Retain,
    Discard,
}
fn scan(
    root: &File,
    paths: &BTreeSet<String>,
    retention: Retention,
) -> Result<(Vec<Entry>, Vec<Vec<u8>>)> {
    scan_source(
        root,
        paths.iter().map(String::as_str),
        retention,
        SourceMemory::Preparation,
    )
}
// One bounded entry per unique regular inode, with no retained descriptor.
// The change stamp costs 16 bytes per group in addition to the original map.
struct SourceLinkGroup {
    first: usize,
    count: u64,
    changed: (i64, i64),
}
fn scan_source<'a>(
    root: &File,
    paths: impl Iterator<Item = &'a str>,
    retention: Retention,
    memory: SourceMemory,
) -> Result<(Vec<Entry>, Vec<Vec<u8>>)> {
    scan_source_mode(root, paths, retention, memory, None)
}
// Verification visits every selected path and preserves scan-error precedence.
// Equal canonical hardlink objects borrow the original graph. Only changed
// canonical groups retain an owned object until all aliases have been checked.
fn scan_source_mode<'a>(
    root: &File,
    paths: impl Iterator<Item = &'a str>,
    retention: Retention,
    memory: SourceMemory,
    expected: Option<&[Entry]>,
) -> Result<(Vec<Entry>, Vec<Vec<u8>>)> {
    let mut groups: BTreeMap<(u64, u64), SourceLinkGroup> = BTreeMap::new();
    let mut canonical: BTreeMap<usize, (&str, Cow<'_, Object>)> = BTreeMap::new();
    let mut entries: Vec<Entry> = vec![];
    let mut observed = 0usize;
    let mut mismatch = false;
    let mut payloads = vec![];
    let mut total = 0u64;
    let mut extended_total = 0u64;
    let mut metadata = manifest_budget::Entries::new()?;
    let mut scan = SourceScan::new(root, memory);
    for path in paths {
        let mut held = open(root, path)?;
        let before = source_metadata(&held)?;
        let group = before
            .as_ref()
            .filter(|m| m.is_file())
            .and_then(|m| groups.get(&(m.dev(), m.ino())));
        let original = group
            .map(|group| {
                let object = if expected.is_some() {
                    canonical
                        .get(&group.first)
                        .map(|(_, object)| object.as_ref())
                        .ok_or("backupSourceChanged")?
                } else {
                    &entries[group.first].object
                };
                let m = before.as_ref().ok_or("backupSourceChanged")?;
                Ok(SourceAlias {
                    object,
                    identity: (m.dev(), m.ino()),
                    changed: group.changed,
                })
            })
            .transpose()?;
        // A stable new unique file known to exceed the aggregate body limit
        // must still be read/hashed and identity-checked in the original order.
        // Stream that doomed current body instead of retaining another Vec.
        let current_retention = if matches!(retention, Retention::Retain)
            && original.is_none()
            && before.as_ref().is_some_and(|m| {
                m.is_file() && total.checked_add(m.len()).is_none_or(|n| n > MAX_TOTAL)
            }) {
            Retention::Discard
        } else {
            retention
        };
        // Read the inode already selected for link grouping. Reopen the
        // pathname below so a renamed or replaced source still refuses.
        let (mut entry, mut bytes) = snapshot_source_mode(
            &mut scan,
            path,
            held.as_mut().zip(before.as_ref()),
            original,
            current_retention,
        )?;
        let after = source_metadata(&open(root, path)?)?;
        let identity =
            |m: &std::fs::Metadata| (m.dev(), m.ino(), m.nlink(), m.ctime(), m.ctime_nsec());
        if before.as_ref().map(identity) != after.as_ref().map(identity) {
            return Err("backupSourceChanged");
        }
        if let Object::File { links, .. } = &entry.object {
            let meta = before.as_ref().ok_or("backupSourceChanged")?;
            if !meta.is_file() || meta.nlink() != *links {
                return Err("backupSourceChanged");
            }
            let key = (meta.dev(), meta.ino());
            if let Some(group) = groups.get_mut(&key) {
                let original = if expected.is_some() {
                    canonical
                        .get(&group.first)
                        .map(|(_, object)| object.as_ref())
                        .ok_or("backupSourceChanged")?
                } else {
                    &entries[group.first].object
                };
                if *original != entry.object {
                    return Err("backupSourceChanged");
                }
                group.count += 1;
                entry.object = Object::Hardlink {
                    target: if expected.is_some() {
                        canonical[&group.first].0.to_owned()
                    } else {
                        entries[group.first].path.clone()
                    },
                };
                // An empty payload must not retain the duplicate file's heap
                // allocation across the rest of this scan or its verification.
                bytes = Vec::new();
            } else {
                groups.insert(
                    key,
                    SourceLinkGroup {
                        first: observed,
                        count: 1,
                        changed: (meta.ctime(), meta.ctime_nsec()),
                    },
                );
            }
        }
        let attributes: &[ExtendedAttribute] = match &entry.object {
            Object::File { attributes, .. }
            | Object::Directory { attributes }
            | Object::Symlink { attributes, .. } => &attributes.extended,
            Object::Missing | Object::Hardlink { .. } => &[],
        };
        extended_total = extended_total
            .checked_add(extended::validate(attributes)?)
            .ok_or("backupTooLarge")?;
        if extended_total > MAX_MANIFEST {
            return Err("backupTooLarge");
        }
        // Discard does not retain body bytes. Charge every unique canonical
        // file using its already validated length, identically to capture.
        let content_bytes = match &entry.object {
            Object::File { bytes, .. } => *bytes,
            _ => 0,
        };
        total = total.checked_add(content_bytes).ok_or("backupTooLarge")?;
        if total > MAX_TOTAL {
            return Err("backupTooLarge");
        }
        metadata.push(&entry)?;
        if let Some(expected) = expected {
            let equal = expected.get(observed) == Some(&entry);
            mismatch |= !equal;
            if matches!(&entry.object, Object::File { links, .. } if *links > 1) {
                canonical.insert(
                    observed,
                    (
                        path,
                        if equal {
                            Cow::Borrowed(&expected[observed].object)
                        } else {
                            Cow::Owned(entry.object)
                        },
                    ),
                );
            }
        } else {
            entries.push(entry);
        }
        observed += 1;
        // Each scan reads and hashes every unique regular inode. Aliases still
        // verify their identity and attributes, and only capture retains data.
        if matches!(retention, Retention::Retain) {
            payloads.push(bytes);
        }
    }
    for group in groups.values() {
        let links = if expected.is_some() {
            canonical
                .get(&group.first)
                .map(|(_, object)| object.as_ref())
        } else {
            Some(&entries[group.first].object)
        };
        let links = match links {
            Some(Object::File { links, .. }) => *links,
            None => 1,
            _ => unreachable!("source link groups always reference canonical files"),
        };
        if links != group.count {
            return Err("incompleteHardlinkGroup");
        }
    }
    if expected.is_some_and(|entries| entries.len() != observed) || mismatch {
        return Err("backupSourceChanged");
    }
    Ok((entries, payloads))
}
fn verify_scan(root: &File, entries: &[Entry]) -> Result<()> {
    // Reconstruction does not inherit prospective preparation admission.
    verify_scan_source(root, entries, SourceMemory::Recovery)
}
fn verify_scan_source(root: &File, entries: &[Entry], memory: SourceMemory) -> Result<()> {
    // Retain the original sort/dedup semantics while borrowing the already
    // validated path text. Recheck every object without retaining a second tree.
    let paths: BTreeSet<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
    scan_source_mode(
        root,
        paths.iter().copied(),
        Retention::Discard,
        memory,
        Some(entries),
    )?;
    Ok(())
}

fn collect(
    root: &File,
    plan_sha256: String,
    targets: BTreeSet<String>,
    retention: Retention,
) -> Result<(Manifest, Vec<Vec<u8>>)> {
    if !fingerprint(&plan_sha256) || targets.is_empty() {
        return Err("invalidBackupRequest");
    }
    let all = expanded_targets(targets)?;
    let (entries, payloads) = scan(root, &all, retention)?;
    collected(root, plan_sha256, entries, payloads)
}
// Full-tree observations already retain their selected path text for the
// post-capture membership check. Borrow it through the same complete scans.
fn collect_borrowed(
    root: &File,
    plan_sha256: String,
    targets: &BTreeSet<String>,
    retention: Retention,
) -> Result<(Manifest, Vec<Vec<u8>>)> {
    if !fingerprint(&plan_sha256) || targets.is_empty() {
        return Err("invalidBackupRequest");
    }
    let all = expanded_targets_borrowed(targets)?;
    let (entries, payloads) = scan_source(
        root,
        all.iter().copied(),
        retention,
        SourceMemory::Preparation,
    )?;
    collected(root, plan_sha256, entries, payloads)
}
fn collected(
    root: &File,
    plan_sha256: String,
    entries: Vec<Entry>,
    payloads: Vec<Vec<u8>>,
) -> Result<(Manifest, Vec<Vec<u8>>)> {
    verify_scan_source(root, &entries, SourceMemory::Preparation)?;
    let manifest = Manifest {
        schema_version: if entries.iter().any(|entry| match &entry.object {
            Object::File { attributes, .. } | Object::Directory { attributes } => {
                attributes.file_flags != 0
            }
            _ => false,
        }) {
            5
        } else if entries
            .iter()
            .any(|entry| matches!(entry.object, Object::Hardlink { .. }))
        {
            4
        } else if entries.iter().any(|entry| match &entry.object {
            Object::File { attributes, .. } | Object::Directory { attributes } => {
                !attributes.extended.is_empty() || attributes.mode & 0o7000 != 0
            }
            _ => false,
        }) {
            3
        } else if entries
            .iter()
            .any(|entry| matches!(entry.object, Object::Symlink { .. }))
        {
            2
        } else {
            1
        },
        plan_sha256,
        entries,
    };
    manifest_budget::check(&manifest)?;
    Ok((manifest, payloads))
}

fn expanded_targets(targets: BTreeSet<String>) -> Result<BTreeSet<String>> {
    if targets.len() > 16384 {
        return Err("backupTooLarge");
    }
    let mut path_budget = PathBudget::default();
    for target in &targets {
        if !valid(target) {
            return Err("unsafeBackupPath");
        }
        path_budget.charge(target)?;
    }
    // Strict ancestors sort before their descendants. If an ancestor is one of
    // the original targets, its owned String has already been transferred into
    // all. A missing ancestor therefore cannot be an unprocessed target.
    // Count the unprocessed targets too, preserving the original early limit.
    let mut count = targets.len();
    let mut all = BTreeSet::new();
    for target in targets {
        let mut part = target.as_str();
        while let Some((parent, _)) = part.rsplit_once('/') {
            if !all.contains(parent) {
                if count >= 16384 {
                    return Err("backupTooLarge");
                }
                path_budget.charge(parent)?;
                all.insert(parent.into());
                count += 1;
            }
            part = parent;
        }
        all.insert(target);
    }
    if all.len() > 16384 {
        return Err("backupTooLarge");
    }
    debug_assert_eq!(all.len(), count);
    Ok(all)
}

fn expanded_targets_borrowed(targets: &BTreeSet<String>) -> Result<BTreeSet<&str>> {
    if targets.len() > 16384 {
        return Err("backupTooLarge");
    }
    let mut path_budget = PathBudget::default();
    for target in targets {
        if !valid(target) {
            return Err("unsafeBackupPath");
        }
        path_budget.charge(target)?;
    }
    // Count unprocessed original targets just as the owned expansion does.
    // Every ancestor is a slice of an existing validated target string.
    let mut count = targets.len();
    let mut all = BTreeSet::new();
    for target in targets {
        let mut part = target.as_str();
        while let Some((parent, _)) = part.rsplit_once('/') {
            if !all.contains(parent) {
                if count >= 16384 {
                    return Err("backupTooLarge");
                }
                path_budget.charge(parent)?;
                all.insert(parent);
                count += 1;
            }
            part = parent;
        }
        all.insert(target.as_str());
    }
    if all.len() > 16384 {
        return Err("backupTooLarge");
    }
    debug_assert_eq!(all.len(), count);
    Ok(all)
}

#[cfg(test)]
#[path = "package_backup_borrowed_scan_tests.rs"]
mod borrowed_scan_tests;
#[cfg(test)]
#[path = "package_backup_discard_stream_tests.rs"]
mod discard_stream_tests;
#[cfg(test)]
#[path = "package_backup_manifest_output_tests.rs"]
mod manifest_output_tests;
#[cfg(test)]
#[path = "package_backup_path_expansion_tests.rs"]
mod path_expansion_tests;
#[cfg(test)]
#[path = "package_backup_private_stream_tests.rs"]
mod private_stream_tests;
fn candidate_budget(manifest: &Manifest, restore: &File, storage: &File) -> Result<Budget> {
    let sizes: Vec<_> = manifest
        .entries
        .iter()
        .filter_map(|e| match &e.object {
            Object::File { bytes, .. } => Some(*bytes),
            Object::Symlink { target, .. } => Some(target.len() as u64),
            Object::Hardlink { .. } => Some(1),
            _ => None,
        })
        .collect();
    let dirs = manifest
        .entries
        .iter()
        .filter(|e| matches!(e.object, Object::Directory { .. }))
        .count();
    let missing = manifest.entries.len() - sizes.len() - dirs;
    let symlinks = manifest
        .entries
        .iter()
        .filter(|entry| matches!(entry.object, Object::Symlink { .. }))
        .count();
    let hardlinks = manifest
        .entries
        .iter()
        .filter(|entry| matches!(entry.object, Object::Hardlink { .. }))
        .count();
    let mut budget = if symlinks == 0 && hardlinks == 0 {
        calculate(
            manifest.plan_sha256.clone(),
            &sizes,
            dirs,
            missing,
            volume(storage)?,
            volume(restore)?,
        )?
    } else {
        let content = Content::checked(manifest.entries.iter().filter_map(
            |entry| match entry.object {
                Object::File { bytes, .. } => Some(bytes),
                _ => None,
            },
        ))?;
        calculate_with_content(
            manifest.plan_sha256.clone(),
            &sizes,
            dirs,
            missing,
            volume(storage)?,
            volume(restore)?,
            content,
        )?
    };
    budget.symlinks = symlinks;
    budget.link_target_bytes = manifest
        .entries
        .iter()
        .map(|entry| match &entry.object {
            Object::Symlink { target, .. } => target.len() as u64,
            _ => 0,
        })
        .sum();
    budget.hardlinks = hardlinks;
    // Reserve one allocation block and inode per alias conservatively, even
    // though the data inode is shared. The synthetic byte is not file content.
    budget.files -= budget.symlinks + budget.hardlinks;
    crate::package_backup_budget::add_attribute_budget(&mut budget, &attribute_sizes(manifest)?)?;
    Ok(budget)
}

fn attribute_sizes(manifest: &Manifest) -> Result<Vec<u64>> {
    manifest
        .entries
        .iter()
        .map(|entry| match &entry.object {
            Object::File { attributes, .. }
            | Object::Directory { attributes }
            | Object::Symlink { attributes, .. } => extended::validate(&attributes.extended),
            Object::Missing | Object::Hardlink { .. } => Ok(0),
        })
        .collect()
}

impl Backup {
    /// Same canonical manifest as capture, without creating storage or a backup.
    #[cfg(test)]
    pub(crate) fn observe_candidates(
        root: &File,
        plan_sha256: String,
        targets: BTreeSet<String>,
    ) -> Result<(String, usize, u64)> {
        let snapshot = TreeSnapshot::capture(root, plan_sha256, targets)?;
        Ok((
            snapshot.digest().into(),
            snapshot.entries(),
            snapshot.content_bytes(),
        ))
    }

    /// Read-only, bounded scan. All supported objects are checked before any backup
    /// directory exists. A report is not a space reservation or execution permit.
    pub(crate) fn assess_candidates(
        root: &File,
        storage: &Path,
        plan_sha256: String,
        targets: BTreeSet<String>,
    ) -> Result<Budget> {
        Self::assess_candidates_for_restore(root, storage, root, plan_sha256, targets)
    }

    pub(crate) fn assess_candidates_for_restore(
        root: &File,
        storage: &Path,
        restore: &File,
        plan_sha256: String,
        targets: BTreeSet<String>,
    ) -> Result<Budget> {
        Self::assess_with(storage, restore, || {
            collect(root, plan_sha256, targets, Retention::Discard)
        })
    }

    pub(crate) fn assess_selected(
        root: &File,
        storage: &Path,
        restore: &File,
        plan_sha256: String,
        targets: &BTreeSet<String>,
    ) -> Result<Budget> {
        Self::assess_with(storage, restore, || {
            collect_borrowed(root, plan_sha256, targets, Retention::Discard)
        })
    }

    fn assess_with(
        storage: &Path,
        restore: &File,
        collect: impl FnOnce() -> Result<(Manifest, Vec<Vec<u8>>)>,
    ) -> Result<Budget> {
        let restore = Self::checked_restore_directory(restore)?;
        let storage = directory(storage, false).map_err(|_| "unsafeBackupDirectory")?;
        persistent(&storage)?;
        let (manifest, _) = collect()?;
        candidate_budget(&manifest, restore, &storage)
    }
    /// Caller supplies service-chosen targets and an exclusively managed source.
    /// Not a whole-system snapshot; no traversal of directory contents is implied.
    pub(crate) fn capture(
        root: &File,
        destination: &Path,
        plan_sha256: String,
        targets: BTreeSet<String>,
    ) -> Result<Self> {
        Self::capture_with_restore(root, destination, root, plan_sha256, targets)
    }

    /// The caller holds the actual reconstruction directory. Its volume, rather
    /// than the read-only source volume, must have room for the restored objects.
    /// This assessment does not grant reconstruction or reserve physical space.
    #[cfg(test)]
    pub(crate) fn capture_for_restore(
        root: &File,
        destination: &Path,
        restore: &File,
        plan_sha256: String,
        targets: BTreeSet<String>,
    ) -> Result<Self> {
        let restore = Self::checked_restore_directory(restore)?;
        Self::capture_with_restore(root, destination, restore, plan_sha256, targets)
    }

    /// Capture a tree whose caller keeps the selection for a later membership check.
    pub(crate) fn capture_selected(
        root: &File,
        destination: &Path,
        restore: Option<&File>,
        plan_sha256: String,
        targets: &BTreeSet<String>,
    ) -> Result<Self> {
        let restore = restore
            .map(Self::checked_restore_directory)
            .transpose()?
            .unwrap_or(root);
        let (manifest, payloads) = collect_borrowed(root, plan_sha256, targets, Retention::Retain)?;
        Self::publish_capture(root, destination, restore, manifest, payloads)
    }

    fn checked_restore_directory(restore: &File) -> Result<&File> {
        if !restore
            .metadata()
            .map_err(|_| "unsafeRestoreDirectory")?
            .is_dir()
        {
            return Err("unsafeRestoreDirectory");
        }
        Ok(restore)
    }

    fn capture_with_restore(
        root: &File,
        destination: &Path,
        restore: &File,
        plan_sha256: String,
        targets: BTreeSet<String>,
    ) -> Result<Self> {
        let (manifest, payloads) = collect(root, plan_sha256, targets, Retention::Retain)?;
        Self::publish_capture(root, destination, restore, manifest, payloads)
    }

    fn publish_capture(
        root: &File,
        destination: &Path,
        restore: &File,
        manifest: Manifest,
        payloads: Vec<Vec<u8>>,
    ) -> Result<Self> {
        let parent = destination.parent().ok_or("unsafeBackupDirectory")?;
        let leaf = destination
            .file_name()
            .and_then(|p| p.to_str())
            .ok_or("unsafeBackupDirectory")?;
        let storage = directory(parent, false).map_err(|_| "unsafeBackupDirectory")?;
        persistent(&storage)?;
        let budget = candidate_budget(&manifest, restore, &storage)?;
        if !budget.known_budget_fits {
            return Err("insufficientCandidateBackupBudget");
        }
        let manifest_bytes = manifest_budget::encoded_bytes(&manifest)?;
        let layout = crate::package_workspace_mount::output_memory::Layout::open(&storage)
            .map_err(|_| "unsafeBackupPublicationLayout")?;
        let publication = crate::package_workload::memory::preparation::Capture::publication()
            .map_err(source_memory_error)?;
        let dir = directory_at(&storage, leaf, true).map_err(|_| "unsafeBackupDirectory")?;
        // Each file is fully written and synced before releasing its retained
        // source bytes. Remaining bodies stay owned until their turn; fresh
        // source verification and trusted durable readback still follow.
        for (i, (entry, bytes)) in manifest.entries.iter().zip(payloads).enumerate() {
            if matches!(entry.object, Object::File { .. }) {
                layout
                    .verify_directory(&dir)
                    .map_err(|_| "unsafeBackupPublicationLayout")?;
                publication
                    .before_file_output(bytes.len() as u64, layout.copies())
                    .map_err(source_memory_error)?;
                write_new(&dir, &format!("{i:05}.bin"), &bytes)?;
                publication.after_read().map_err(source_memory_error)?;
                layout
                    .verify_directory(&dir)
                    .map_err(|_| "unsafeBackupPublicationLayout")?;
            }
        }
        // Detect modifications across the capture window before publishing a receipt.
        verify_scan_source(root, &manifest.entries, SourceMemory::Preparation)?;
        layout
            .verify_directory(&dir)
            .map_err(|_| "unsafeBackupPublicationLayout")?;
        publication
            .before_file_output(manifest_bytes, layout.copies())
            .map_err(source_memory_error)?;
        let manifest_digest = write_manifest_length(&dir, &manifest, manifest_bytes)?;
        dir.sync_all().map_err(|_| "backupIoFailed")?;
        publication.after_read().map_err(source_memory_error)?;
        layout
            .verify_directory(&dir)
            .map_err(|_| "unsafeBackupPublicationLayout")?;
        let backup = Self {
            directory: dir,
            manifest,
            digest: manifest_digest,
        };
        backup.verified_payloads(Retention::Discard)?;
        Ok(backup)
    }

    /// Expected digests must come from the caller's trusted transaction record,
    /// never from an untrusted sibling file inside the backup directory.
    pub fn open(path: &Path, manifest_sha256: &str, plan_sha256: &str) -> Result<Self> {
        if !fingerprint(manifest_sha256) || !fingerprint(plan_sha256) {
            return Err("invalidBackupRequest");
        }
        let dir = directory(path, false).map_err(|_| "unsafeBackupDirectory")?;
        persistent(&dir)?;
        let manifest = manifest_reader::read(&dir, manifest_sha256)?;
        if ![1, 2, 3, 4, 5].contains(&manifest.schema_version)
            || manifest.plan_sha256 != plan_sha256
        {
            return Err("backupPlanMismatch");
        }
        let backup = Self {
            directory: dir,
            manifest,
            digest: manifest_sha256.into(),
        };
        backup.verified_payloads(Retention::Discard)?;
        Ok(backup)
    }

    pub fn receipt(&self) -> Receipt {
        Receipt {
            manifest_sha256: self.digest.clone(),
            plan_sha256: self.manifest.plan_sha256.clone(),
            entries: self.manifest.entries.len(),
            files: self
                .manifest
                .entries
                .iter()
                .filter(|e| matches!(e.object, Object::File { .. }))
                .count(),
            symlinks: self
                .manifest
                .entries
                .iter()
                .filter(|entry| matches!(entry.object, Object::Symlink { .. }))
                .count(),
            hardlinks: self
                .manifest
                .entries
                .iter()
                .filter(|entry| matches!(entry.object, Object::Hardlink { .. }))
                .count(),
            link_target_bytes: self
                .manifest
                .entries
                .iter()
                .map(|entry| match &entry.object {
                    Object::Symlink { target, .. } => target.len() as u64,
                    _ => 0,
                })
                .sum(),
            extended_attribute_bytes: attribute_sizes(&self.manifest)
                .expect("validated backup attributes")
                .iter()
                .sum(),
            missing: self
                .manifest
                .entries
                .iter()
                .filter(|e| matches!(e.object, Object::Missing))
                .count(),
            content_bytes: self
                .manifest
                .entries
                .iter()
                .map(|e| {
                    if let Object::File { bytes, .. } = e.object {
                        bytes
                    } else {
                        0
                    }
                })
                .sum(),
            scope: "candidateFilesOnly".into(),
            can_execute: false,
        }
    }

    pub fn verified_receipt(&self) -> Result<Receipt> {
        self.verified_payloads(Retention::Discard)?;
        Ok(self.receipt())
    }

    fn verified_payloads(&self, retention: Retention) -> Result<Vec<Vec<u8>>> {
        if private_digest(&self.directory, "manifest.json", MAX_MANIFEST)?.1 != self.digest {
            return Err("backupManifestMismatch");
        }
        let entries = &self.manifest.entries;
        if entries.is_empty() || entries.len() > manifest_reader::MAX_ENTRIES {
            return Err("invalidBackupManifest");
        }
        let mut paths = std::collections::BTreeMap::new();
        let mut link_counts: BTreeMap<&str, u64> = BTreeMap::new();
        let mut total = 0;
        let mut payloads = vec![];
        for (i, entry) in entries.iter().enumerate() {
            let attributes = match &entry.object {
                Object::File { attributes, .. }
                | Object::Directory { attributes }
                | Object::Symlink { attributes, .. } => Some(attributes),
                Object::Missing | Object::Hardlink { .. } => None,
            };
            if attributes.is_some_and(|attributes| {
                (!attributes.extended.is_empty() || attributes.mode & 0o7000 != 0)
                    && ![3, 4, 5].contains(&self.manifest.schema_version)
            }) {
                return Err("invalidBackupManifest");
            }
            if let Some(attributes) = attributes {
                file_flags::validate(
                    attributes.file_flags,
                    matches!(entry.object, Object::Directory { .. }),
                )?;
                if attributes.file_flags != 0 && self.manifest.schema_version != 5 {
                    return Err("invalidBackupManifest");
                }
            }
            if !valid(&entry.path) || paths.insert(entry.path.as_str(), &entry.object).is_some() {
                return Err("invalidBackupManifest");
            }
            if let Some((parent, _)) = entry.path.rsplit_once('/') {
                match paths.get(parent) {
                    Some(Object::Directory { .. }) => (),
                    Some(Object::Missing) if matches!(entry.object, Object::Missing) => (),
                    _ => return Err("invalidBackupManifest"),
                }
            }
            let bytes = match &entry.object {
                Object::Hardlink { target } => {
                    if ![4, 5].contains(&self.manifest.schema_version)
                        || target == &entry.path
                        || !matches!(paths.get(target.as_str()), Some(Object::File { links, .. }) if *links > 1)
                    {
                        return Err("invalidBackupManifest");
                    }
                    *link_counts
                        .get_mut(target.as_str())
                        .ok_or("invalidBackupManifest")? += 1;
                    vec![]
                }
                Object::Symlink { attributes, target } => {
                    if ![2, 3, 4, 5].contains(&self.manifest.schema_version)
                        || !attributes.extended.is_empty()
                        || attributes.mode != 0o777
                        || attributes.file_flags != 0
                        || target.is_empty()
                        || target.len() > 4096
                        || target.contains(&0)
                    {
                        return Err("invalidBackupManifest");
                    }
                    validate_attributes(attributes)?;
                    vec![]
                }
                Object::File {
                    bytes,
                    sha256,
                    attributes,
                    links,
                } => {
                    if !(1..=16384).contains(links)
                        || (*links != 1 && ![4, 5].contains(&self.manifest.schema_version))
                    {
                        return Err("invalidBackupManifest");
                    }
                    link_counts.insert(&entry.path, 1);
                    if *bytes > MAX_FILE || !fingerprint(sha256) {
                        return Err("invalidBackupManifest");
                    }
                    validate_attributes(attributes)?;
                    total += *bytes;
                    if total > MAX_TOTAL {
                        return Err("backupTooLarge");
                    }
                    match retention {
                        Retention::Retain => {
                            let data =
                                read_private(&self.directory, &format!("{i:05}.bin"), *bytes)?;
                            if data.len() as u64 != *bytes || digest(&data) != *sha256 {
                                return Err("backupContentMismatch");
                            }
                            data
                        }
                        Retention::Discard => {
                            // Read the observed length and probe EOF before comparing
                            // with the declaration, preserving backupChanged errors.
                            let (actual, hash) =
                                private_digest(&self.directory, &format!("{i:05}.bin"), *bytes)?;
                            if actual != *bytes || hash != *sha256 {
                                return Err("backupContentMismatch");
                            }
                            vec![]
                        }
                    }
                }
                Object::Directory { attributes } => {
                    validate_attributes(attributes)?;
                    vec![]
                }
                Object::Missing => vec![],
            };
            if matches!(retention, Retention::Retain) {
                payloads.push(bytes);
            }
        }
        for (path, count) in link_counts {
            if !matches!(paths.get(path), Some(Object::File { links, .. }) if *links == count) {
                return Err("invalidBackupManifest");
            }
        }
        Ok(payloads)
    }

    /// Reconstruct ONLY into a newly-created private directory. Never overwrite an
    /// existing tree, remove live files, run hooks, or claim a system rollback.
    pub fn reconstruct(&self, destination: &Path) -> Result<Receipt> {
        let payloads = self.verified_payloads(Retention::Retain)?; // all corruption rejected before target writes
        let parent = destination.parent().ok_or("unsafeRestoreDirectory")?;
        let leaf = destination
            .file_name()
            .and_then(|p| p.to_str())
            .ok_or("unsafeRestoreDirectory")?;
        let storage = directory(parent, false).map_err(|_| "unsafeRestoreDirectory")?;
        self.check_restore_budget(&storage)?;
        let root = directory_at(&storage, leaf, true).map_err(|_| "unsafeRestoreDirectory")?;
        self.restore_contents(root, payloads)
    }

    /// Internal candidate construction only. Caller retains the private root's
    /// ownership/lock (including its registered mount); never overwrite content.
    pub(crate) fn reconstruct_empty(&self, destination: &File) -> Result<Receipt> {
        let payloads = self.verified_payloads(Retention::Retain)?;
        let metadata = destination
            .metadata()
            .map_err(|_| "unsafeRestoreDirectory")?;
        if !metadata.is_dir()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o7777 != 0o700
            || std::fs::read_dir(format!("/proc/self/fd/{}", destination.as_raw_fd()))
                .map_err(|_| "unsafeRestoreDirectory")?
                .next()
                .is_some()
        {
            return Err("restoreRequiresEmptyPrivateRoot");
        }
        self.check_restore_budget(destination)?;
        self.restore_contents(
            destination.try_clone().map_err(|_| "backupIoFailed")?,
            payloads,
        )
    }

    fn check_restore_budget(&self, storage: &File) -> Result<()> {
        file_flags::read(storage)?;
        let volume = volume(storage)?;
        let sizes: Vec<_> = self
            .manifest
            .entries
            .iter()
            .filter_map(|e| match &e.object {
                Object::File { bytes, .. } => Some(*bytes),
                Object::Symlink { target, .. } => Some(target.len() as u64),
                Object::Hardlink { .. } => Some(1),
                _ => None,
            })
            .collect();
        let dirs = self
            .manifest
            .entries
            .iter()
            .filter(|e| matches!(e.object, Object::Directory { .. }))
            .count();
        let (mut required_bytes, required_inodes) = restore_requirement(&sizes, dirs, volume)?;
        required_bytes = required_bytes
            .checked_add(crate::package_backup_budget::attribute_allocation(
                &attribute_sizes(&self.manifest)?,
                volume.unit,
            )?)
            .ok_or("spaceOverflow")?;
        if volume.available_bytes < required_bytes || volume.available_inodes < required_inodes {
            return Err("insufficientCandidateRestoreBudget");
        }
        Ok(())
    }
    fn restore_contents(&self, root: File, payloads: Vec<Vec<u8>>) -> Result<Receipt> {
        // Release each verified body after syncing its parent.
        for (entry, bytes) in self.manifest.entries.iter().zip(payloads) {
            if matches!(entry.object, Object::Missing) {
                continue;
            }
            let (parent, leaf) = match entry.path.rsplit_once('/') {
                Some((parent, leaf)) => (open(&root, parent)?.ok_or("restoreParentMissing")?, leaf),
                None => (
                    root.try_clone().map_err(|_| "backupIoFailed")?,
                    entry.path.as_str(),
                ),
            };
            match &entry.object {
                Object::Hardlink { target } => {
                    // All parents and the canonical regular file were verified before writes.
                    // The newly created root is private and exclusively held by this restore.
                    let (source_parent, source_leaf) = match target.rsplit_once('/') {
                        Some((path, leaf)) => {
                            (open(&root, path)?.ok_or("restoreParentMissing")?, leaf)
                        }
                        None => (
                            root.try_clone().map_err(|_| "backupIoFailed")?,
                            target.as_str(),
                        ),
                    };
                    if unsafe {
                        libc::linkat(
                            source_parent.as_raw_fd(),
                            name(source_leaf)?.as_ptr(),
                            parent.as_raw_fd(),
                            name(leaf)?.as_ptr(),
                            0,
                        )
                    } != 0
                    {
                        return Err("restoreWriteFailed");
                    }
                    open(&root, target)?
                        .ok_or("restoreParentMissing")?
                        .sync_all()
                        .map_err(|_| "backupIoFailed")?;
                }
                Object::Symlink { attributes, target } => {
                    let target =
                        CString::new(target.as_slice()).map_err(|_| "invalidBackupManifest")?;
                    let leaf = name(leaf)?;
                    if unsafe {
                        libc::symlinkat(target.as_ptr(), parent.as_raw_fd(), leaf.as_ptr())
                    } != 0
                    {
                        return Err("restoreWriteFailed");
                    }
                    let times = [
                        libc::timespec {
                            tv_sec: 0,
                            tv_nsec: libc::UTIME_OMIT,
                        },
                        libc::timespec {
                            tv_sec: attributes.mtime,
                            tv_nsec: attributes.mtime_nsec,
                        },
                    ];
                    if unsafe {
                        libc::fchownat(
                            parent.as_raw_fd(),
                            leaf.as_ptr(),
                            attributes.uid,
                            attributes.gid,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    } != 0
                        || unsafe {
                            libc::utimensat(
                                parent.as_raw_fd(),
                                leaf.as_ptr(),
                                times.as_ptr(),
                                libc::AT_SYMLINK_NOFOLLOW,
                            )
                        } != 0
                    {
                        return Err("restoreAttributesFailed");
                    }
                }
                Object::Directory { .. } => {
                    if unsafe { libc::mkdirat(parent.as_raw_fd(), name(leaf)?.as_ptr(), 0o700) }
                        != 0
                    {
                        return Err("restoreWriteFailed");
                    }
                }
                Object::File { attributes, .. } => {
                    let file = write_new(&parent, leaf, &bytes)?;
                    apply_attributes(&file, attributes)?;
                }
                Object::Missing => unreachable!(),
            }
            parent.sync_all().map_err(|_| "backupIoFailed")?;
        }
        // Children are complete before directory permissions and mtime are restored.
        for entry in self.manifest.entries.iter().rev() {
            if let Object::Directory { attributes } = &entry.object {
                apply_attributes(
                    &open(&root, &entry.path)?.ok_or("restoreParentMissing")?,
                    attributes,
                )?;
            }
        }
        root.sync_all().map_err(|_| "backupIoFailed")?;
        verify_scan(&root, &self.manifest.entries).map_err(|_| "restoreVerificationFailed")?;
        Ok(self.receipt())
    }
}
fn validate_attributes(a: &Attributes) -> Result<()> {
    if a.mode > 0o7777 || !(0..1_000_000_000).contains(&a.mtime_nsec) {
        return Err("unsupportedBackupAttributes");
    }
    extended::validate(&a.extended)?;
    Ok(())
}
fn apply_attributes(file: &File, a: &Attributes) -> Result<()> {
    validate_attributes(a)?;
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: a.mtime,
            tv_nsec: a.mtime_nsec,
        },
    ];
    if unsafe { libc::fchown(file.as_raw_fd(), a.uid, a.gid) } != 0
        || unsafe { libc::fchmod(file.as_raw_fd(), a.mode) } != 0
    {
        return Err("restoreAttributesFailed");
    }
    // Ownership/mode first: chown or chmod may clear capabilities or change ACLs.
    extended::apply(file, &a.extended)?;
    file_flags::apply(file, a.file_flags)?;
    if unsafe { libc::futimens(file.as_raw_fd(), times.as_ptr()) } != 0 {
        return Err("restoreAttributesFailed");
    }
    file.sync_all().map_err(|_| "backupIoFailed")
}

#[cfg(test)]
#[path = "package_backup_preparation_memory_tests.rs"]
mod preparation_memory_tests;
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        time::{SystemTime, UNIX_EPOCH},
    };
    fn snapshot(root: &File, path: &str) -> Result<(Entry, Vec<u8>)> {
        snapshot_source(root, path, SourceMemory::Recovery)
    }
    pub(super) struct Fixture(pub(super) std::path::PathBuf);
    impl Fixture {
        pub(super) fn new() -> Self {
            let base = std::env::var_os("ELYSIUM_BACKUP_TEST_ROOT")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let path = base.join(format!(
                "backup-test-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            // Legacy-format fixtures explicitly start without semantic flags;
            // the guest's parent directory may pass flags to newly created files.
            file_flags::apply(&File::open(&path).unwrap(), 0).unwrap();
            fs::create_dir(path.join("source")).unwrap();
            fs::create_dir(path.join("source/etc")).unwrap();
            fs::write(path.join("source/etc/config"), b"original\0bytes").unwrap();
            fs::set_permissions(
                path.join("source/etc/config"),
                fs::Permissions::from_mode(0o640),
            )
            .unwrap();
            for item in ["source", "source/etc", "source/etc/config"] {
                file_flags::apply(&File::open(path.join(item)).unwrap(), 0).unwrap();
            }
            Self(path)
        }
        pub(super) fn capture(&self, label: &str, targets: &[&str]) -> Result<Backup> {
            Backup::capture(
                &File::open(self.0.join("source")).unwrap(),
                &self.0.join(label),
                "a".repeat(64),
                targets.iter().map(|p| p.to_string()).collect(),
            )
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn source_snapshot_reads_selected_inode_after_replacement() {
        let fixture = Fixture::new();
        let root = File::open(fixture.0.join("source")).unwrap();
        let relative = "etc/config";
        let path = fixture.0.join("source").join(relative);
        let original = path.with_file_name("original");
        fs::rename(&path, &original).unwrap();
        fs::hard_link(&original, &path).unwrap();
        let mut held = open(&root, relative).unwrap().unwrap();
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"substitute").unwrap();
        let before = held.metadata().unwrap();
        let mut scan = SourceScan::new(&root, SourceMemory::Recovery);
        let (_, bytes) = snapshot_source_mode(
            &mut scan,
            relative,
            Some((&mut held, &before)),
            None,
            Retention::Retain,
        )
        .unwrap();
        assert_eq!(bytes, b"original\0bytes");
        let current = source_metadata(&open(&root, relative).unwrap())
            .unwrap()
            .unwrap();
        assert_ne!((before.dev(), before.ino()), (current.dev(), current.ino()));
    }

    #[test]
    fn candidate_scan_counts_old_sparse_files_without_creating_a_backup() {
        let f = Fixture::new();
        let sparse = File::create(f.0.join("source/etc/old-only")).unwrap();
        sparse.set_len(8193).unwrap();
        let source = File::open(f.0.join("source")).unwrap();
        let targets: BTreeSet<_> = ["etc/config", "etc/old-only", "new/child"]
            .map(str::to_owned)
            .into();
        let report =
            Backup::assess_candidates(&source, &f.0, "a".repeat(64), targets.clone()).unwrap();
        assert_eq!(
            (
                report.entries,
                report.files,
                report.directories,
                report.missing
            ),
            (5, 2, 1, 2)
        );
        assert_eq!(report.content_bytes, 8193 + 14);
        assert!(report.same_filesystem && report.known_budget_fits);
        assert!(!report.can_execute);
        assert_eq!(std::fs::read_dir(&f.0).unwrap().count(), 1);
        let backup =
            Backup::capture(&source, &f.0.join("backup"), "a".repeat(64), targets).unwrap();
        assert_eq!(backup.receipt().content_bytes, report.content_bytes);
        assert_eq!(backup.receipt().entries, report.entries);
        backup.reconstruct(&f.0.join("restore")).unwrap();
        assert_eq!(
            fs::metadata(f.0.join("restore/etc/old-only"))
                .unwrap()
                .len(),
            8193
        );
        assert!(!f.0.join("restore/new").exists());
    }

    #[test]
    fn earlier_budget_does_not_bypass_a_fresh_type_check() {
        let f = Fixture::new();
        let root = File::open(f.0.join("source")).unwrap();
        let targets: BTreeSet<_> = ["etc/config".to_owned()].into();
        let mut report = Backup::assess_candidates(&root, &f.0, "a".repeat(64), targets).unwrap();
        report.can_execute = true; // public report edits are never consumed by capture
        report.known_budget_fits = true;
        fs::rename(
            f.0.join("source/etc/config"),
            f.0.join("source/etc/original"),
        )
        .unwrap();
        let fifo = name(f.0.join("source/etc/config").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(
            f.capture("changed", &["etc/config"]).err(),
            Some("unsupportedBackupObject")
        );
        assert!(!f.0.join("changed").exists());
    }

    #[test]
    fn durable_backup_reopens_and_reconstructs_original_without_touching_source() {
        let f = Fixture::new();
        let backup = f.capture("backup", &["etc/config", "new/child"]).unwrap();
        let receipt = backup.receipt();
        assert_eq!(receipt.files, 1);
        assert_eq!(receipt.missing, 2);
        assert!(!receipt.can_execute);
        assert!(
            Backup::open(
                &f.0.join("backup"),
                &receipt.manifest_sha256,
                &receipt.plan_sha256
            )
            .is_err()
        ); // lock
        drop(backup);
        fs::write(f.0.join("source/etc/config"), b"changed after backup").unwrap();
        let reopened = Backup::open(
            &f.0.join("backup"),
            &receipt.manifest_sha256,
            &receipt.plan_sha256,
        )
        .unwrap();
        reopened.reconstruct(&f.0.join("reconstructed")).unwrap();
        assert_eq!(
            fs::read(f.0.join("reconstructed/etc/config")).unwrap(),
            b"original\0bytes"
        );
        assert_eq!(
            fs::metadata(f.0.join("reconstructed/etc/config"))
                .unwrap()
                .mode()
                & 0o777,
            0o640
        );
        assert!(!f.0.join("reconstructed/new").exists());
        assert_eq!(
            fs::read(f.0.join("source/etc/config")).unwrap(),
            b"changed after backup"
        );
        assert!(reopened.reconstruct(&f.0.join("source")).is_err());
        assert!(reopened.reconstruct(&f.0.join("reconstructed")).is_err());
    }

    #[test]
    fn corrupted_content_or_manifest_never_creates_restore_destination() {
        let f = Fixture::new();
        let b = f.capture("backup", &["etc/config"]).unwrap();
        let receipt = b.receipt();
        let payload = f.0.join("backup/00001.bin");
        let original = fs::read(&payload).unwrap();
        fs::write(&payload, b"bad").unwrap();
        assert!(b.reconstruct(&f.0.join("restore")).is_err());
        assert!(!f.0.join("restore").exists());
        fs::write(&payload, original).unwrap();
        fs::write(f.0.join("backup/manifest.json"), b"{}").unwrap();
        assert!(b.reconstruct(&f.0.join("restore")).is_err());
        assert!(!f.0.join("restore").exists());
        drop(b);
        assert!(
            Backup::open(
                &f.0.join("backup"),
                &receipt.manifest_sha256,
                &receipt.plan_sha256
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_uncovered_objects_attributes_paths_and_plan_mismatch() {
        let f = Fixture::new();
        symlink("etc", f.0.join("source/alias")).unwrap();
        assert!(f.capture("link", &["alias/config"]).is_err());
        let link = f.capture("link-final", &["alias"]).unwrap();
        assert_eq!(link.receipt().symlinks, 1);
        assert_eq!(link.receipt().files, 0);
        drop(link);
        assert!(f.capture("traversal", &["../outside"]).is_err());
        assert!(!f.0.join("traversal").exists());
        fs::hard_link(f.0.join("source/etc/config"), f.0.join("source/hard")).unwrap();
        assert!(f.capture("hard", &["hard"]).is_err());
        fs::remove_file(f.0.join("source/hard")).unwrap();
        let fifo = name(f.0.join("source/fifo").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(f.capture("fifo-backup", &["fifo"]).is_err());
        for label in ["link", "hard", "fifo-backup"] {
            assert!(!f.0.join(label).exists());
        }
        let b = f.capture("backup", &["etc/config"]).unwrap();
        let r = b.receipt();
        drop(b);
        assert!(Backup::open(&f.0.join("backup"), &r.manifest_sha256, &"b".repeat(64)).is_err());
        let file = File::open(f.0.join("source/etc/config")).unwrap();
        assert_eq!(
            unsafe {
                libc::fsetxattr(
                    file.as_raw_fd(),
                    name("user.test").unwrap().as_ptr(),
                    b"x".as_ptr().cast(),
                    1,
                    0,
                )
            },
            0
        );
        let backup = f.capture("xattr", &["etc/config"]).unwrap();
        assert_eq!(backup.manifest.schema_version, 3);
        backup.reconstruct(&f.0.join("xattr-restored")).unwrap();
        assert_eq!(
            extended::read(&file).unwrap(),
            extended::read(&File::open(f.0.join("xattr-restored/etc/config")).unwrap()).unwrap()
        );
    }

    #[test]
    fn symlinks_reopen_and_restore_bytes_ownership_time_without_following_targets() {
        use std::os::unix::ffi::OsStrExt;
        let f = Fixture::new();
        let outside = f.0.join("outside");
        fs::write(&outside, b"outside unchanged").unwrap();
        let outside_before = fs::metadata(&outside).unwrap();
        for (leaf, target) in [
            ("relative", b"config".as_slice()),
            ("dangling", b"missing"),
            ("absolute", outside.as_os_str().as_bytes()),
            ("upward", b"../../outside"),
            ("binary", b"non-utf8-\xff"),
        ] {
            let path = f.0.join("source/etc").join(leaf);
            symlink(std::ffi::OsStr::from_bytes(target), &path).unwrap();
            if unsafe { libc::geteuid() } == 0 && leaf == "relative" {
                assert_eq!(
                    unsafe {
                        libc::fchownat(
                            libc::AT_FDCWD,
                            name(path.to_str().unwrap()).unwrap().as_ptr(),
                            123,
                            456,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    },
                    0
                );
            }
            let times = [
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT,
                },
                libc::timespec {
                    tv_sec: 1700000000,
                    tv_nsec: 123456789,
                },
            ];
            assert_eq!(
                unsafe {
                    libc::utimensat(
                        libc::AT_FDCWD,
                        name(path.to_str().unwrap()).unwrap().as_ptr(),
                        times.as_ptr(),
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                },
                0
            );
        }
        let targets = [
            "etc/config",
            "etc/relative",
            "etc/dangling",
            "etc/absolute",
            "etc/upward",
            "etc/binary",
        ];
        let source = File::open(f.0.join("source")).unwrap();
        let budget = Backup::assess_candidates(
            &source,
            &f.0,
            "a".repeat(64),
            targets.map(str::to_owned).into(),
        )
        .unwrap();
        assert_eq!(
            (
                budget.files,
                budget.symlinks,
                budget.directories,
                budget.missing
            ),
            (1, 5, 1, 0)
        );
        assert_eq!(budget.content_bytes, 14);
        assert!(budget.link_target_bytes > 0 && budget.known_budget_fits && !budget.can_execute);
        let backup = f.capture("links", &targets).unwrap();
        assert_eq!(backup.manifest.schema_version, 2);
        let receipt = backup.receipt();
        assert_eq!(receipt.link_target_bytes, budget.link_target_bytes);
        assert_eq!(receipt.symlinks, 5);
        drop(backup);
        let reopened = Backup::open(
            &f.0.join("links"),
            &receipt.manifest_sha256,
            &receipt.plan_sha256,
        )
        .unwrap();
        reopened.reconstruct(&f.0.join("restore-links")).unwrap();
        let restored = File::open(f.0.join("restore-links")).unwrap();
        for path in targets {
            assert_eq!(
                snapshot(&source, path).unwrap().0,
                snapshot(&restored, path).unwrap().0
            );
        }
        assert_eq!(fs::read(&outside).unwrap(), b"outside unchanged");
        assert_eq!(
            attrs(&outside_before),
            attrs(&fs::metadata(&outside).unwrap())
        );
        assert!(!f.0.join("restore-links/etc/missing").exists());
    }

    #[test]
    fn symlink_cannot_be_a_restore_parent_and_legacy_manifest_cannot_hide_links() {
        let f = Fixture::new();
        symlink("etc", f.0.join("source/alias")).unwrap();
        assert!(f.capture("traverse", &["alias/config"]).is_err());
        assert!(!f.0.join("traverse").exists());
        let mut backup = f.capture("links", &["alias"]).unwrap();
        let original = backup.manifest.entries.clone();
        backup.manifest.entries.push(Entry {
            path: "alias/child".into(),
            object: Object::Missing,
        });
        assert!(backup.reconstruct(&f.0.join("invalid-parent")).is_err());
        assert!(!f.0.join("invalid-parent").exists());
        backup.manifest.entries = original;
        backup.manifest.schema_version = 1;
        assert!(backup.reconstruct(&f.0.join("invalid-version")).is_err());
        assert!(!f.0.join("invalid-version").exists());
        backup.manifest.schema_version = 2;
        if let Object::Symlink { target, .. } = &mut backup.manifest.entries[0].object {
            target.push(0);
        }
        assert!(backup.reconstruct(&f.0.join("invalid-target")).is_err());
        assert!(!f.0.join("invalid-target").exists());
    }

    fn set_attribute(file: &File, key: &str, value: &[u8]) {
        assert_eq!(
            unsafe {
                libc::fsetxattr(
                    file.as_raw_fd(),
                    name(key).unwrap().as_ptr(),
                    value.as_ptr().cast(),
                    value.len(),
                    0,
                )
            },
            0,
            "set {key}: {}",
            std::io::Error::last_os_error()
        );
    }

    fn named_user_acl() -> Vec<u8> {
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, permission, id) in [
            (1u16, 7u16, u32::MAX),
            (2, 4, 123),
            (4, 0, u32::MAX),
            (16, 4, u32::MAX),
            (32, 0, u32::MAX),
        ] {
            acl.extend(tag.to_le_bytes());
            acl.extend(permission.to_le_bytes());
            acl.extend(id.to_le_bytes());
        }
        acl
    }

    #[test]
    fn extended_attributes_acl_and_capabilities_survive_reopen_and_reconstruction() {
        let f = Fixture::new();
        let source = File::open(f.0.join("source")).unwrap();
        let file = File::open(f.0.join("source/etc/config")).unwrap();
        let dir = File::open(f.0.join("source/etc")).unwrap();
        set_attribute(&file, "user.binary", &[0, 255, 1]);
        set_attribute(&file, "user.empty", &[]);
        set_attribute(&file, "system.posix_acl_access", &named_user_acl());
        set_attribute(&dir, "system.posix_acl_default", &named_user_acl());
        set_attribute(&dir, "user.directory", b"preserved");
        if unsafe { libc::geteuid() } == 0 {
            let capability: Vec<u8> = [0x02000001u32, 1 << 10, 0, 0, 0]
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect();
            set_attribute(&file, "security.capability", &capability);
        }
        let budget =
            Backup::assess_candidates(&source, &f.0, "a".repeat(64), ["etc/config".into()].into())
                .unwrap();
        assert!(budget.extended_attribute_bytes > 0 && budget.restore_attribute_allocation >= 8192);
        let backup = f.capture("extended", &["etc/config"]).unwrap();
        assert_eq!(backup.manifest.schema_version, 3);
        let receipt = backup.receipt();
        drop(backup);
        let backup = Backup::open(
            &f.0.join("extended"),
            &receipt.manifest_sha256,
            &receipt.plan_sha256,
        )
        .unwrap();
        backup.reconstruct(&f.0.join("extended-restored")).unwrap();
        let restored = File::open(f.0.join("extended-restored")).unwrap();
        for path in ["etc", "etc/config"] {
            assert_eq!(
                snapshot(&source, path).unwrap().0,
                snapshot(&restored, path).unwrap().0
            );
        }
        // The default ACL on the restored directory also governs newly created files.
        let child = File::create(f.0.join("extended-restored/etc/new-child")).unwrap();
        assert!(
            extended::read(&child)
                .unwrap()
                .iter()
                .any(|attribute| attribute.name == "system.posix_acl_access")
        );
    }

    #[test]
    fn inherited_acl_is_removed_when_source_has_none_and_old_schema_rejects_xattrs() {
        let f = Fixture::new();
        let mut backup = f.capture("plain", &["etc/config"]).unwrap();
        let storage = File::open(&f.0).unwrap();
        set_attribute(&storage, "system.posix_acl_default", &named_user_acl());
        backup.reconstruct(&f.0.join("plain-restored")).unwrap();
        for path in ["etc", "etc/config"] {
            assert!(
                extended::read(&File::open(f.0.join("plain-restored").join(path)).unwrap())
                    .unwrap()
                    .is_empty()
            );
        }
        if let Object::File { attributes, .. } = &mut backup.manifest.entries[1].object {
            attributes.extended.push(ExtendedAttribute {
                name: "user.injected".into(),
                value: vec![],
            });
        }
        assert_eq!(
            backup.reconstruct(&f.0.join("old-version-xattr")).err(),
            Some("invalidBackupManifest")
        );
        assert!(!f.0.join("old-version-xattr").exists());
    }

    #[test]
    fn special_mode_bits_and_nondefault_owner_restore_only_inside_private_root() {
        let f = Fixture::new();
        let source_file = File::open(f.0.join("source/etc/config")).unwrap();
        if unsafe { libc::geteuid() } == 0 {
            assert_eq!(
                unsafe { libc::fchown(source_file.as_raw_fd(), 123, 456) },
                0
            );
        }
        fs::set_permissions(
            f.0.join("source/etc/config"),
            fs::Permissions::from_mode(0o6751),
        )
        .unwrap();
        fs::set_permissions(f.0.join("source/etc"), fs::Permissions::from_mode(0o3771)).unwrap();
        let backup = f.capture("special", &["etc/config"]).unwrap();
        assert_eq!(backup.manifest.schema_version, 3);
        let receipt = backup.receipt();
        drop(backup);
        let mut backup = Backup::open(
            &f.0.join("special"),
            &receipt.manifest_sha256,
            &receipt.plan_sha256,
        )
        .unwrap();
        backup.reconstruct(&f.0.join("special-restored")).unwrap();
        assert_eq!(
            fs::metadata(f.0.join("special-restored")).unwrap().mode() & 0o7777,
            0o700
        );
        let source = File::open(f.0.join("source")).unwrap();
        let restored = File::open(f.0.join("special-restored")).unwrap();
        for path in ["etc", "etc/config"] {
            assert_eq!(
                snapshot(&source, path).unwrap().0,
                snapshot(&restored, path).unwrap().0
            );
        }
        backup.manifest.schema_version = 1;
        assert_eq!(
            backup.reconstruct(&f.0.join("legacy-special")).err(),
            Some("invalidBackupManifest")
        );
        assert!(!f.0.join("legacy-special").exists());
    }

    #[test]
    fn complete_hardlink_group_reopens_with_shared_data_attributes_and_unique_payload() {
        let f = Fixture::new();
        fs::create_dir(f.0.join("source/other")).unwrap();
        for path in ["other/alias", "second"] {
            fs::hard_link(f.0.join("source/etc/config"), f.0.join("source").join(path)).unwrap();
        }
        fs::copy(
            f.0.join("source/etc/config"),
            f.0.join("source/equal-content"),
        )
        .unwrap();
        let file = File::open(f.0.join("source/etc/config")).unwrap();
        set_attribute(&file, "user.shared", b"same inode");
        if unsafe { libc::geteuid() } == 0 {
            assert_eq!(unsafe { libc::fchown(file.as_raw_fd(), 123, 456) }, 0);
        }
        fs::set_permissions(
            f.0.join("source/etc/config"),
            fs::Permissions::from_mode(0o6750),
        )
        .unwrap();
        let targets = ["etc/config", "other/alias", "second", "equal-content"];
        let source = File::open(f.0.join("source")).unwrap();
        let budget = Backup::assess_candidates(
            &source,
            &f.0,
            "a".repeat(64),
            targets.map(str::to_owned).into(),
        )
        .unwrap();
        assert_eq!(
            (
                budget.files,
                budget.hardlinks,
                budget.content_bytes,
                budget.missing
            ),
            (2, 2, 28, 0)
        );
        assert!(budget.known_budget_fits && !budget.can_execute);
        let (entries, payloads) = scan(
            &source,
            &targets.map(str::to_owned).into(),
            Retention::Retain,
        )
        .unwrap();
        for (entry, bytes) in entries.iter().zip(&payloads) {
            if matches!(entry.object, Object::Hardlink { .. }) {
                assert!(bytes.is_empty());
                assert_eq!(
                    bytes.capacity(),
                    0,
                    "duplicate payload retained its allocation"
                );
            }
        }
        drop(payloads);
        let backup = f.capture("hardlinks", &targets).unwrap();
        assert_eq!(backup.manifest.schema_version, 4);
        let receipt = backup.receipt();
        assert_eq!(
            (receipt.files, receipt.hardlinks, receipt.content_bytes),
            (2, 2, 28)
        );
        assert_eq!(fs::read_dir(f.0.join("hardlinks")).unwrap().count(), 3);
        drop(backup);
        let backup = Backup::open(
            &f.0.join("hardlinks"),
            &receipt.manifest_sha256,
            &receipt.plan_sha256,
        )
        .unwrap();
        backup.reconstruct(&f.0.join("restored")).unwrap();
        let canonical = fs::metadata(f.0.join("restored/etc/config")).unwrap();
        assert_eq!(canonical.nlink(), 3);
        assert_eq!(canonical.mode() & 0o7777, 0o6750);
        for path in ["other/alias", "second"] {
            let restored = fs::metadata(f.0.join("restored").join(path)).unwrap();
            assert_eq!(
                (restored.dev(), restored.ino(), restored.nlink()),
                (canonical.dev(), canonical.ino(), 3)
            );
            assert_eq!(attrs(&restored), attrs(&canonical));
            assert_eq!(
                extended::read(&File::open(f.0.join("restored").join(path)).unwrap()).unwrap(),
                extended::read(&file).unwrap()
            );
        }
        assert_ne!(
            fs::metadata(f.0.join("restored/equal-content"))
                .unwrap()
                .ino(),
            canonical.ino()
        );
        assert_ne!(file.metadata().unwrap().ino(), canonical.ino());
        fs::write(f.0.join("restored/second"), b"shared change").unwrap();
        assert_eq!(
            fs::read(f.0.join("restored/etc/config")).unwrap(),
            b"shared change"
        );
        assert_eq!(
            fs::read(f.0.join("restored/equal-content")).unwrap(),
            b"original\0bytes"
        );
        assert_eq!(
            fs::read(f.0.join("source/etc/config")).unwrap(),
            b"original\0bytes"
        );
    }

    #[test]
    fn hardlink_backup_and_reconstruction_fit_without_duplicate_payload_allocations() {
        const TEST: &str = "package_backup::tests::hardlink_backup_and_reconstruction_fit_without_duplicate_payload_allocations";
        const ENV: &str = "ELYSIUM_TEST_HARDLINK_MEMORY";
        if std::env::var(ENV).as_deref() != Ok("limited") {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
                .env(ENV, "limited")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert!(stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"));
            assert_eq!(stdout.matches("hardlink_memory_proof=").count(), 1);
            print!("{stdout}");
            return;
        }
        const BYTES: usize = 1024 * 1024;
        const LINKS: usize = 32;
        let f = Fixture::new();
        let mut source = File::create(f.0.join("source/etc/config")).unwrap();
        let buffer = [0x6b; 8192];
        let mut hash = Sha256::new();
        for _ in 0..BYTES / buffer.len() {
            source.write_all(&buffer).unwrap();
            hash.update(buffer);
        }
        source.sync_all().unwrap();
        drop(source);
        let expected = format!("{:x}", hash.finalize());
        let mut targets = BTreeSet::from(["etc/config".to_string()]);
        for n in 1..LINKS {
            let path = format!("alias-{n:03}");
            fs::hard_link(
                f.0.join("source/etc/config"),
                f.0.join("source").join(&path),
            )
            .unwrap();
            targets.insert(path);
        }
        let pages: u64 = fs::read_to_string("/proc/self/statm")
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        assert!(page > 0);
        let maximum = pages.checked_mul(page as u64).unwrap() + 16 * 1024 * 1024;
        let limit = libc::rlimit {
            rlim_cur: maximum,
            rlim_max: maximum,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
        let mut duplicates = Vec::<u8>::new();
        assert!(duplicates.try_reserve_exact(LINKS * BYTES).is_err());
        let root = File::open(f.0.join("source")).unwrap();
        fn logical_reads() -> Option<u64> {
            let text = match fs::read_to_string("/proc/self/io") {
                Ok(text) => text,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
                Err(error) => panic!("process read accounting: {error}"),
            };
            Some(
                text.lines()
                    .find_map(|line| line.strip_prefix("rchar: "))
                    .unwrap()
                    .parse()
                    .unwrap(),
            )
        }
        let reads = logical_reads();
        let (entries, payloads) = scan(&root, &targets, Retention::Retain).unwrap();
        let scan_reads = logical_reads()
            .zip(reads)
            .map(|(after, before)| after - before);
        // This is a separate child process. Allow proc accounting overhead,
        // but reject reading one complete payload for every hardlink alias.
        if let Some(reads) = scan_reads {
            assert!(
                (BYTES as u64..BYTES as u64 + 256 * 1024).contains(&reads),
                "scan reads {reads}"
            );
        }
        let reads = logical_reads();
        verify_scan(&root, &entries).unwrap();
        let verification_reads = logical_reads()
            .zip(reads)
            .map(|(after, before)| after - before);
        if let Some(reads) = verification_reads {
            assert!(
                (BYTES as u64..BYTES as u64 + 256 * 1024).contains(&reads),
                "verification reads {reads}"
            );
        }
        assert_eq!(
            entries
                .iter()
                .filter(|e| matches!(e.object, Object::Hardlink { .. }))
                .count(),
            LINKS - 1
        );
        assert_eq!(payloads.iter().map(Vec::len).sum::<usize>(), BYTES);
        for (entry, data) in entries.iter().zip(&payloads) {
            if matches!(entry.object, Object::Hardlink { .. }) {
                assert_eq!(data.capacity(), 0);
            }
        }
        drop(payloads);
        drop(entries);
        let backup =
            Backup::capture(&root, &f.0.join("bounded"), "a".repeat(64), targets.clone()).unwrap();
        let receipt = backup.verified_receipt().unwrap();
        assert_eq!(
            (receipt.files, receipt.hardlinks, receipt.content_bytes),
            (1, LINKS - 1, BYTES as u64)
        );
        drop(backup);
        let backup = Backup::open(
            &f.0.join("bounded"),
            &receipt.manifest_sha256,
            &receipt.plan_sha256,
        )
        .unwrap();
        let restored = backup.reconstruct(&f.0.join("bounded-restored")).unwrap();
        assert_eq!(restored.manifest_sha256, receipt.manifest_sha256);
        let canonical = fs::metadata(f.0.join("bounded-restored/etc/config")).unwrap();
        assert_eq!(canonical.nlink(), LINKS as u64);
        for path in &targets {
            let meta = fs::metadata(f.0.join("bounded-restored").join(path)).unwrap();
            assert_eq!(
                (meta.dev(), meta.ino(), meta.nlink()),
                (canonical.dev(), canonical.ino(), LINKS as u64)
            );
        }
        assert_ne!(
            (
                root.metadata().unwrap().dev(),
                fs::metadata(f.0.join("source/etc/config")).unwrap().ino()
            ),
            (canonical.dev(), canonical.ino())
        );
        assert_eq!(
            digest(&fs::read(f.0.join("bounded-restored/etc/config")).unwrap()),
            expected
        );
        assert_eq!(
            digest(&fs::read(f.0.join("source/etc/config")).unwrap()),
            expected
        );
        println!(
            "hardlink_memory_proof={}",
            serde_json::json!({
                "status":"PASS", "links":LINKS, "uniqueContentBytes":BYTES,
                "duplicatePayloadAllocations":0, "addressSpaceLimit":maximum,
                "scanReadRequestBytes":scan_reads, "verificationReadRequestBytes":verification_reads,
                "processReadAccountingAvailable":scan_reads.is_some() && verification_reads.is_some(),
                "wholeDuplicateGroupAllocationRefused":true, "originalBackupCaptured":true,
                "reopened":true, "reconstructed":true, "restoredLinkCount":canonical.nlink(),
                "contentSha256":expected, "manifestSha256":receipt.manifest_sha256,
                "fullTransactionMemoryBudget":false
            })
        );
    }

    #[test]
    fn oversized_manifest_metadata_refuses_before_extra_copies() {
        const TEST: &str =
            "package_backup::tests::oversized_manifest_metadata_refuses_before_extra_copies";
        const ENV: &str = "ELYSIUM_TEST_MANIFEST_METADATA_PREFLIGHT";
        let mode = std::env::var(ENV).unwrap_or_default();
        if !matches!(mode.as_str(), "paths" | "encoding") {
            let mut failures = Vec::new();
            for mode in ["paths", "encoding"] {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
                    .env(ENV, mode)
                    .output()
                    .unwrap();
                let stdout = String::from_utf8_lossy(&output.stdout);
                if output.status.success()
                    && stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;")
                    && stdout.matches("manifest_metadata_preflight_proof=").count() == 1
                {
                    print!("{stdout}");
                } else {
                    failures.push(format!(
                        "{mode}: status={:?} stdout={stdout} stderr={}",
                        output.status,
                        String::from_utf8_lossy(&output.stderr)
                    ));
                }
            }
            assert!(failures.is_empty(), "{}", failures.join("\n"));
            return;
        }
        let core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
        let (component, depth, count, extra) = if mode == "paths" {
            ("a".repeat(255), 12, 3000, 1024 * 1024)
        } else {
            ("\"".repeat(200), 20, 1100, 16 * 1024 * 1024)
        };
        let prefix = vec![component; depth].join("/");
        let targets: BTreeSet<_> = (0..count).map(|n| format!("{prefix}/f{n:06}")).collect();
        let raw_bytes = targets.iter().map(String::len).sum::<usize>();
        assert!(targets.iter().all(|p| valid(p)));
        assert_eq!(raw_bytes > MAX_MANIFEST as usize, mode == "paths");
        let path = std::env::temp_dir().join(format!(
            "elysium-manifest-budget-source-{}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let root = File::open(&path).unwrap();
        fs::remove_dir(&path).unwrap(); // Keep only the original empty directory FD.
        let destination = std::env::temp_dir().join(format!(
            "elysium-manifest-budget-uncreated-{}",
            std::process::id()
        ));
        assert!(!destination.exists());
        let pages: u64 = fs::read_to_string("/proc/self/statm")
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        assert!(page > 0);
        let maximum = pages.checked_mul(page as u64).unwrap() + extra;
        let limit = libc::rlimit {
            rlim_cur: maximum,
            rlim_max: maximum,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
        let mut large = Vec::<u8>::new();
        assert!(large.try_reserve_exact(32 * 1024 * 1024).is_err());
        assert_eq!(
            Backup::capture(&root, &destination, "a".repeat(64), targets).err(),
            Some("backupTooLarge")
        );
        assert!(!destination.exists());
        println!(
            "manifest_metadata_preflight_proof={}",
            serde_json::json!({
                "status":"PASS","mode":mode,"paths":count,"rawPathBytes":raw_bytes,
                "maxManifestBytes":MAX_MANIFEST,"extraAddressSpace":extra,"addressSpaceLimit":maximum,
                "largeAllocationRefused":true,"destinationAbsent":true,"fullTransactionMemoryBudget":false
            })
        );
    }

    #[test]
    fn fixed_reads_preserve_exact_contents_and_refuse_short_or_trailing_data() {
        let f = Fixture::new();
        let path = f.0.join("source/etc/config");
        for count in [0, 1, 8192, 1024 * 1024] {
            let expected = (0..count).map(|n| (n % 251) as u8).collect::<Vec<_>>();
            fs::write(&path, &expected).unwrap();
            let bytes =
                read_fixed(&mut File::open(&path).unwrap(), count as u64, "changed").unwrap();
            assert_eq!(bytes, expected);
            assert_eq!(bytes.capacity(), count);
            assert_eq!(
                read_fixed(&mut File::open(&path).unwrap(), count as u64 + 1, "short").unwrap_err(),
                "short"
            );
            if count > 0 {
                assert_eq!(
                    read_fixed(
                        &mut File::open(&path).unwrap(),
                        count as u64 - 1,
                        "trailing"
                    )
                    .unwrap_err(),
                    "trailing"
                );
            }
        }
    }

    #[test]
    fn verification_scans_fit_without_a_second_full_payload_set() {
        const TEST: &str =
            "package_backup::tests::verification_scans_fit_without_a_second_full_payload_set";
        const ENV: &str = "ELYSIUM_TEST_BACKUP_SCAN_MEMORY";
        if std::env::var(ENV).as_deref() != Ok("limited") {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
                .env(ENV, "limited")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert!(stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"));
            assert_eq!(stdout.matches("backup_scan_memory_proof=").count(), 1);
            print!("{stdout}");
            return;
        }
        const FILES: usize = 16;
        const BYTES: usize = 1024 * 1024;
        let f = Fixture::new();
        let mut targets = BTreeSet::new();
        let mut hashes = Vec::new();
        for n in 0..FILES {
            let path = format!("file-{n:03}");
            let mut file = File::create(f.0.join("source").join(&path)).unwrap();
            let buffer = [n as u8; 8192];
            let mut hash = Sha256::new();
            for _ in 0..BYTES / buffer.len() {
                file.write_all(&buffer).unwrap();
                hash.update(buffer);
            }
            file.sync_all().unwrap();
            hashes.push(format!("{:x}", hash.finalize()));
            targets.insert(path);
        }
        let pages: u64 = fs::read_to_string("/proc/self/statm")
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        assert!(page > 0);
        let maximum = pages.checked_mul(page as u64).unwrap() + 24 * 1024 * 1024;
        let limit = libc::rlimit {
            rlim_cur: maximum,
            rlim_max: maximum,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
        let mut both_sets = Vec::<u8>::new();
        assert!(both_sets.try_reserve_exact(2 * FILES * BYTES).is_err());
        let root = File::open(f.0.join("source")).unwrap();
        let backup = Backup::capture(
            &root,
            &f.0.join("bounded-scan"),
            "a".repeat(64),
            targets.clone(),
        )
        .unwrap();
        let receipt = backup.verified_receipt().unwrap();
        assert_eq!(
            (receipt.files, receipt.hardlinks, receipt.content_bytes),
            (FILES, 0, (FILES * BYTES) as u64)
        );
        let (checked, discarded) = scan(&root, &targets, Retention::Discard).unwrap();
        assert_eq!(checked, backup.manifest.entries);
        assert!(discarded.is_empty());
        assert_eq!(discarded.capacity(), 0);
        drop(checked);
        let rechecked = backup.verified_payloads(Retention::Discard).unwrap();
        assert!(rechecked.is_empty());
        assert_eq!(rechecked.capacity(), 0);
        let observed = Backup::observe_candidates(&root, "a".repeat(64), targets.clone()).unwrap();
        assert_eq!(
            observed,
            (
                receipt.manifest_sha256.clone(),
                receipt.entries,
                receipt.content_bytes
            )
        );
        let assessed =
            Backup::assess_candidates(&root, &f.0, "a".repeat(64), targets.clone()).unwrap();
        assert_eq!(
            (assessed.files, assessed.content_bytes),
            (FILES, receipt.content_bytes)
        );
        drop(backup);
        let backup = Backup::open(
            &f.0.join("bounded-scan"),
            &receipt.manifest_sha256,
            &receipt.plan_sha256,
        )
        .unwrap();
        let restored = backup
            .reconstruct(&f.0.join("bounded-scan-restored"))
            .unwrap();
        assert_eq!(restored.manifest_sha256, receipt.manifest_sha256);
        for (path, expected) in targets.iter().zip(&hashes) {
            let source = fs::metadata(f.0.join("source").join(path)).unwrap();
            let restored = fs::metadata(f.0.join("bounded-scan-restored").join(path)).unwrap();
            assert_eq!(source.nlink(), 1);
            assert_eq!(restored.nlink(), 1);
            assert_ne!(
                (source.dev(), source.ino()),
                (restored.dev(), restored.ino())
            );
            assert_eq!(
                digest(&fs::read(f.0.join("source").join(path)).unwrap()),
                *expected
            );
            assert_eq!(
                digest(&fs::read(f.0.join("bounded-scan-restored").join(path)).unwrap()),
                *expected
            );
        }
        println!(
            "backup_scan_memory_proof={}",
            serde_json::json!({
                "status":"PASS", "files":FILES, "bytesPerFile":BYTES,
                "uniqueContentBytes":FILES*BYTES, "addressSpaceLimit":maximum,
                "doublePayloadAllocationRefused":true, "originalBackupCaptured":true,
            "verificationPayloadBytesRetained":0,
                "observationMatchesOriginalManifest":true, "assessmentContentBytes":assessed.content_bytes,
                "reopened":true, "reconstructed":true, "contentSha256":hashes,
                "manifestSha256":receipt.manifest_sha256, "fullTransactionMemoryBudget":false
            })
        );
    }

    #[test]
    fn incomplete_or_changed_hardlink_groups_are_rejected_before_backup_creation() {
        let f = Fixture::new();
        fs::hard_link(f.0.join("source/etc/config"), f.0.join("outside-selection")).unwrap();
        assert_eq!(
            f.capture("partial", &["etc/config"]).err(),
            Some("incompleteHardlinkGroup")
        );
        assert!(!f.0.join("partial").exists());
        fs::rename(f.0.join("outside-selection"), f.0.join("source/alias")).unwrap();
        let root = File::open(f.0.join("source")).unwrap();
        let (manifest, _) = collect(
            &root,
            "a".repeat(64),
            ["etc/config".into(), "alias".into()].into(),
            Retention::Discard,
        )
        .unwrap();
        fs::remove_file(f.0.join("source/alias")).unwrap();
        fs::copy(f.0.join("source/etc/config"), f.0.join("source/alias")).unwrap();
        assert_eq!(
            verify_scan(&root, &manifest.entries),
            Err("backupSourceChanged")
        );
        let ordinary = f.capture("separate", &["etc/config", "alias"]).unwrap();
        assert_eq!(
            (ordinary.receipt().files, ordinary.receipt().hardlinks),
            (2, 0)
        );
        assert_eq!(ordinary.manifest.schema_version, 1);
    }

    #[test]
    fn malformed_hardlink_references_and_counts_never_create_restore_root() {
        let f = Fixture::new();
        for path in ["alias", "second"] {
            fs::hard_link(f.0.join("source/etc/config"), f.0.join("source").join(path)).unwrap();
        }
        let mut backup = f
            .capture("links", &["alias", "etc/config", "second"])
            .unwrap();
        let original = backup.manifest.entries.clone();
        let index = original
            .iter()
            .position(|e| e.path == "etc/config")
            .unwrap();
        for (n, target) in [
            "etc/config",
            "second",
            "etc",
            "../outside",
            "/absolute",
            "absent",
        ]
        .into_iter()
        .enumerate()
        {
            backup.manifest.entries = original.clone();
            backup.manifest.entries[index].object = Object::Hardlink {
                target: target.into(),
            };
            let dest = f.0.join(format!("invalid-reference-{n}"));
            assert_eq!(
                backup.reconstruct(&dest).err(),
                Some("invalidBackupManifest")
            );
            assert!(!dest.exists());
        }
        backup.manifest.entries = original.clone();
        backup.manifest.entries.last_mut().unwrap().object = Object::Hardlink {
            target: "etc/config".into(),
        };
        assert_eq!(
            backup.reconstruct(&f.0.join("chain")).err(),
            Some("invalidBackupManifest")
        );
        assert!(!f.0.join("chain").exists());
        backup.manifest.entries = original.clone();
        if let Object::File { links, .. } = &mut backup.manifest.entries[0].object {
            *links = 4;
        }
        assert_eq!(
            backup.reconstruct(&f.0.join("bad-count")).err(),
            Some("invalidBackupManifest")
        );
        assert!(!f.0.join("bad-count").exists());
        backup.manifest.entries = original;
        backup.manifest.schema_version = 3;
        assert_eq!(
            backup.reconstruct(&f.0.join("old-schema")).err(),
            Some("invalidBackupManifest")
        );
        assert!(!f.0.join("old-schema").exists());
    }

    #[test]
    fn restores_inode_flags_with_links_and_preserves_legacy_encoding() {
        let f = Fixture::new();
        let plain = f.capture("plain", &["etc/config"]).unwrap();
        assert_eq!(plain.manifest.schema_version, 1);
        let encoded = serde_json::to_string(&plain.manifest).unwrap();
        assert!(!encoded.contains("file_flags"));
        drop(plain);
        let file = File::open(f.0.join("source/etc/config")).unwrap();
        let dir = File::open(f.0.join("source/etc")).unwrap();
        file_flags::apply(&file, 0xc8).unwrap();
        file_flags::apply(&dir, 0x100c8).unwrap();
        fs::hard_link(f.0.join("source/etc/config"), f.0.join("source/alias")).unwrap();
        symlink("etc/config", f.0.join("source/link")).unwrap();
        let backup = f
            .capture("flags", &["etc/config", "alias", "link"])
            .unwrap();
        assert_eq!(backup.manifest.schema_version, 5);
        backup.reconstruct(&f.0.join("restored")).unwrap();
        assert_eq!(
            file_flags::read(&File::open(f.0.join("restored/etc/config")).unwrap()).unwrap(),
            0xc8
        );
        assert_eq!(
            file_flags::read(&File::open(f.0.join("restored/etc")).unwrap()).unwrap(),
            0x100c8
        );
        assert_eq!(
            fs::metadata(f.0.join("restored/alias")).unwrap().ino(),
            fs::metadata(f.0.join("restored/etc/config")).unwrap().ino()
        );
        assert_eq!(
            fs::read_link(f.0.join("restored/link")).unwrap(),
            Path::new("etc/config")
        );
        let receipt = backup.receipt();
        drop(backup);
        let backup = Backup::open(
            &f.0.join("flags"),
            &receipt.manifest_sha256,
            &receipt.plan_sha256,
        )
        .unwrap();
        backup.reconstruct(&f.0.join("reopened")).unwrap();
        assert_eq!(
            file_flags::read(&File::open(f.0.join("reopened/alias")).unwrap()).unwrap(),
            0xc8
        );
        let original = backup.manifest.entries.clone();
        file_flags::apply(&file, 0x40).unwrap();
        assert_eq!(
            verify_scan(&File::open(f.0.join("source")).unwrap(), &original),
            Err("backupSourceChanged")
        );
    }

    #[test]
    fn refuses_invalid_or_downgraded_inode_flags_before_restore_writes() {
        let f = Fixture::new();
        file_flags::apply(&File::open(f.0.join("source/etc/config")).unwrap(), 0x40).unwrap();
        let mut backup = f.capture("flags", &["etc/config"]).unwrap();
        let original = backup.manifest.entries.clone();
        for (n, flags) in [0x10, 0x20, 0x800, 0x100000, 0x20000000, 0x40000000, 0x10000]
            .into_iter()
            .enumerate()
        {
            backup.manifest.entries = original.clone();
            if let Object::File { attributes, .. } = &mut backup.manifest.entries[1].object {
                attributes.file_flags = flags;
            } else {
                panic!("file entry missing");
            }
            let target = f.0.join(format!("invalid-flags-{n}"));
            assert_eq!(
                backup.reconstruct(&target).err(),
                Some("unsupportedBackupFileFlags")
            );
            assert!(!target.exists());
        }
        backup.manifest.entries = original;
        backup.manifest.schema_version = 4;
        let target = f.0.join("downgraded-flags");
        assert_eq!(
            backup.reconstruct(&target).err(),
            Some("invalidBackupManifest")
        );
        assert!(!target.exists());
    }
}
