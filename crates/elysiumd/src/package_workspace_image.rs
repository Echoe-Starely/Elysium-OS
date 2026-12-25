//! Service-owned preallocated backing file. No formatting, mount, or activation.
//! Identity metadata is immutable; image contents may change within this scope.
use crate::{
    package_transaction::fingerprint,
    package_transaction_store::{directory, directory_at},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::CStr,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};

const MIN_BYTES: u64 = 32 * 1024 * 1024;
const MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Identity {
    schema_version: u8,
    reservation_id: String,
    bytes: u64,
    inode: u64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Receipt {
    pub scope: &'static str,
    pub reservation_id: String,
    pub manifest_sha256: String,
    pub bytes: u64,
    pub allocated_bytes: u64,
    pub can_execute: bool,
}
pub struct ReservedImage {
    dir: File,
    image: File,
    identity: Identity,
    digest: String,
    poisoned: bool,
}
fn invalid(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
pub(crate) fn raw_file(fd: i32) -> io::Result<File> {
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}
fn private(m: &fs::Metadata) -> bool {
    m.is_file()
        && m.nlink() == 1
        && m.uid() == unsafe { libc::geteuid() }
        && m.mode() & 0o7777 == 0o600
}
pub(crate) fn ext4(dir: &File) -> io::Result<()> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(dir.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // Restrict the first backend to the filesystem used in allocation testing.
    if unsafe { stat.assume_init() }.f_type != 0xef53 || dir.metadata()?.mode() & 0o7777 != 0o700 {
        return Err(invalid("private ext4 workspace required"));
    }
    Ok(())
}
fn pin(dir: &File, name: &CStr) -> io::Result<File> {
    raw_file(unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    })
}
fn open_file(dir: &File, name: &CStr, write: bool) -> io::Result<File> {
    let pinned = pin(dir, name)?;
    let meta = pinned.metadata()?;
    if !private(&meta) {
        return Err(invalid("unsafe workspace file"));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))?;
    if (file.metadata()?.dev(), file.metadata()?.ino()) != (meta.dev(), meta.ino()) {
        return Err(invalid("workspace file changed"));
    }
    Ok(file)
}
fn names(dir: &File) -> io::Result<()> {
    let mut found = Vec::new();
    for entry in fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))? {
        if found.len() >= 2 {
            return Err(invalid("unexpected workspace entry"));
        }
        found.push(entry?.file_name());
    }
    found.sort();
    if found
        != [
            std::ffi::OsString::from("identity.json"),
            std::ffi::OsString::from("image.bin"),
        ]
    {
        return Err(invalid("incomplete workspace publication"));
    }
    Ok(())
}
fn read_identity(dir: &File) -> io::Result<Vec<u8>> {
    names(dir)?;
    read_private(dir, c"identity.json")
}
pub(crate) fn read_private(dir: &File, name: &CStr) -> io::Result<Vec<u8>> {
    let mut file = open_file(dir, name, false)?;
    let before = file.metadata()?;
    if before.len() > 4096 {
        return Err(invalid("oversized workspace identity"));
    }
    let mut bytes = Vec::new();
    (&mut file).take(4097).read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    let named = pin(dir, name)?.metadata()?;
    if bytes.len() as u64 != before.len()
        || !private(&after)
        || !private(&named)
        || (before.len(), before.ctime(), before.ctime_nsec())
            != (after.len(), after.ctime(), after.ctime_nsec())
        || (before.dev(), before.ino()) != (named.dev(), named.ino())
    {
        return Err(invalid("workspace identity changed"));
    }
    Ok(bytes)
}
impl ReservedImage {
    /// Caller chooses a provisioned private parent. No overwrite or cleanup on failure.
    pub fn create(path: &Path, bytes: u64, reservation_id: &str) -> io::Result<Self> {
        let parent = directory(
            path.parent()
                .ok_or_else(|| invalid("workspace parent missing"))?,
            false,
        )?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| invalid("invalid workspace name"))?;
        Self::create_at(&parent, name, bytes, reservation_id)
    }
    pub(crate) fn create_at(
        parent: &File,
        name: &str,
        bytes: u64,
        reservation_id: &str,
    ) -> io::Result<Self> {
        if !fingerprint(reservation_id)
            || !(MIN_BYTES..=MAX_BYTES).contains(&bytes)
            || !bytes.is_multiple_of(4096)
        {
            return Err(invalid("invalid workspace allocation request"));
        }
        ext4(parent)?;
        let volume = crate::package_transaction_budget::observe(parent).map_err(invalid)?;
        let needed = bytes + crate::package_artifacts::FREE_FLOOR + 4 * volume.allocation_unit;
        if volume.available_bytes < needed || volume.available_inodes < 132 {
            return Err(invalid("insufficient workspace space"));
        }
        let dir = directory_at(parent, name, true)?;
        ext4(&dir)?;
        let image = raw_file(unsafe {
            libc::openat(
                dir.as_raw_fd(),
                c"image.bin".as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        })?;
        let code = unsafe { libc::posix_fallocate(image.as_raw_fd(), 0, bytes as i64) };
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code));
        }
        image.sync_all()?;
        let identity = Identity {
            schema_version: 1,
            reservation_id: reservation_id.into(),
            bytes,
            inode: image.metadata()?.ino(),
        };
        let encoded = serde_json::to_vec(&identity).map_err(io::Error::other)?;
        let mut pending = raw_file(unsafe {
            libc::openat(
                dir.as_raw_fd(),
                c".pending".as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        })?;
        pending.write_all(&encoded)?;
        pending.sync_all()?;
        if unsafe {
            libc::linkat(
                dir.as_raw_fd(),
                c".pending".as_ptr(),
                dir.as_raw_fd(),
                c"identity.json".as_ptr(),
                0,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        dir.sync_all()?;
        if unsafe { libc::unlinkat(dir.as_raw_fd(), c".pending".as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        dir.sync_all()?;
        let value = Self {
            dir,
            image,
            identity,
            digest: hash(&encoded),
            poisoned: false,
        };
        value.validate()?;
        Ok(value)
    }
    /// Expected identity/hash must come from prior trusted service evidence.
    pub fn open(path: &Path, digest: &str, reservation_id: &str) -> io::Result<Self> {
        if !fingerprint(digest) || !fingerprint(reservation_id) {
            return Err(invalid("invalid expected workspace identity"));
        }
        Self::from_dir(directory(path, false)?, digest, reservation_id)
    }
    pub(crate) fn open_at(
        parent: &File,
        name: &str,
        digest: &str,
        reservation_id: &str,
    ) -> io::Result<Self> {
        Self::from_dir(directory_at(parent, name, false)?, digest, reservation_id)
    }
    fn from_dir(dir: File, digest: &str, reservation_id: &str) -> io::Result<Self> {
        if !fingerprint(digest) || !fingerprint(reservation_id) {
            return Err(invalid("invalid expected workspace identity"));
        }
        ext4(&dir)?;
        let bytes = read_identity(&dir)?;
        if hash(&bytes) != digest {
            return Err(invalid("workspace identity digest mismatch"));
        }
        let identity: Identity = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if identity.schema_version != 1
            || identity.reservation_id != reservation_id
            || !(MIN_BYTES..=MAX_BYTES).contains(&identity.bytes)
            || !identity.bytes.is_multiple_of(4096)
        {
            return Err(invalid("workspace identity mismatch"));
        }
        let image = open_file(&dir, c"image.bin", true)?;
        let value = Self {
            dir,
            image,
            identity,
            digest: digest.into(),
            poisoned: false,
        };
        value.validate()?;
        Ok(value)
    }
    pub(crate) fn verify_location(&self, parent: &File, name: &str) -> io::Result<()> {
        let name = std::ffi::CString::new(name).map_err(io::Error::other)?;
        let named = pin(parent, &name)?.metadata()?;
        let held = self.dir.metadata()?;
        if !named.is_dir() || (named.dev(), named.ino()) != (held.dev(), held.ino()) {
            return Err(invalid("workspace directory replaced"));
        }
        Ok(())
    }
    fn validate(&self) -> io::Result<()> {
        if self.poisoned {
            return Err(invalid("workspace requires reopen"));
        }
        ext4(&self.dir)?;
        if hash(&read_identity(&self.dir)?) != self.digest {
            return Err(invalid("workspace identity changed"));
        }
        let held = self.image.metadata()?;
        let named = pin(&self.dir, c"image.bin")?.metadata()?;
        if !private(&held)
            || !private(&named)
            || held.dev() != self.dir.metadata()?.dev()
            || held.ino() != self.identity.inode
            || held.len() != self.identity.bytes
            || held
                .blocks()
                .checked_mul(512)
                .is_none_or(|n| n < self.identity.bytes)
            || (held.dev(), held.ino()) != (named.dev(), named.ino())
        {
            return Err(invalid("workspace image replaced, sparse or unsafe"));
        }
        Ok(())
    }
    pub fn receipt(&self) -> io::Result<Receipt> {
        self.validate()?;
        Ok(Receipt {
            scope: "preallocatedPrivateImageOnly",
            reservation_id: self.identity.reservation_id.clone(),
            manifest_sha256: self.digest.clone(),
            bytes: self.identity.bytes,
            allocated_bytes: self.image.metadata()?.blocks() * 512,
            can_execute: false,
        })
    }
    /// Internal adapter only. Callback is trusted code, not a security sandbox.
    pub fn with_image<T>(
        &mut self,
        operation: impl FnOnce(&File) -> io::Result<T>,
    ) -> io::Result<T> {
        let result = (|| {
            self.validate()?;
            let result = operation(&self.image)?;
            self.image.sync_all()?;
            self.validate()?;
            Ok(result)
        })();
        result.inspect_err(|_| self.poisoned = true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let base = std::env::var_os("ELYSIUM_BACKUP_TEST_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let path = base.join(format!(
                "workspace-image-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
        fn path(&self) -> PathBuf {
            self.0.join("reserved")
        }
        fn create(&self) -> ReservedImage {
            ReservedImage::create(&self.path(), MIN_BYTES, &"a".repeat(64)).unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn allocation_roundtrip_identity_lock_and_callback_failure() {
        let f = Fixture::new();
        let mut image = f.create();
        let receipt = image.receipt().unwrap();
        assert!(receipt.allocated_bytes >= MIN_BYTES);
        assert!(!receipt.can_execute);
        assert!(
            ReservedImage::open(&f.path(), &receipt.manifest_sha256, &receipt.reservation_id)
                .is_err()
        );
        image
            .with_image(|file| {
                use std::os::unix::fs::FileExt;
                file.write_all_at(b"private image bytes", 0)
            })
            .unwrap();
        drop(image);
        assert!(ReservedImage::open(&f.path(), &"b".repeat(64), &receipt.reservation_id).is_err());
        assert!(ReservedImage::open(&f.path(), &receipt.manifest_sha256, &"b".repeat(64)).is_err());
        let mut reopened =
            ReservedImage::open(&f.path(), &receipt.manifest_sha256, &receipt.reservation_id)
                .unwrap();
        assert!(
            reopened
                .with_image(|_| Err::<(), _>(io::Error::other("injected")))
                .is_err()
        );
        assert!(reopened.receipt().is_err());
    }
    #[test]
    fn replacement_truncation_and_metadata_damage_rejected() {
        for damage in ["replace", "truncate", "sparse", "identity", "pending"] {
            let f = Fixture::new();
            let image = f.create();
            match damage {
                "replace" => {
                    fs::rename(f.path().join("image.bin"), f.0.join("old")).unwrap();
                    fs::write(f.path().join("image.bin"), b"other").unwrap();
                }
                "truncate" => image.image.set_len(0).unwrap(),
                "sparse" => assert_eq!(
                    unsafe {
                        libc::fallocate(
                            image.image.as_raw_fd(),
                            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                            0,
                            MIN_BYTES as i64,
                        )
                    },
                    0
                ),
                "identity" => fs::write(f.path().join("identity.json"), b"{}").unwrap(),
                _ => fs::write(f.path().join(".pending"), b"partial").unwrap(),
            }
            assert!(image.receipt().is_err());
        }
    }
    #[test]
    fn unsafe_files_partial_stores_and_existing_paths_never_reset() {
        for damage in ["symlink", "hardlink", "mode", "missing"] {
            let f = Fixture::new();
            let image = f.create();
            let receipt = image.receipt().unwrap();
            drop(image);
            let path = f.path().join("image.bin");
            match damage {
                "symlink" => {
                    fs::rename(&path, f.0.join("old")).unwrap();
                    symlink(f.0.join("old"), &path).unwrap();
                }
                "hardlink" => fs::hard_link(&path, f.0.join("alias")).unwrap(),
                "mode" => fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap(),
                _ => fs::remove_file(f.path().join("identity.json")).unwrap(),
            }
            assert!(
                ReservedImage::open(&f.path(), &receipt.manifest_sha256, &receipt.reservation_id)
                    .is_err()
            );
            assert!(ReservedImage::create(&f.path(), MIN_BYTES, &receipt.reservation_id).is_err());
        }
        let f = Fixture::new();
        assert!(ReservedImage::create(&f.path(), 0, &"a".repeat(64)).is_err());
        assert!(!f.path().exists());
    }
}
