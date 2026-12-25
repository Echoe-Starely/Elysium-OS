//! Cooperative exclusion between live configuration/package writers and U3.
//! Locks are nonblocking and never constitute authorization to perform a write.
use std::{
    ffi::CStr,
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};

const NAME: &CStr = c"elysium-system-mutation.lock";
const WRITERS: &CStr = c"elysium-system-writers.lock";
struct Guard {
    name: &'static CStr,
    directory: File,
    lock: File,
}
// A service started by procd opens its own PersistentData descriptor. Holding
// NAME exclusively across stop/start would deny that service its data volume,
// including on rollback. Writers always take NAME first, then WRITERS.
pub(crate) struct Shared(Guard, Guard);
pub(crate) struct AppInstall(Guard, Guard);
pub(crate) struct Exclusive(Guard);
/// Only independent shared-volume data, never configuration or package state.
/// App startup must remain possible while a candidate awaits confirmation.
pub(crate) struct PersistentData(Guard);
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn open_at(directory: &File, name: &CStr, flags: i32) -> io::Result<File> {
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}
fn check_file(file: &File) -> io::Result<()> {
    let m = file.metadata()?;
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.nlink() != 1
        || m.len() != 0
        || m.mode() & 0o7777 != 0o600
    {
        return Err(invalid("untrusted system mutation lock"));
    }
    Ok(())
}
fn same(left: &File, right: &File) -> io::Result<()> {
    let a = left.metadata()?;
    let b = right.metadata()?;
    if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
        return Err(invalid("system mutation lock replaced"));
    }
    Ok(())
}
impl Guard {
    fn acquire(directory: &Path, exclusive: bool) -> io::Result<Self> {
        Self::named(directory, NAME, exclusive)
    }
    fn named(directory: &Path, name: &'static CStr, exclusive: bool) -> io::Result<Self> {
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(directory)?;
        let meta = directory.metadata()?;
        if meta.uid() != unsafe { libc::geteuid() }
            || (meta.mode() & 0o022 != 0 && meta.mode() & libc::S_ISVTX == 0)
        {
            return Err(invalid("untrusted mutation lock directory"));
        }
        let lock = match open_at(
            &directory,
            name,
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
        ) {
            Ok(file) => file,
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
                let original = open_at(&directory, name, libc::O_PATH)?;
                check_file(&original)?;
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
                    .open(format!("/proc/self/fd/{}", original.as_raw_fd()))?;
                same(&original, &file)?;
                file
            }
            Err(e) => return Err(e),
        };
        check_file(&lock)?;
        if unsafe {
            libc::flock(
                lock.as_raw_fd(),
                (if exclusive {
                    libc::LOCK_EX
                } else {
                    libc::LOCK_SH
                }) | libc::LOCK_NB,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let value = Self {
            name,
            directory,
            lock,
        };
        value.validate()?;
        Ok(value)
    }
    fn validate(&self) -> io::Result<()> {
        check_file(&self.lock)?;
        let current = open_at(&self.directory, self.name, libc::O_PATH)?;
        check_file(&current)?;
        same(&self.lock, &current)
    }
}
fn root_authority() -> io::Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "system mutation coordination requires root",
        ));
    }
    Ok(())
}
fn barrier(path: &Path, blocked: &str) -> io::Result<()> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let m = file.metadata()?;
    if !m.is_file() || m.uid() != 0 || m.nlink() != 1 || m.mode() & 0o077 != 0 || m.len() > 65536 {
        return Err(invalid("untrusted update mutation barrier"));
    }
    for parent in path.ancestors().skip(1) {
        let m = fs::symlink_metadata(parent)?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(invalid("untrusted update barrier parent"));
        }
    }
    let mut bytes = Vec::new();
    file.by_ref().take(65537).read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err(invalid("update barrier too large"));
    }
    let value: serde_json::Value = serde_json::from_slice(&bytes)?;
    let phase = value["phase"]
        .as_str()
        .ok_or_else(|| invalid("invalid update mutation phase"))?;
    if value["schemaVersion"] != 1
        || !["preparing", "prepared", "armed", "confirmed"].contains(&phase)
    {
        return Err(invalid("invalid update mutation barrier"));
    }
    if phase == blocked {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "finish or cancel the pending system update first",
        ));
    }
    Ok(())
}
impl Shared {
    fn at(dir: &Path) -> io::Result<Self> {
        Ok(Self(
            Guard::acquire(dir, false)?,
            Guard::named(dir, WRITERS, false)?,
        ))
    }
    pub(crate) fn acquire() -> io::Result<Self> {
        root_authority()?;
        let value = Self::at(Path::new("/tmp"))?;
        barrier(Path::new("/etc/elysium/update/prepared.json"), "armed")?;
        barrier(Path::new("/etc/elysium/update/pending.json"), "prepared")?;
        Ok(value)
    }
    pub(crate) fn validate(&self) -> io::Result<()> {
        self.0.validate()?;
        self.1.validate()
    }
}
impl AppInstall {
    fn at(dir: &Path) -> io::Result<Self> {
        Ok(Self(
            Guard::acquire(dir, false)?,
            Guard::named(dir, WRITERS, true)?,
        ))
    }
    pub(crate) fn acquire() -> io::Result<Self> {
        root_authority()?;
        Self::at(Path::new("/tmp"))
    }
    pub(crate) fn validate(&self) -> io::Result<()> {
        self.0.validate()?;
        self.1.validate()
    }
}
impl Exclusive {
    pub(crate) fn acquire() -> io::Result<Self> {
        root_authority()?;
        Ok(Self(Guard::acquire(Path::new("/tmp"), true)?))
    }
    pub(crate) fn validate(&self) -> io::Result<()> {
        self.0.validate()
    }
}
impl PersistentData {
    pub(crate) fn acquire() -> io::Result<Self> {
        root_authority()?;
        Ok(Self(Guard::acquire(Path::new("/tmp"), false)?))
    }
    pub(crate) fn validate(&self) -> io::Result<()> {
        self.0.validate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        sync::atomic::{AtomicUsize, Ordering},
    };
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "elysium-mutation-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&p).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
            Self(p)
        }
        fn file(&self) -> std::path::PathBuf {
            self.0.join(NAME.to_str().unwrap())
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn app_install_allows_independent_data_opens_but_still_excludes_all_writers() {
        let f = Fixture::new();
        let data = || PersistentData(Guard::acquire(&f.0, false).unwrap());
        let running = data();
        let install = AppInstall::at(&f.0).unwrap();
        for _ in ["activate", "restore"] {
            data().validate().unwrap();
            running.validate().unwrap();
            install.validate().unwrap();
            assert_eq!(
                AppInstall::at(&f.0).err().unwrap().kind(),
                io::ErrorKind::WouldBlock
            );
            assert_eq!(
                Shared::at(&f.0).err().unwrap().kind(),
                io::ErrorKind::WouldBlock
            );
            assert_eq!(
                Guard::acquire(&f.0, true).err().unwrap().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        drop(install);
        drop(running);
        let writer = Shared::at(&f.0).unwrap();
        Shared::at(&f.0).unwrap().validate().unwrap();
        assert!(AppInstall::at(&f.0).is_err());
        drop(writer);
        let update = Guard::acquire(&f.0, true).unwrap();
        assert!(AppInstall::at(&f.0).is_err());
        assert!(Guard::acquire(&f.0, false).is_err());
        drop(update);
        AppInstall::at(&f.0).unwrap().validate().unwrap();
    }
    #[test]
    fn app_install_detects_replaced_writer_lock() {
        let f = Fixture::new();
        let install = AppInstall::at(&f.0).unwrap();
        let path = f.0.join(WRITERS.to_str().unwrap());
        fs::rename(&path, f.0.join("old-writers")).unwrap();
        symlink("/dev/zero", path).unwrap();
        assert!(install.validate().is_err());
        assert!(Shared::at(&f.0).is_err());
    }
    #[test]
    fn system_mutation_shared_writers_and_update_exclude_each_other_and_release_on_drop() {
        let f = Fixture::new();
        let a = Guard::acquire(&f.0, false).unwrap();
        let b = Guard::acquire(&f.0, false).unwrap();
        assert_eq!(
            Guard::acquire(&f.0, true).err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(a);
        drop(b);
        let update = Guard::acquire(&f.0, true).unwrap();
        assert_eq!(
            Guard::acquire(&f.0, false).err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            Guard::acquire(&f.0, true).err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        let inode = update.lock.metadata().unwrap().ino();
        drop(update);
        assert_eq!(
            Guard::acquire(&f.0, false)
                .unwrap()
                .lock
                .metadata()
                .unwrap()
                .ino(),
            inode
        );
    }
    #[test]
    fn system_mutation_refuses_links_special_files_and_modified_lock() {
        let f = Fixture::new();
        symlink("/dev/zero", f.file()).unwrap();
        assert!(Guard::acquire(&f.0, true).is_err());
        fs::remove_file(f.file()).unwrap();
        let g = Guard::acquire(&f.0, true).unwrap();
        fs::hard_link(f.file(), f.0.join("alias")).unwrap();
        assert!(g.validate().is_err());
        drop(g);
        assert!(Guard::acquire(&f.0, true).is_err());
        fs::remove_file(f.0.join("alias")).unwrap();
        fs::write(f.file(), b"changed").unwrap();
        assert!(Guard::acquire(&f.0, true).is_err());
        fs::remove_file(f.file()).unwrap();
        let c = std::ffi::CString::new(f.file().as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(Guard::acquire(&f.0, true).is_err());
    }
    #[test]
    fn system_mutation_detects_replaced_path_while_original_is_held() {
        let f = Fixture::new();
        let g = Guard::acquire(&f.0, true).unwrap();
        fs::rename(f.file(), f.0.join("old")).unwrap();
        let replacement = Guard::acquire(&f.0, true).unwrap();
        assert!(g.validate().is_err());
        replacement.validate().unwrap();
    }
}
