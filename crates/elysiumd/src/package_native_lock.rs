//! APK's advisory lock for preparing a consistent candidate, not execution authority.
//! Never delete the lock file: another APK process may already have its inode open.
use std::{
    ffi::CStr,
    fs::{File, OpenOptions},
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
};

const DIRECTORIES: [&CStr; 3] = [c"lib", c"apk", c"db"];

pub struct NativeApkLock {
    root: File,
    directories: Vec<File>,
    lock: File,
    mutation: Option<crate::system_mutation::Shared>,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn open_at(parent: &File, name: &CStr, flags: i32) -> io::Result<File> {
    // Every component is a fixed name relative to a retained directory descriptor.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o600,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

fn directory(file: &File) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
    {
        return Err(invalid("untrusted APK database directory"));
    }
    Ok(())
}

fn lock_file(file: &File) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.len() != 0
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o600
    {
        return Err(invalid("untrusted APK lock file"));
    }
    Ok(())
}

fn same_inode(left: &File, right: &File) -> io::Result<()> {
    let a = left.metadata()?;
    let b = right.metadata()?;
    if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
        return Err(invalid("APK lock path replaced"));
    }
    Ok(())
}

impl NativeApkLock {
    /// Fixed local APK path, nonblocking. No OPKG fallback or caller-supplied path.
    /// Caller must already hold the service coordinator before acquiring this lock.
    pub fn acquire() -> io::Result<Self> {
        let mutation = crate::system_mutation::Shared::acquire()?;
        let mut value = Self::acquire_local()?;
        value.mutation = Some(mutation);
        Ok(value)
    }
    pub(crate) fn acquire_for_system_update(
        guard: &crate::system_mutation::Exclusive,
    ) -> io::Result<Self> {
        guard.validate()?;
        Self::acquire_local()
    }
    fn acquire_local() -> io::Result<Self> {
        if unsafe { libc::geteuid() } != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "APK preparation requires root",
            ));
        }
        let root = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open("/")?;
        Self::acquire_from(root)
    }

    fn acquire_from(root: File) -> io::Result<Self> {
        directory(&root)?;
        let mut directories = Vec::new();
        for component in DIRECTORIES {
            let parent = directories.last().unwrap_or(&root);
            let child = open_at(parent, component, libc::O_RDONLY | libc::O_DIRECTORY)?;
            directory(&child)?;
            directories.push(child);
        }
        let parent = directories.last().unwrap();
        // O_EXCL creates only a new regular file. For an existing object, inspect
        // via O_PATH before reopening the held inode; never open a device first.
        let lock = match open_at(parent, c"lock", libc::O_RDWR | libc::O_CREAT | libc::O_EXCL) {
            Ok(file) => file,
            Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
                let existing = open_at(parent, c"lock", libc::O_PATH)?;
                lock_file(&existing)?;
                let writable = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
                    .open(format!("/proc/self/fd/{}", existing.as_raw_fd()))?;
                same_inode(&existing, &writable)?;
                writable
            }
            Err(error) => return Err(error),
        };
        lock_file(&lock)?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let guard = Self {
            mutation: None,
            root,
            directories,
            lock,
        };
        guard.validate()?;
        Ok(guard)
    }

    /// Check before/after critical preparation reads. Advisory locking cannot
    /// stop a privileged writer that ignores APK's protocol or renames its paths.
    pub fn validate(&self) -> io::Result<()> {
        if let Some(mutation) = &self.mutation {
            mutation.validate()?;
        }
        directory(&self.root)?;
        let mut parent = &self.root;
        for (name, original) in DIRECTORIES.into_iter().zip(&self.directories) {
            let current = open_at(parent, name, libc::O_RDONLY | libc::O_DIRECTORY)?;
            directory(&current)?;
            same_inode(original, &current)?;
            parent = original;
        }
        let current = open_at(parent, c"lock", libc::O_PATH)?;
        lock_file(&current)?;
        lock_file(&self.lock)?;
        same_inode(&self.lock, &current)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "elysium-apk-lock-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            fs::create_dir_all(path.join("lib/apk/db")).unwrap();
            Self(path)
        }
        fn acquire(&self) -> io::Result<NativeApkLock> {
            NativeApkLock::acquire_from(File::open(&self.0)?)
        }
        fn lock_path(&self) -> PathBuf {
            self.0.join("lib/apk/db/lock")
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn excludes_competitors_releases_without_unlink_and_is_cloexec() {
        let fixture = Fixture::new();
        let guard = fixture.acquire().unwrap();
        let inode = guard.lock.metadata().unwrap().ino();
        assert_eq!(
            fixture.acquire().err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_ne!(
            unsafe { libc::fcntl(guard.lock.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        guard.validate().unwrap();
        drop(guard);
        let reacquired = fixture.acquire().unwrap();
        assert_eq!(reacquired.lock.metadata().unwrap().ino(), inode);
    }

    #[test]
    fn refuses_symlinks_hardlinks_and_unsafe_permissions() {
        let fixture = Fixture::new();
        fs::write(fixture.0.join("target"), b"").unwrap();
        symlink(fixture.0.join("target"), fixture.lock_path()).unwrap();
        assert!(fixture.acquire().is_err());
        fs::remove_file(fixture.lock_path()).unwrap();
        fs::hard_link(fixture.0.join("target"), fixture.lock_path()).unwrap();
        assert!(fixture.acquire().is_err());
        fs::remove_file(fixture.lock_path()).unwrap();
        let fifo =
            std::ffi::CString::new(fixture.lock_path().as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(fixture.acquire().is_err());
        fs::remove_file(fixture.lock_path()).unwrap();
        let guard = fixture.acquire().unwrap();
        fs::set_permissions(fixture.lock_path(), fs::Permissions::from_mode(0o666)).unwrap();
        assert!(guard.validate().is_err());
        drop(guard);
        assert!(fixture.acquire().is_err());
    }

    #[test]
    fn detects_lock_and_parent_replacement() {
        let fixture = Fixture::new();
        let guard = fixture.acquire().unwrap();
        fs::remove_file(fixture.lock_path()).unwrap();
        let replacement = fixture.acquire().unwrap();
        assert!(guard.validate().is_err());
        replacement.validate().unwrap();
        fs::rename(
            fixture.0.join("lib/apk/db"),
            fixture.0.join("lib/apk/old-db"),
        )
        .unwrap();
        fs::create_dir(fixture.0.join("lib/apk/db")).unwrap();
        assert!(replacement.validate().is_err());
    }

    #[test]
    fn rejects_redirected_or_writable_directory_and_nonempty_lock() {
        let fixture = Fixture::new();
        fs::rename(
            fixture.0.join("lib/apk/db"),
            fixture.0.join("lib/apk/real-db"),
        )
        .unwrap();
        symlink("real-db", fixture.0.join("lib/apk/db")).unwrap();
        assert!(fixture.acquire().is_err());
        fs::remove_file(fixture.0.join("lib/apk/db")).unwrap();
        fs::rename(
            fixture.0.join("lib/apk/real-db"),
            fixture.0.join("lib/apk/db"),
        )
        .unwrap();
        fs::set_permissions(
            fixture.0.join("lib/apk/db"),
            fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        assert!(fixture.acquire().is_err());
        fs::set_permissions(
            fixture.0.join("lib/apk/db"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        drop(fixture.acquire().unwrap());
        fs::write(fixture.lock_path(), b"unknown").unwrap();
        assert!(fixture.acquire().is_err());
    }
}
