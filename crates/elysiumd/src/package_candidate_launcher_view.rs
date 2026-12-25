//! Child-only startup library view; no package-selected mounts or search paths.
use super::{Entry, SEALS, invalid};
use crate::package_candidate_inputs::{ChildMount, open, source_digest};
use std::{
    collections::BTreeSet,
    ffi::CString,
    fs::{self, File},
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::Path,
};

struct Copy {
    file: File,
    bytes: u64,
    target: CString,
    copy: ChildMount,
}
pub(crate) struct Child {
    root: CString,
    pinned: File,
    library: CString,
    selector: CString,
    copies: Vec<Copy>,
    host_lib: File,
    options: CString,
}
fn denied() -> io::Error {
    io::Error::from_raw_os_error(libc::EPERM)
}
fn same(a: &File, b: &File) -> io::Result<bool> {
    let a = a.metadata()?;
    let b = b.metadata()?;
    Ok((a.dev(), a.ino()) == (b.dev(), b.ino()))
}
fn cpath(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)
}
impl Child {
    pub(super) fn new(volume: &Path, pinned: &File, entries: &[Entry]) -> io::Result<Self> {
        Self::new_at(volume, pinned, entries, Path::new("/"))
    }
    fn new_at(volume: &Path, pinned: &File, entries: &[Entry], host: &Path) -> io::Result<Self> {
        if !volume.is_absolute()
            || volume.starts_with("/lib")
            || !same(
                &open(Path::new("/"), volume.to_str().ok_or_else(invalid)?)?,
                pinned,
            )?
        {
            return Err(invalid());
        }
        let m = pinned.metadata()?;
        if !m.is_dir()
            || m.uid() != unsafe { libc::geteuid() }
            || m.mode() & 0o7777 != 0o700
            || fs::read_dir(volume)?.next().is_some()
        {
            return Err(invalid());
        }
        let library = volume.join("lib");
        let mut copies = Vec::new();
        for entry in entries {
            let file = entry.sealed.try_clone()?;
            let bytes = file.metadata()?.len();
            let name = entry.report["name"].as_str().ok_or_else(invalid)?;
            let target = cpath(&library.join(name))?;
            let copy = ChildMount::new(target.clone(), file.as_raw_fd(), bytes);
            copies.push(Copy {
                file,
                bytes,
                target,
                copy,
            });
        }
        let host_lib = open(host, "/lib")?;
        let m = host_lib.metadata()?;
        if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o7022 != 0 {
            return Err(invalid());
        }
        Ok(Self {
            root: cpath(volume)?,
            pinned: pinned.try_clone()?,
            selector: cpath(&library.join("ld-musl-x86_64.so.1"))?,
            library: cpath(&library)?,
            copies,
            host_lib,
            options: CString::new(format!(
                "size={},nr_inodes=32,mode=0700",
                crate::package_candidate_bundle::LAUNCHER_DATA_CAPACITY
            ))
            .map_err(io::Error::other)?,
        })
    }
    /// Called after CLONE_NEWNS and MS_PRIVATE. Only syscalls and fixed buffers
    /// below this point: no allocation, path formatting or user callbacks.
    pub(crate) fn install(&self) -> io::Result<()> {
        let current = crate::package_workspace_image::raw_file(unsafe {
            libc::open(
                self.root.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;
        let a = current.metadata()?;
        let b = self.pinned.metadata()?;
        if (a.dev(), a.ino()) != (b.dev(), b.ino())
            || a.mode() & 0o7777 != 0o700
            || a.uid() != unsafe { libc::geteuid() }
        {
            return Err(denied());
        }
        // Refuse new residue after parent validation without allocating in fork.
        let mut buf = [0u8; 1024];
        loop {
            let n = unsafe {
                libc::syscall(
                    libc::SYS_getdents64,
                    current.as_raw_fd(),
                    buf.as_mut_ptr(),
                    buf.len(),
                )
            };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            if n == 0 {
                break;
            }
            let mut at = 0usize;
            while at < n as usize {
                if at + 19 > n as usize {
                    return Err(denied());
                }
                let len = u16::from_ne_bytes([buf[at + 16], buf[at + 17]]) as usize;
                if len < 20 || at + len > n as usize {
                    return Err(denied());
                }
                let name = &buf[at + 19..at + len];
                if !(name.starts_with(b".\0") || name.starts_with(b"..\0")) {
                    return Err(denied());
                }
                at += len;
            }
        }
        let flags = libc::MS_NOSUID | libc::MS_NODEV;
        if unsafe {
            libc::mount(
                c"elysium-launcher-startup".as_ptr(),
                self.root.as_ptr(),
                c"tmpfs".as_ptr(),
                flags,
                self.options.as_ptr().cast(),
            )
        } != 0
            || unsafe { libc::mkdir(self.library.as_ptr(), 0o700) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        for copy in &self.copies {
            let m = copy.file.metadata()?;
            if !m.is_file()
                || m.nlink() != 0
                || m.len() != copy.bytes
                || m.mode() & 0o7777 != 0o500
                || m.uid() != unsafe { libc::geteuid() }
                || unsafe { libc::fcntl(copy.file.as_raw_fd(), libc::F_GET_SEALS) } != SEALS
                || unsafe { libc::fcntl(copy.file.as_raw_fd(), libc::F_GETFD) } != libc::FD_CLOEXEC
            {
                return Err(denied());
            }
            copy.copy.copy()?;
            if unsafe { libc::chmod(copy.target.as_ptr(), 0o500) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if unsafe { libc::symlink(c"libc.so".as_ptr(), self.selector.as_ptr()) } != 0
            || unsafe {
                libc::mount(
                    std::ptr::null(),
                    self.root.as_ptr(),
                    std::ptr::null(),
                    libc::MS_REMOUNT | libc::MS_RDONLY | flags,
                    std::ptr::null(),
                )
            } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let current = crate::package_workspace_image::raw_file(unsafe {
            libc::open(
                c"/lib".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;
        let a = current.metadata()?;
        let b = self.host_lib.metadata()?;
        if a.uid() != unsafe { libc::geteuid() }
            || a.mode() & 0o7022 != 0
            || (a.dev(), a.ino(), a.mode(), a.uid(), a.gid())
                != (b.dev(), b.ino(), b.mode(), b.uid(), b.gid())
        {
            return Err(denied());
        }
        if unsafe {
            libc::mount(
                self.library.as_ptr(),
                c"/lib".as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        } != 0
            || unsafe {
                libc::mount(
                    std::ptr::null(),
                    c"/lib".as_ptr(),
                    std::ptr::null(),
                    libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY | flags,
                    std::ptr::null(),
                )
            } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
fn bounded(path: impl AsRef<Path>, max: usize) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)?
        .take(max as u64 + 1)
        .read_to_end(&mut data)?;
    if data.len() > max {
        return Err(invalid());
    }
    Ok(data)
}
pub(super) fn check(pid: u32, loaded: bool, image: &File, entries: &[Entry]) -> io::Result<()> {
    let base = format!("/proc/{pid}");
    let actual = File::open(format!("{base}/exe"))?;
    if !same(image, &actual)?
        || bounded(format!("{base}/environ"), 4096)? != b"LD_LIBRARY_PATH=/lib\0"
    {
        return Err(invalid());
    }
    let aux = bounded(format!("{base}/auxv"), 4096)?;
    if !aux.len().is_multiple_of(16) {
        return Err(invalid());
    }
    let mut secure = None;
    let mut ended = false;
    for pair in aux.chunks_exact(16) {
        let tag = u64::from_ne_bytes(pair[..8].try_into().unwrap());
        let value = u64::from_ne_bytes(pair[8..].try_into().unwrap());
        if tag == 0 {
            ended = true;
            break;
        }
        if tag == 23 && secure.replace(value).is_some() {
            return Err(invalid());
        }
    }
    if !ended || secure != Some(0) {
        return Err(invalid());
    }
    let root = Path::new(&base).join("root/lib");
    let mut expected = BTreeSet::new();
    let image = image.metadata()?;
    expected.insert((
        libc::major(image.dev()),
        libc::minor(image.dev()),
        image.ino(),
    ));
    let mut loader = None;
    for entry in entries {
        let name = entry.report["name"].as_str().ok_or_else(invalid)?;
        let file = File::open(root.join(name))?;
        let m = file.metadata()?;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        if !m.is_file()
            || m.nlink() != 1
            || !(64..=super::MAX_BYTES).contains(&m.len())
            || m.mode() & 0o7777 != 0o500
            || m.uid() != unsafe { libc::geteuid() }
            || m.len() != entry.sealed.metadata()?.len()
            || unsafe { libc::fstatvfs(file.as_raw_fd(), &mut stat) } != 0
            || stat.f_flag & libc::ST_RDONLY == 0
            || source_digest(&file, m.len())? != entry.report["sha256"]
        {
            return Err(invalid());
        }
        let identity = (libc::major(m.dev()), libc::minor(m.dev()), m.ino());
        if name == "libc.so" {
            loader = Some(identity);
        }
        if !expected.insert(identity) {
            return Err(invalid());
        }
    }
    let names = fs::read_dir(&root)?
        .take(9)
        .map(|entry| entry.map(|e| e.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    if names.len() != 8 || fs::read_link(root.join("ld-musl-x86_64.so.1"))? != Path::new("libc.so")
    {
        return Err(invalid());
    }
    let maps = bounded(format!("{base}/maps"), 64 * 1024)?;
    let mut executable = BTreeSet::new();
    for line in std::str::from_utf8(&maps).map_err(|_| invalid())?.lines() {
        let parts = line.split_whitespace().take(5).collect::<Vec<_>>();
        if parts.len() != 5 {
            return Err(invalid());
        }
        if !parts[1].contains('x') {
            continue;
        }
        let inode = parts[4].parse::<u64>().map_err(|_| invalid())?;
        if inode == 0 {
            continue;
        }
        let (major, minor) = parts[3].split_once(':').ok_or_else(invalid)?;
        let identity = (
            u32::from_str_radix(major, 16).map_err(|_| invalid())?,
            u32::from_str_radix(minor, 16).map_err(|_| invalid())?,
            inode,
        );
        if !expected.contains(&identity) {
            return Err(invalid());
        }
        executable.insert(identity);
    }
    if !executable.contains(&loader.ok_or_else(invalid)?) || (loaded && executable != expected) {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::{
            fs::{DirBuilderExt, PermissionsExt, symlink},
            process::CommandExt,
        },
        path::PathBuf,
    };
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "elysium-launcher-view-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            for name in ["lib", "volume", "bundle", "etc"] {
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(path.join(name))
                    .unwrap();
            }
            Self(path)
        }
        fn pin(&self) -> File {
            File::open(self.0.join("volume")).unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fn entries() -> Vec<Entry> {
        let file = crate::package_candidate_inputs::seal(b"captured immutable fixture").unwrap();
        assert_eq!(unsafe { libc::fchmod(file.as_raw_fd(), 0o500) }, 0);
        vec![Entry {
            sealed: file,
            report: serde_json::json!({"name":"libc.so"}),
        }]
    }
    #[test]
    fn private_view_child_owns_cloexec_snapshots_after_preparation_is_dropped() {
        let f = Fixture::new();
        let entries = entries();
        let child = Child::new_at(&f.0.join("volume"), &f.pin(), &entries, &f.0).unwrap();
        drop(entries);
        assert_eq!(child.copies.len(), 1);
        let file = &child.copies[0].file;
        assert_eq!(
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) },
            libc::FD_CLOEXEC
        );
        assert_eq!(
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) },
            SEALS
        );
        let mut data = [0; 26];
        use std::os::unix::fs::FileExt;
        file.read_exact_at(&mut data, 0).unwrap();
        assert_eq!(&data, b"captured immutable fixture");
        assert!(file.write_at(b"tamper", 0).is_err());
    }
    #[test]
    fn private_view_rejects_residue_replacement_alias_and_insecure_mountpoints() {
        for case in 0..4 {
            let f = Fixture::new();
            let pin = f.pin();
            let path = f.0.join("volume");
            match case {
                0 => fs::write(path.join("extra"), b"residue").unwrap(),
                1 => fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap(),
                2 => {
                    fs::rename(&path, f.0.join("old")).unwrap();
                    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
                }
                _ => {
                    fs::rename(&path, f.0.join("old")).unwrap();
                    symlink(f.0.join("old"), &path).unwrap();
                }
            }
            assert!(
                Child::new_at(&path, &pin, &entries(), &f.0).is_err(),
                "case {case}"
            );
        }
    }
    #[test]
    #[ignore = "requires the explicitly selected disposable OpenWrt guest and private mounts"]
    fn actual_private_loader_view_ignores_host_search_configuration_and_stays_readonly() {
        use super::super::super::Launcher;
        use std::{
            sync::atomic::{AtomicU32, Ordering},
            time::Duration,
        };
        assert_eq!(
            std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref(),
            Ok("disposable-qemu")
        );
        assert!(
            fs::read_to_string("/etc/openwrt_release")
                .unwrap()
                .contains("25.12.5")
        );
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let f = Fixture::new();
        let before = File::open("/lib").unwrap().metadata().unwrap();
        let config_before = fs::read("/etc/ld-musl-x86_64.path").ok();
        // This config exists only in the test child's private mount namespace.
        fs::write(
            f.0.join("etc/ld-musl-x86_64.path"),
            b"/untrusted-no-libraries\n",
        )
        .unwrap();
        let fifo = cpath(&f.0.join("bundle/config.json")).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let launcher = Launcher::capture().unwrap();
        let view = launcher
            .child(&f.0.join("volume"), &f.pin())
            .unwrap()
            .unwrap();
        let etc = cpath(&f.0.join("etc")).unwrap();
        let mut command = launcher.command(&f.0.join("bundle")).unwrap();
        unsafe {
            command.pre_exec(move || {
                if libc::unshare(libc::CLONE_NEWNS) != 0
                    || libc::mount(
                        std::ptr::null(),
                        c"/".as_ptr(),
                        std::ptr::null(),
                        libc::MS_REC | libc::MS_PRIVATE,
                        std::ptr::null(),
                    ) != 0
                    || libc::mount(
                        etc.as_ptr(),
                        c"/etc".as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND,
                        std::ptr::null(),
                    ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                view.install()
            });
        }
        let pid = AtomicU32::new(0);
        let mut observed = false;
        let output = crate::package_command::capture_guarded_observed(
            command,
            4096,
            Duration::from_secs(8),
            false,
            |_| {
                let child = pid.load(Ordering::Relaxed);
                if child == 0 || launcher.check(child, true).is_err() {
                    return Ok(());
                }
                let root = PathBuf::from(format!("/proc/{child}/root/lib"));
                for (name, _, _) in super::super::SOURCES {
                    let path = root.join(name);
                    let alternate = root.join("tamper");
                    assert_eq!(
                        fs::write(&path, b"tamper").unwrap_err().raw_os_error(),
                        Some(libc::EROFS)
                    );
                    assert!(fs::rename(&path, &alternate).is_err());
                    assert!(fs::remove_file(&path).is_err());
                    assert!(fs::hard_link(&path, &alternate).is_err());
                }
                observed = true;
                Err(io::Error::from_raw_os_error(libc::ECANCELED))
            },
            |event| {
                pid.store(event.pid(), Ordering::Relaxed);
                launcher.check(event.pid(), false)
            },
        )
        .unwrap_err();
        assert!(observed, "actual loader view not observed: {output:?}");
        assert!(
            matches!(output.failure,crate::package_command::Failure::Io(ref e) if e.raw_os_error()==Some(libc::ECANCELED))
        );
        let after = File::open("/lib").unwrap().metadata().unwrap();
        assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
        assert_eq!(config_before, fs::read("/etc/ld-musl-x86_64.path").ok());
        assert!(fs::read_dir(f.0.join("volume")).unwrap().next().is_none());
    }
}
