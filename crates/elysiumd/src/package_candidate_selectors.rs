//! Fixed interpreter symlink nodes, installed only by the trusted pre-exec child.
//! Preserve relative targets; never follow a candidate link to choose an image.
use crate::package_candidate_inputs::open;
use serde::Serialize;
use std::{
    ffi::CString,
    fs::{self, File},
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::Path,
};

// Parent, basename, exact relative target, private snapshot basename.
pub(crate) const SELECTORS: [(&str, &str, &str, &str); 2] = [
    ("/bin", "sh", "busybox", "sh-selector"),
    ("/lib", "ld-musl-x86_64.so.1", "libc.so", "loader-selector"),
];
pub(crate) const VIEWS: [(&str, &str); 2] = [("/bin", "selector-bin"), ("/lib", "selector-lib")];
fn invalid() -> io::Error {
    io::Error::other("candidate interpreter selector differs")
}
fn link(root: &Path, parent: &str, name: &str, target: &str) -> io::Result<File> {
    let directory = open(root, parent)?;
    if !directory.metadata()?.is_dir() {
        return Err(invalid());
    }
    let name = CString::new(name).map_err(io::Error::other)?;
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let m = file.metadata()?;
    if !m.is_symlink()
        || m.nlink() != 1
        || m.uid() != unsafe { libc::geteuid() }
        || m.len() != target.len() as u64
    {
        return Err(invalid());
    }
    let mut bytes = [0u8; 256];
    let count =
        unsafe { libc::readlinkat(fd, c"".as_ptr(), bytes.as_mut_ptr().cast(), bytes.len()) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    if &bytes[..count as usize] != target.as_bytes() {
        return Err(invalid());
    }
    Ok(file)
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Binding {
    destination: String,
    target: &'static str,
    snapshot: String,
}
pub(crate) struct Selectors {
    links: Vec<File>,
}
impl Selectors {
    pub(crate) fn capture(root: &Path) -> io::Result<Self> {
        Ok(Self {
            links: SELECTORS
                .iter()
                .map(|(p, n, t, _)| link(root, p, n, t))
                .collect::<io::Result<_>>()?,
        })
    }
    pub(crate) fn bindings(&self) -> Vec<Binding> {
        SELECTORS
            .iter()
            .map(|(p, n, t, s)| Binding {
                destination: format!("{p}/{n}"),
                target: t,
                snapshot: format!("{}/{s}", crate::package_candidate_native::DESTINATION),
            })
            .collect()
    }
    pub(crate) fn validate(&self, root: &Path) -> io::Result<()> {
        if self.links.len() != SELECTORS.len() {
            return Err(invalid());
        }
        for (pinned, (parent, name, target, _)) in self.links.iter().zip(SELECTORS) {
            let old = pinned.metadata()?;
            let current = link(root, parent, name, target)?.metadata()?;
            if old.nlink() != 1 || (old.dev(), old.ino()) != (current.dev(), current.ino()) {
                return Err(invalid());
            }
        }
        Ok(())
    }
    pub(crate) fn child(&self, volume: &Path, root: &Path) -> io::Result<Child> {
        self.validate(root)?;
        // These views are siblings of native/, not nested below the candidate
        // root or native/ readonly mapping. ujail binds the root nonrecursively
        // after entering a user namespace; locked child mounts there reject it.
        let views = VIEWS
            .iter()
            .map(|(parent, name)| {
                Ok((
                    CString::new(
                        root.join(parent.trim_start_matches('/'))
                            .as_os_str()
                            .as_bytes(),
                    )
                    .map_err(io::Error::other)?,
                    CString::new(volume.join(name).as_os_str().as_bytes())
                        .map_err(io::Error::other)?,
                ))
            })
            .collect::<io::Result<_>>()?;
        let entries = SELECTORS
            .iter()
            .map(|(p, n, t, s)| {
                let view = VIEWS
                    .iter()
                    .find(|(parent, _)| parent == p)
                    .ok_or_else(invalid)?
                    .1;
                Ok((
                    CString::new(volume.join("native").join(s).as_os_str().as_bytes())
                        .map_err(io::Error::other)?,
                    CString::new(volume.join(view).join(n).as_os_str().as_bytes())
                        .map_err(io::Error::other)?,
                    CString::new(*t).map_err(io::Error::other)?,
                ))
            })
            .collect::<io::Result<_>>()?;
        Ok(Child { entries, views })
    }
}
pub(crate) struct Child {
    entries: Vec<(CString, CString, CString)>,
    views: Vec<(CString, CString)>,
}
impl Child {
    pub(crate) fn count_inodes(
        &self,
        count: &mut crate::package_candidate_runtime::Inodes,
    ) -> io::Result<()> {
        // Empty view mountpoints and private symlink nodes both use tmpfs inodes.
        count.directories(self.views.len())?;
        for (_, _, target) in &self.entries {
            count.symlink(target.as_bytes().len() as u64)?;
        }
        Ok(())
    }
    pub(crate) fn copy(&self) -> io::Result<()> {
        for (_, destination) in &self.views {
            if unsafe { libc::mkdir(destination.as_ptr(), 0o700) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        for (source, _, target) in &self.entries {
            if unsafe { libc::symlink(target.as_ptr(), source.as_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
    // Call only after the runtime tmpfs is readonly, in a new private mount
    // namespace, before ujail/seccomp. No allocations or candidate execution.
    pub(crate) fn install(&self) -> io::Result<()> {
        const OPEN_TREE_CLONE: i32 = 1;
        const MOVE_MOUNT_F_EMPTY_PATH: i32 = 4;
        for (source, destination) in &self.views {
            if unsafe {
                libc::mount(
                    source.as_ptr(),
                    destination.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            if unsafe {
                libc::mount(
                    std::ptr::null(),
                    destination.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND | libc::MS_REMOUNT | libc::MS_NOSUID | libc::MS_NODEV,
                    std::ptr::null(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        for (source, destination, _) in &self.entries {
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_open_tree,
                    libc::AT_FDCWD,
                    source.as_ptr(),
                    OPEN_TREE_CLONE | libc::O_CLOEXEC | libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // No *_SYMLINKS flags: attach to the destination node itself.
            let result = unsafe {
                libc::syscall(
                    libc::SYS_move_mount,
                    fd as i32,
                    c"".as_ptr(),
                    libc::AT_FDCWD,
                    destination.as_ptr(),
                    MOVE_MOUNT_F_EMPTY_PATH,
                )
            };
            let error = io::Error::last_os_error();
            unsafe {
                libc::close(fd as i32);
            }
            if result != 0 {
                return Err(error);
            }
        }
        Ok(())
    }
}
// Payload shape check only; not admission authority. Compare link nodes rather
// than statvfs(), which would follow the links to the separately sealed files.
pub(crate) fn verify_mounted() -> io::Result<()> {
    for (parent, name, target, snapshot) in SELECTORS {
        let path = Path::new(parent).join(name);
        let source = Path::new(crate::package_candidate_native::DESTINATION).join(snapshot);
        let a = fs::symlink_metadata(&path)?;
        let b = fs::symlink_metadata(&source)?;
        if !a.is_symlink()
            || !b.is_symlink()
            || (a.dev(), a.ino()) != (b.dev(), b.ino())
            || fs::read_link(path)? != Path::new(target)
            || fs::read_link(source)? != Path::new(target)
        {
            return Err(invalid());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!(
                "elysium-selectors-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            for (p, n, t, _) in SELECTORS {
                let directory = root.join(p.trim_start_matches('/'));
                fs::create_dir_all(&directory).unwrap();
                std::os::unix::fs::symlink(t, directory.join(n)).unwrap();
            }
            Self(root)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn rejects_nonlinks_wrong_targets_and_link_aliases() {
        for case in 0..4 {
            let f = Fixture::new();
            let path = f.0.join("bin/sh");
            match case {
                0 => {
                    fs::remove_file(&path).unwrap();
                    fs::write(path, b"busybox").unwrap();
                }
                1 => {
                    fs::remove_file(&path).unwrap();
                    std::os::unix::fs::symlink("/bin/busybox", path).unwrap();
                }
                2 => fs::hard_link(path, f.0.join("alias")).unwrap(),
                _ => {
                    fs::remove_file(&path).unwrap();
                    fs::create_dir(path).unwrap();
                }
            }
            assert!(Selectors::capture(&f.0).is_err(), "case {case}");
        }
    }
    #[test]
    fn pins_original_link_identity_and_rejects_same_text_replacement() {
        let f = Fixture::new();
        let selectors = Selectors::capture(&f.0).unwrap();
        selectors.validate(&f.0).unwrap();
        for file in &selectors.links {
            assert_eq!(
                unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) },
                libc::FD_CLOEXEC
            );
        }
        fs::rename(f.0.join("bin/sh"), f.0.join("bin/old-sh")).unwrap();
        std::os::unix::fs::symlink("busybox", f.0.join("bin/sh")).unwrap();
        assert!(selectors.validate(&f.0).is_err());
        assert!(selectors.child(&f.0.join("volume"), &f.0).is_err());
    }
    #[test]
    fn copies_only_fixed_relative_links_and_refuses_existing_snapshots() {
        let f = Fixture::new();
        let selectors = Selectors::capture(&f.0).unwrap();
        let volume = f.0.join("volume");
        fs::create_dir_all(volume.join("native")).unwrap();
        let child = selectors.child(&volume, &f.0).unwrap();
        child.copy().unwrap();
        for (_, _, target, snapshot) in SELECTORS {
            assert_eq!(
                fs::read_link(volume.join("native").join(snapshot)).unwrap(),
                Path::new(target)
            );
        }
        assert!(child.copy().is_err());
        assert_eq!(selectors.bindings().len(), 2);
        selectors.validate(&f.0).unwrap();
    }
}
