//! Fixed outer image and startup dependencies, with a private readonly loader view.
use crate::package_candidate_inputs::{open, seal_source};
#[cfg(test)]
use std::os::unix::fs::FileExt;
use std::{
    fs::File,
    io,
    os::{
        fd::AsRawFd,
        unix::{fs::MetadataExt, process::CommandExt},
    },
    path::Path,
    process::Command,
};

const SOURCE: &str = "/sbin/ujail";
const SEALS: i32 = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
const MAX_BYTES: u64 = 8 * 1024 * 1024;
#[path = "package_candidate_launcher_dependencies.rs"]
mod dependencies;
fn invalid() -> io::Error {
    io::Error::other("invalid sealed candidate launcher")
}
fn stamp(m: &std::fs::Metadata) -> (u64, u64, u64, u32, u32, u32, i64, i64, i64, i64) {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.mode(),
        m.uid(),
        m.gid(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
pub(super) struct Launcher {
    sealed: File,
    bytes: u64,
    sha256: String,
    owner: u32,
    dependencies: Option<dependencies::Dependencies>,
}
impl Launcher {
    pub(super) fn capture() -> io::Result<Self> {
        let mut value = Self::capture_at(Path::new("/"))?;
        value.dependencies = Some(dependencies::Dependencies::capture(
            Path::new("/"),
            &value.sealed,
        )?);
        value.validate()?;
        Ok(value)
    }
    fn capture_at(root: &Path) -> io::Result<Self> {
        let source = open(root, SOURCE)?;
        let before = source.metadata()?;
        if !before.is_file()
            || before.nlink() != 1
            || before.uid() != unsafe { libc::geteuid() }
            || before.mode() & 0o7022 != 0
            || before.mode() & 0o100 == 0
            || !(64..=MAX_BYTES).contains(&before.len())
        {
            return Err(invalid());
        }
        let (sealed, sha256) = seal_source(&source, before.len())?;
        let view =
            crate::package_candidate_runtime::SealedView::open(&sealed, before.len() as usize)?;
        let bytes = view.bytes();
        // Only native x86-64 ELF entry is supported; no shebang/fd inheritance.
        // This is an image-shape check, not dependency closure or authentication.
        if &bytes[..7] != b"\x7fELF\x02\x01\x01"
            || ![2, 3].contains(&u16::from_le_bytes(bytes[16..18].try_into().unwrap()))
            || u16::from_le_bytes(bytes[18..20].try_into().unwrap()) != 62
            || stamp(&before) != stamp(&source.metadata()?)
            || stamp(&before) != stamp(&open(root, SOURCE)?.metadata()?)
        {
            return Err(invalid());
        }
        drop(view);
        if unsafe { libc::fchmod(sealed.as_raw_fd(), 0o500) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let value = Self {
            sealed,
            bytes: before.len(),
            sha256,
            owner: std::process::id(),
            dependencies: None,
        };
        value.validate()?;
        Ok(value)
    }
    pub(super) fn validate(&self) -> io::Result<()> {
        if let Some(dependencies) = &self.dependencies {
            dependencies.validate()?;
        }
        let m = self.sealed.metadata()?;
        if self.owner != std::process::id()
            || !m.is_file()
            || m.nlink() != 0
            || m.len() != self.bytes
            || m.mode() & 0o7777 != 0o500
            || m.uid() != unsafe { libc::geteuid() }
            || unsafe { libc::fcntl(self.sealed.as_raw_fd(), libc::F_GET_SEALS) } != SEALS
            || unsafe { libc::fcntl(self.sealed.as_raw_fd(), libc::F_GETFD) } != libc::FD_CLOEXEC
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub(super) fn file(&self) -> &File {
        &self.sealed
    }
    pub(super) fn annotation(&self) -> io::Result<String> {
        self.validate()?;
        let mut annotation = serde_json::json!({"scope":"sealedHostLauncherImageOnly","source":SOURCE,"bytes":self.bytes,"sha256":self.sha256,"dependenciesSealed":false,"canExecute":false});
        if let Some(dependencies) = &self.dependencies {
            annotation["scope"] = "sealedHostLauncherStartupOnly".into();
            annotation["dependenciesSealed"] = true.into();
            annotation["preparedDependencies"] = dependencies.report()?;
        }
        Ok(annotation.to_string())
    }
    pub(super) fn child(
        &self,
        volume: &Path,
        pinned: &File,
    ) -> io::Result<Option<dependencies::Child>> {
        self.validate()?;
        self.dependencies
            .as_ref()
            .map(|deps| deps.child(volume, pinned))
            .transpose()
    }
    pub(super) fn check(&self, pid: u32, loaded: bool) -> io::Result<()> {
        self.validate()?;
        if let Some(deps) = &self.dependencies {
            deps.check(pid, loaded, &self.sealed)?;
        }
        Ok(())
    }
    pub(super) fn command(&self, config: &Path) -> io::Result<Command> {
        self.validate()?;
        let source = self.sealed.try_clone()?;
        let mut command = Command::new(format!("/proc/self/fd/{}", source.as_raw_fd()));
        command
            .arg0(SOURCE)
            .env_clear()
            .args(["-E", "-i", "-n", "elysium-package-candidate", "-J"])
            .arg(config);
        if self.dependencies.is_some() {
            // Every frozen DT_NEEDED has an exact name in this readonly view.
            // No caller environment/preloads or ELF RPATH/RUNPATH is admitted.
            command.env("LD_LIBRARY_PATH", "/lib");
        }
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(source.as_raw_fd(), libc::F_GET_SEALS) != SEALS
                    || libc::fcntl(source.as_raw_fd(), libc::F_GETFD) != libc::FD_CLOEXEC
                {
                    return Err(io::Error::from_raw_os_error(libc::EPERM));
                }
                Ok(())
            });
        }
        Ok(command)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        time::Duration,
    };
    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            Self::under(&std::env::temp_dir())
        }
        fn under(parent: &Path) -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = parent.join(format!(
                "elysium-launcher-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            fs::create_dir(root.join("sbin")).unwrap();
            fs::copy("/bin/true", root.join("sbin/ujail")).unwrap();
            fs::set_permissions(root.join("sbin/ujail"), fs::Permissions::from_mode(0o700))
                .unwrap();
            Self(root)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn prepared_source_heap_refusal_returns_without_aborting() {
        const TEST: &str = "package_candidate_bundle::launcher::tests::prepared_source_heap_refusal_returns_without_aborting";
        crate::package_preparation_heap_tests::verify(
            TEST,
            "originalLauncherSnapshotHeapOnly",
            |parent| {
                let f = Fixture::under(parent);
                let mut bytes = crate::package_candidate_native::tests::image(true, &["libc.so"]);
                bytes.resize(7 * 1024 * 1024, 0);
                fs::write(f.0.join("sbin/ujail"), bytes).unwrap();
                let root = f.0.clone();
                (f, root, SOURCE)
            },
            |root| {
                let value = Launcher::capture_at(root)?;
                Ok((value.bytes, value.sha256.clone()))
            },
        );
    }
    #[test]
    fn streamed_source_capture_avoids_whole_heap_under_data_limit() {
        const TEST: &str = "package_candidate_bundle::launcher::tests::streamed_source_capture_avoids_whole_heap_under_data_limit";
        crate::package_preparation_heap_tests::verify_streamed_data(
            TEST,
            "launcherToolSourceCaptureDataOnly",
            true,
            |parent| {
                let f = Fixture::under(parent);
                let mut bytes = crate::package_candidate_native::tests::image(true, &["libc.so"]);
                bytes.resize(7 * 1024 * 1024, 0);
                fs::write(f.0.join("sbin/ujail"), bytes).unwrap();
                let root = f.0.clone();
                (f, root, SOURCE)
            },
            |root| {
                let value = Launcher::capture_at(root)?;
                Ok((value.bytes, value.sha256.clone()))
            },
        );
    }
    #[test]
    #[ignore = "requires a disposable OpenWrt guest and its actual memory controller"]
    fn prepared_source_physical_pressure_refuses_and_readmits() {
        const TEST: &str = "package_candidate_bundle::launcher::tests::prepared_source_physical_pressure_refuses_and_readmits";
        crate::package_preparation_heap_tests::verify_physical(
            TEST,
            "streamedLauncherPreparationSourceMemoryOnly",
            |parent| {
                let f = Fixture::under(parent);
                let mut bytes = crate::package_candidate_native::tests::image(true, &["libc.so"]);
                bytes.resize(7 * 1024 * 1024, 0);
                fs::write(f.0.join("sbin/ujail"), bytes).unwrap();
                let root = f.0.clone();
                (f, root, SOURCE)
            },
            |root| {
                let value = Launcher::capture_at(root)?;
                Ok((value.bytes, value.sha256.clone()))
            },
        );
    }
    #[test]
    fn original_image_survives_source_replacement_and_command_owns_its_descriptor() {
        let f = Fixture::new();
        let launcher = Launcher::capture_at(&f.0).unwrap();
        let image = launcher.file().try_clone().unwrap();
        let mut command = launcher
            .command(Path::new("/unconsumed-test-config"))
            .unwrap();
        // On OpenWrt /bin/true is BusyBox; select the same harmless applet.
        command.arg0("true");
        let exec_fd = command.get_program().to_str().unwrap().to_owned();
        fs::rename(f.0.join("sbin/ujail"), f.0.join("old")).unwrap();
        fs::write(f.0.join("sbin/ujail"), b"invalid replacement").unwrap();
        fs::write(f.0.join("old"), b"original inode overwritten").unwrap();
        launcher.validate().unwrap();
        drop(launcher);
        let expected = image.metadata().unwrap();
        let output = crate::package_command::capture_guarded(
            command,
            1024,
            Duration::from_secs(3),
            false,
            |event| {
                let actual = event.executable().metadata()?;
                if (actual.dev(), actual.ino()) != (expected.dev(), expected.ino()) {
                    return Err(invalid());
                }
                let child_fd =
                    exec_fd.replacen("/proc/self/", &format!("/proc/{}/", event.pid()), 1);
                if File::open(child_fd).is_ok() {
                    return Err(invalid());
                }
                Ok(())
            },
        )
        .unwrap();
        assert!(output.status.success());
        assert!(output.stdout.is_empty());
        assert!(image.write_all_at(b"bad", 0).is_err());
        assert!(image.set_len(0).is_err());
    }
    #[test]
    fn unsafe_sources_and_changed_snapshot_mode_are_refused() {
        for case in 0..7 {
            let f = Fixture::new();
            let p = f.0.join("sbin/ujail");
            match case {
                0 => fs::set_permissions(&p, fs::Permissions::from_mode(0o722)).unwrap(),
                1 => fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap(),
                2 => fs::hard_link(&p, f.0.join("alias")).unwrap(),
                3 => {
                    fs::rename(&p, f.0.join("old")).unwrap();
                    symlink(f.0.join("old"), &p).unwrap();
                }
                4 => fs::write(&p, b"#!/bin/sh\nexit 0\n").unwrap(),
                5 => File::options()
                    .write(true)
                    .open(&p)
                    .unwrap()
                    .set_len(MAX_BYTES + 1)
                    .unwrap(),
                _ => {
                    fs::rename(f.0.join("sbin"), f.0.join("old-dir")).unwrap();
                    symlink(f.0.join("old-dir"), f.0.join("sbin")).unwrap();
                }
            }
            assert!(Launcher::capture_at(&f.0).is_err(), "case {case}");
        }
        let f = Fixture::new();
        let value = Launcher::capture_at(&f.0).unwrap();
        assert!(
            value
                .annotation()
                .unwrap()
                .contains("sealedHostLauncherImageOnly")
        );
        value
            .file()
            .set_permissions(fs::Permissions::from_mode(0o700))
            .unwrap();
        assert!(value.command(Path::new("/config")).is_err());
    }
}
