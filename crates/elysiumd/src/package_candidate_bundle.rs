//! Fresh service-owned OCI publication, retained and rechecked through execution.
//! No overwrite/reopen, execution authority or protection against hostile root.
use crate::{
    package_candidate_profile::Profile,
    package_transaction_store::{directory, directory_at},
    package_workspace_image::raw_file,
};
use std::{
    ffi::CString,
    fs::{self, File},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, MetadataExt},
    },
    path::{Component, Path, PathBuf},
};

#[path = "package_candidate_launcher.rs"]
mod launcher;
pub(crate) const LAUNCHER_DATA_CAPACITY: u64 = 9 * 1024 * 1024;

pub struct Bundle<'a> {
    profile: Profile<'a>,
    files: Files,
    launcher: launcher::Launcher,
    attempted: std::cell::Cell<bool>,
}
impl<'a> Bundle<'a> {
    pub fn publish(mut profile: Profile<'a>, path: &Path) -> io::Result<Self> {
        profile.validate()?;
        profile.admit_memory()?;
        let mut root = profile.publication()?;
        let candidate = root.root()?;
        if path.starts_with(candidate) || candidate.starts_with(path) {
            return Err(invalid("bundle must be outside candidate tree"));
        }
        profile.publication_inputs(&mut root, &path.join("inputs"))?;
        profile.publication_runtime(&mut root, &path.join("runtime"))?;
        let launcher = launcher::Launcher::capture()?;
        profile.bind_launcher(launcher.annotation()?, root)?;
        let files = Files::create(path, profile.bytes())?;
        let bundle = Self {
            profile,
            files,
            launcher,
            attempted: std::cell::Cell::new(false),
        };
        bundle.validate()?;
        Ok(bundle)
    }
    pub fn validate(&self) -> io::Result<()> {
        self.launcher.validate()?;
        self.profile.validate()?;
        self.files.validate(self.profile.bytes())
    }
    pub(crate) fn classify_effects(
        &self,
        before: &crate::package_backup::TreeSnapshot,
        after: &crate::package_backup::TreeSnapshot,
        state: &crate::package_candidate_state::CandidateState,
        effects: &crate::package_backup::EffectsReport,
    ) -> io::Result<crate::package_backup::EffectClassificationReport> {
        self.validate()?;
        self.profile.classify_effects(before, after, state, effects)
    }
    /// One attempt per publication, including failed validation/spawn. This is
    /// candidate execution only, not package trust, activation or success.
    pub fn execute(
        &self,
    ) -> io::Result<Result<std::process::Output, crate::package_command::CaptureError>> {
        self.execute_observed(|_| Ok(()))
    }
    /// Trusted nonblocking observer for supervision; not package-controlled code.
    /// Direct child and original payload are stopped before output is returned.
    /// Independent guardian remains responsible if this worker is killed.
    pub fn execute_observed(
        &self,
        observe: impl FnMut(bool) -> io::Result<()>,
    ) -> io::Result<Result<std::process::Output, crate::package_command::CaptureError>> {
        if self.attempted.replace(true) {
            return Err(invalid("candidate publication already attempted"));
        }
        self.validate()?;
        struct Cleanup<'a>(&'a Profile<'a>, bool);
        impl Drop for Cleanup<'_> {
            fn drop(&mut self) {
                if !self.1 {
                    let _ = self.0.stop_payload();
                }
            }
        }
        self.files.diagnostics.begin()?;
        let mut cleanup = Cleanup(&self.profile, false);
        let mut command = self.launcher.command(&self.files.path)?;
        let memory = self.profile.admit_memory()?;
        use std::os::unix::process::CommandExt;
        let input_mounts = self.profile.input_mounts()?;
        let runtime_mount = self.profile.runtime_mount()?;
        let launcher_mount = self
            .launcher
            .child(&self.files.path.join("launcher"), &self.files.launcher)?;
        // Only this child enters private network and mount namespaces. Ujail
        // inherits a readonly input volume outside the candidate root, and then
        // binds its top-level entries inside the new jail. Worker/guardian stay
        // in their original namespaces; no input mounts enter the parent tree.
        // No OCI NEWNET: frozen ujail otherwise asks host procd to create
        // auxiliary ubus/netifd services outside the admitted workload.
        unsafe {
            command.pre_exec(move || {
                memory.verify()?;
                if libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWNS) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::mount(
                    std::ptr::null(),
                    c"/".as_ptr(),
                    std::ptr::null(),
                    libc::MS_REC | libc::MS_PRIVATE,
                    std::ptr::null(),
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                if let Some(inputs) = &input_mounts {
                    inputs.install()?;
                }
                if let Some(runtime) = &runtime_mount {
                    runtime.install()?;
                }
                if let Some(launcher) = &launcher_mount {
                    launcher.install()?;
                }
                Ok(())
            });
        }
        let mut guard = self.profile.supervision(self.launcher.file())?;
        let launcher = &self.launcher;
        let mut launcher_pid = None;
        let mut output = crate::package_command::capture_guarded_observed(
            command,
            128 * 1024,
            std::time::Duration::from_secs(90),
            false,
            observe,
            |event| {
                if event.parent().is_none() {
                    if launcher_pid.replace(event.pid()).is_some() {
                        return Err(invalid("launcher already started"));
                    }
                    launcher.check(event.pid(), false)?;
                } else if event.parent() == launcher_pid {
                    launcher.check(
                        launcher_pid.ok_or_else(|| invalid("launcher missing"))?,
                        true,
                    )?;
                }
                if let Some(guard) = guard.as_mut() {
                    guard.check(event)?;
                }
                Ok(())
            },
        );
        let supervision = guard.as_mut().map(|guard| guard.finish(&mut output));
        // Preserve capture before cleanup can fail; cleanup still runs on any error.
        let retained = match supervision {
            Some(report) => self
                .files
                .diagnostics
                .capture_supervised(&output, Some(report)),
            None => self.files.diagnostics.capture(&output),
        };
        self.profile.stop_payload()?;
        cleanup.1 = true;
        retained?;
        self.validate()?;
        self.files.diagnostics.stopped()?;
        self.validate()?;
        Ok(output)
    }
    pub fn diagnostics(&self) -> io::Result<crate::package_candidate_diagnostics::Report> {
        self.files.validate(self.profile.bytes())?;
        self.files.diagnostics.report(&self.files.dir)
    }
    /// Rechecks publication and original mounted workload before exposing -J path.
    pub fn path(&self) -> io::Result<&Path> {
        self.validate()?;
        Ok(&self.files.path)
    }
}
struct Files {
    parent: File,
    dir: File,
    config: File,
    diagnostics: crate::package_candidate_diagnostics::Stored,
    inputs: File,
    runtime: File,
    launcher: File,
    path: PathBuf,
}
fn invalid(reason: &str) -> io::Error {
    io::Error::other(reason)
}
fn same(a: &File, b: &File) -> io::Result<bool> {
    let a = a.metadata()?;
    let b = b.metadata()?;
    Ok((a.dev(), a.ino()) == (b.dev(), b.ino()))
}
fn walk(path: &Path) -> io::Result<File> {
    if !path.is_absolute() {
        return Err(invalid("absolute bundle path required"));
    }
    let mut current = File::open("/")?;
    for component in path.components().skip(1) {
        let Component::Normal(name) = component else {
            return Err(invalid("ambiguous bundle path"));
        };
        use std::os::unix::ffi::OsStrExt;
        let name = CString::new(name.as_bytes()).map_err(io::Error::other)?;
        current = raw_file(unsafe {
            libc::openat(
                current.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;
    }
    Ok(current)
}

fn publication_requirement(configuration_bytes: usize, unit: u64) -> io::Result<(u64, u64)> {
    if configuration_bytes == 0
        || configuration_bytes > crate::package_candidate_profile::MAX_CONFIGURATION_BYTES
    {
        return Err(invalid("invalid bundle configuration size"));
    }
    let rounded = |bytes| crate::package_footprint::rounded(bytes, unit).map_err(io::Error::other);
    let configuration = rounded(configuration_bytes as u64)?;
    let diagnostics = rounded(crate::package_candidate_diagnostics::TOTAL_BYTES as u64)?;
    // Four new directories and parent/publication metadata. This is a bounded
    // phase estimate, not a filesystem metadata guarantee or space reservation.
    let metadata = unit
        .checked_mul(8)
        .ok_or_else(|| invalid("bundle publication capacity overflow"))?;
    let bytes = configuration
        .checked_add(diagnostics)
        .and_then(|n| n.checked_add(metadata))
        .and_then(|n| n.checked_add(crate::package_artifacts::FREE_FLOOR))
        .ok_or_else(|| invalid("bundle publication capacity overflow"))?;
    // Bundle root, config, inputs/runtime/launcher and diagnostics, plus the
    // original 128-inode floor. The caller already owns the parent directory.
    Ok((bytes, 6 + 128))
}

fn require_publication_capacity(parent: &File, configuration_bytes: usize) -> io::Result<()> {
    let volume = crate::package_transaction_budget::observe(parent).map_err(io::Error::other)?;
    let (bytes, inodes) = publication_requirement(configuration_bytes, volume.allocation_unit)?;
    if volume.available_bytes < bytes || volume.available_inodes < inodes {
        return Err(invalid("insufficient candidate bundle capacity"));
    }
    Ok(())
}

impl Files {
    fn create(path: &Path, bytes: &[u8]) -> io::Result<Self> {
        if bytes.is_empty()
            || bytes.len() > crate::package_candidate_profile::MAX_CONFIGURATION_BYTES
        {
            return Err(invalid("invalid bundle configuration size"));
        }
        let parent_path = path
            .parent()
            .ok_or_else(|| invalid("bundle parent missing"))?;
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| invalid("bundle name missing"))?;
        let parent = directory(parent_path, false)?;
        // Use the original held parent before creating any publication residue.
        // Diagnostics still rechecks and physically allocates its original file.
        require_publication_capacity(&parent, bytes.len())?;
        let dir = directory_at(&parent, name, true)?;
        let mut writer = raw_file(unsafe {
            libc::openat(
                dir.as_raw_fd(),
                c"config.json".as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o400,
            )
        })?;
        writer.write_all(bytes)?;
        writer.sync_all()?;
        drop(writer);
        let config = raw_file(unsafe {
            libc::openat(
                dir.as_raw_fd(),
                c"config.json".as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;
        dir.sync_all()?;
        let inputs = directory_at(&dir, "inputs", true)?;
        let runtime = directory_at(&dir, "runtime", true)?;
        let launcher = directory_at(&dir, "launcher", true)?;
        dir.sync_all()?;
        let diagnostics = crate::package_candidate_diagnostics::Stored::create(&dir, bytes)?;
        let value = Self {
            parent,
            dir,
            config,
            diagnostics,
            inputs,
            runtime,
            launcher,
            path: path.to_path_buf(),
        };
        value.validate(bytes)?;
        Ok(value)
    }
    fn validate(&self, bytes: &[u8]) -> io::Result<()> {
        let parent = walk(
            self.path
                .parent()
                .ok_or_else(|| invalid("bundle parent missing"))?,
        )?;
        let dir = walk(&self.path)?;
        if !same(&parent, &self.parent)? || !same(&dir, &self.dir)? {
            return Err(invalid("bundle directory replaced"));
        }
        for file in [&parent, &dir] {
            let m = file.metadata()?;
            if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o7777 != 0o700 {
                return Err(invalid("bundle directory permissions changed"));
            }
        }
        let inputs = walk(&self.path.join("inputs"))?;
        let metadata = inputs.metadata()?;
        if !same(&inputs, &self.inputs)?
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o7777 != 0o700
            || fs::read_dir(format!("/proc/self/fd/{}", inputs.as_raw_fd()))?
                .next()
                .is_some()
        {
            return Err(invalid("bundle input mountpoint changed or is not empty"));
        }
        let runtime = walk(&self.path.join("runtime"))?;
        let metadata = runtime.metadata()?;
        if !same(&runtime, &self.runtime)?
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o7777 != 0o700
            || fs::read_dir(format!("/proc/self/fd/{}", runtime.as_raw_fd()))?
                .next()
                .is_some()
        {
            return Err(invalid("bundle runtime mountpoint changed or is not empty"));
        }
        let launcher = walk(&self.path.join("launcher"))?;
        let metadata = launcher.metadata()?;
        if !same(&launcher, &self.launcher)?
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o7777 != 0o700
            || fs::read_dir(format!("/proc/self/fd/{}", launcher.as_raw_fd()))?
                .next()
                .is_some()
        {
            return Err(invalid(
                "bundle launcher mountpoint changed or is not empty",
            ));
        }
        let entries = fs::read_dir(format!("/proc/self/fd/{}", self.dir.as_raw_fd()))?
            .take(6)
            .map(|e| e.map(|e| e.file_name()))
            .collect::<io::Result<Vec<_>>>()?;
        if entries.len() != 5
            || !entries.iter().any(|e| e == "config.json")
            || !entries.iter().any(|e| e == "diagnostics.bin")
            || !entries.iter().any(|e| e == "inputs")
            || !entries.iter().any(|e| e == "runtime")
            || !entries.iter().any(|e| e == "launcher")
        {
            return Err(invalid("unexpected bundle contents"));
        }
        let current = raw_file(unsafe {
            libc::openat(
                dir.as_raw_fd(),
                c"config.json".as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        })?;
        let m = current.metadata()?;
        if !same(&current, &self.config)?
            || !m.is_file()
            || m.nlink() != 1
            || m.uid() != unsafe { libc::geteuid() }
            || m.mode() & 0o7777 != 0o400
            || m.len() != bytes.len() as u64
        {
            return Err(invalid("bundle configuration identity changed"));
        }
        let mut actual = vec![0; bytes.len()];
        current.read_exact_at(&mut actual, 0)?;
        if actual != bytes {
            return Err(invalid("bundle configuration bytes changed"));
        }
        self.diagnostics.validate(&self.dir)
    }
}
#[cfg(test)]
#[path = "package_candidate_publication_capacity_tests.rs"]
mod publication_capacity_tests;
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "elysium-bundle-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn publication_is_exclusive_and_never_overwrites_or_adopts_residue() {
        let f = Fixture::new();
        let p = f.0.join("bundle");
        let files = Files::create(
            &p, b"{}
",
        )
        .unwrap();
        files
            .validate(
                b"{}
",
            )
            .unwrap();
        assert!(Files::create(&p, b"new").is_err());
        drop(files);
        assert!(Files::create(&p, b"new").is_err());
        assert_eq!(
            fs::read(p.join("config.json")).unwrap(),
            b"{}
"
        );
    }
    #[test]
    fn detects_same_size_tamper_replacement_links_and_extra_entries() {
        for case in 0..15 {
            let f = Fixture::new();
            let p = f.0.join("bundle");
            let files = Files::create(
                &p, b"{}
",
            )
            .unwrap();
            let config = p.join("config.json");
            match case {
                0 => {
                    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
                    fs::write(
                        &config, b"[]
",
                    )
                    .unwrap();
                    fs::set_permissions(&config, fs::Permissions::from_mode(0o400)).unwrap();
                }
                1 => {
                    fs::rename(&config, f.0.join("old")).unwrap();
                    fs::write(
                        &config, b"{}
",
                    )
                    .unwrap();
                    fs::set_permissions(&config, fs::Permissions::from_mode(0o400)).unwrap();
                }
                2 => {
                    fs::hard_link(&config, f.0.join("alias")).unwrap();
                }
                3 => {
                    fs::write(p.join("extra"), b"x").unwrap();
                }
                4 => {
                    fs::rename(&config, f.0.join("old")).unwrap();
                    symlink(f.0.join("old"), &config).unwrap();
                }
                5 => {
                    fs::rename(&p, f.0.join("old-dir")).unwrap();
                    fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
                    fs::write(
                        &config, b"{}
",
                    )
                    .unwrap();
                }
                6 => {
                    fs::write(p.join("inputs/extra"), b"unexpected").unwrap();
                }
                7 => {
                    fs::set_permissions(p.join("inputs"), fs::Permissions::from_mode(0o755))
                        .unwrap();
                }
                8 => {
                    fs::rename(p.join("inputs"), f.0.join("old-inputs")).unwrap();
                    fs::DirBuilder::new()
                        .mode(0o700)
                        .create(p.join("inputs"))
                        .unwrap();
                }
                9 => {
                    fs::write(p.join("runtime/extra"), b"unexpected").unwrap();
                }
                10 => {
                    fs::set_permissions(p.join("runtime"), fs::Permissions::from_mode(0o755))
                        .unwrap();
                }
                11 => {
                    fs::rename(p.join("runtime"), f.0.join("old-runtime")).unwrap();
                    fs::DirBuilder::new()
                        .mode(0o700)
                        .create(p.join("runtime"))
                        .unwrap();
                }
                12 => fs::write(p.join("launcher/extra"), b"unexpected").unwrap(),
                13 => fs::set_permissions(p.join("launcher"), fs::Permissions::from_mode(0o755))
                    .unwrap(),
                _ => {
                    fs::rename(p.join("launcher"), f.0.join("old-launcher")).unwrap();
                    fs::DirBuilder::new()
                        .mode(0o700)
                        .create(p.join("launcher"))
                        .unwrap();
                }
            }
            assert!(
                files
                    .validate(
                        b"{}
"
                    )
                    .is_err(),
                "case {case}"
            );
        }
    }
    #[test]
    fn rejects_unsafe_parent_and_linked_publication_path() {
        let f = Fixture::new();
        let actual = f.0.join("actual");
        fs::DirBuilder::new().mode(0o700).create(&actual).unwrap();
        symlink(&actual, f.0.join("alias")).unwrap();
        assert!(Files::create(&f.0.join("alias/bundle"), b"{}").is_err());
        fs::set_permissions(&actual, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Files::create(&actual.join("bundle"), b"{}").is_err());
    }
}
