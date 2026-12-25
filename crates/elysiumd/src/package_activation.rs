//! Version switching for a service with independently prepared release directories.
use crate::{
    package_candidate_resources::open_directory,
    package_candidate_script_policy::RpcdFile,
    package_candidate_state::{CandidateState, with_state_file},
    package_native_lock::NativeApkLock,
    package_recovery::ReleaseStatus,
    package_transaction::{Plan, Record},
    package_transaction_store::directory,
    package_workspace_image::read_private,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::{self, Read, Write},
    os::fd::{AsRawFd, FromRawFd},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

const STATE: &std::ffi::CStr = c"activation.json";
const STAGING: &std::ffi::CStr = c".activation-next";
#[path = "package_activation_apk.rs"]
mod apk;
#[path = "package_activation_transaction.rs"]
mod transaction;

/// Executable and ucode module from the original, stopped, signed upgrade workspace.
/// Only the configured candidate session can produce this value.
pub struct RpcdRelease {
    id: String,
    executable: ReleaseFile,
    module: ReleaseFile,
    apk: Option<apk::Update>,
    admitted: Record,
}

struct ReleaseFile {
    sha256: String,
    bytes: Vec<u8>,
}

impl RpcdRelease {
    pub(crate) fn omit_already_applied_socket_migration(&mut self) -> io::Result<()> {
        self.apk
            .as_mut()
            .ok_or_else(|| io::Error::other("managed rpcd requires APK accounting"))?
            .omit_already_applied_socket_migration()
    }
    pub(crate) fn admitted(&self) -> &Record {
        &self.admitted
    }
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn executable_sha256(&self) -> &str {
        &self.executable.sha256
    }

    pub fn module_sha256(&self) -> &str {
        &self.module.sha256
    }

    pub(crate) fn capture(
        plan: &Plan,
        root: &Path,
        files: [RpcdFile; 3],
        accounting: bool,
        admitted: Record,
    ) -> io::Result<Self> {
        let before = CandidateState::capture(Path::new("/"))?;
        let after = CandidateState::capture(root)?;
        before.assess_upgrade(&after, plan)?;
        for file in &files {
            if after.installed_version(&file.package) != Some(file.version.as_str()) {
                return Err(io::Error::other(format!(
                    "candidate {} version differs from release",
                    file.package
                )));
            }
        }
        let root = open_directory(root)?;
        let [executable, module, migration] = files;
        let mut digest = Sha256::new();
        digest.update(executable.artifact_sha256.as_bytes());
        digest.update(module.artifact_sha256.as_bytes());
        Ok(Self {
            id: format!("{:x}", digest.finalize()),
            executable: ReleaseFile::capture(&root, executable)?,
            module: ReleaseFile::capture(&root, module)?,
            apk: accounting
                .then(|| apk::Update::capture(plan, &root, migration))
                .transpose()?,
            admitted,
        })
    }
}

impl ReleaseFile {
    fn capture(root: &File, spec: RpcdFile) -> io::Result<Self> {
        let bytes = with_state_file(root, spec.path, spec.bytes, |file, size| {
            if size != spec.bytes as u64 || file.metadata()?.mode() & 0o7777 != spec.mode {
                return Err(io::Error::other(format!(
                    "candidate {} metadata differs",
                    spec.path
                )));
            }
            let mut bytes = vec![0; spec.bytes];
            file.read_exact(&mut bytes)?;
            if format!("{:x}", Sha256::digest(&bytes)) != spec.sha256 {
                return Err(io::Error::other(format!(
                    "candidate {} hash differs",
                    spec.path
                )));
            }
            Ok(bytes)
        })?;
        Ok(Self {
            sha256: spec.sha256,
            bytes,
        })
    }
}

/// The trusted adapter owns one service. `stop` must also confirm that the old
/// instance and its writers have exited. All three calls must be bounded.
pub trait Service {
    fn stop(&mut self) -> io::Result<()>;
    /// Prepare an isolated copy of mutable state once all original writers stop.
    /// Leave the last committed release and its state available for recovery.
    fn prepare_switch(&mut self, _active: &str, _candidate: &str) -> io::Result<()> {
        Ok(())
    }
    fn start(&mut self, release: &str) -> io::Result<()>;
    fn check_health(&mut self, release: &str) -> io::Result<()>;
    /// Persist the candidate's state before the release can be committed.
    fn sync_switch(&mut self, _candidate: &str) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Activated,
    RolledBack { cause: String },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    schema: u8,
    active: String,
    pending: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    apk: Option<apk::Binding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transaction: Option<transaction::Binding>,
}

/// Pinned read-only state observation. Does not wait for the switch lock or
/// invoke service code. An atomic publication race may require a later read.
pub struct Observer {
    root: PathBuf,
    dir: File,
}

impl Observer {
    pub fn open(root: &Path) -> io::Result<Self> {
        if !root.is_absolute() {
            return Err(io::Error::other(
                "absolute service state directory required",
            ));
        }
        let observer = Self {
            root: root.into(),
            dir: open_directory(root)?,
        };
        observer.status()?;
        Ok(observer)
    }

    fn validate(&self) -> io::Result<()> {
        let current = open_directory(&self.root)?.metadata()?;
        let pinned = self.dir.metadata()?;
        if current.mode() & 0o7777 != 0o700
            || (current.dev(), current.ino()) != (pinned.dev(), pinned.ino())
        {
            return Err(io::Error::other("service state directory changed"));
        }
        persistent(&self.dir)
    }

    pub fn status(&self) -> io::Result<ReleaseStatus> {
        self.validate()?;
        let state = read_state(&self.dir)?;
        self.validate()?;
        Ok(ReleaseStatus {
            schema_version: 1,
            active_release: state.active,
            pending_release: state.pending,
            read_only: true,
            can_execute: false,
        })
    }
}

fn persistent(dir: &File) -> io::Result<()> {
    let mut stats = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(dir.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if i128::from(unsafe { stats.assume_init() }.f_type) == i128::from(libc::TMPFS_MAGIC) {
        return Err(io::Error::other(
            "release state requires persistent storage",
        ));
    }
    Ok(())
}

fn read_state(dir: &File) -> io::Result<State> {
    let state: State =
        serde_json::from_slice(&read_private(dir, STATE)?).map_err(io::Error::other)?;
    if state.schema != 1 || state.pending.as_ref() == Some(&state.active) {
        return Err(io::Error::other("invalid service release state"));
    }
    check_release(&state.active)?;
    if let Some(release) = &state.pending {
        check_release(release)?;
    }
    if let Some(apk) = &state.apk {
        apk.validate(state.pending.is_some())?;
    }
    if let Some(transaction) = &state.transaction {
        transaction.validate(&state)?;
    }
    Ok(state)
}

/// A service-owned state directory. Its exclusive lock covers the entire
/// switch and remains held through recovery and the original health check.
pub struct Activation {
    dir: File,
}

impl Activation {
    pub fn open(root: &Path) -> io::Result<Self> {
        let dir = directory(root, false)?;
        persistent(&dir)?;
        Ok(Self { dir })
    }

    pub fn initialize(&self, active: &str) -> io::Result<()> {
        check_release(active)?;
        match self.read() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => self.write(&State {
                schema: 1,
                active: active.to_owned(),
                pending: None,
                apk: None,
                transaction: None,
            }),
            Err(error) => Err(error),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "service release already initialized",
            )),
        }
    }

    pub fn active_release(&self) -> io::Result<String> {
        Ok(self.read()?.active)
    }

    /// `release` must already have passed the caller's artifact and path checks.
    pub fn switch(&self, release: &str, service: &mut impl Service) -> io::Result<Outcome> {
        self.switch_prepared(release, service, None, None, || Ok(()))
    }

    /// Publish the verified `rpcd-<release>` and `ucode-<release>.so` in
    /// the activation directory. The adapter owns all service configuration.
    pub fn switch_rpcd(
        &self,
        candidate: &RpcdRelease,
        service: &mut impl Service,
    ) -> io::Result<Outcome> {
        self.switch_rpcd_selected(candidate, service, None, false)
    }

    /// Joint switch of the exact rpcd accounting update and owned service.
    /// Requires a release exported by the original accounting upgrade session.
    pub fn switch_rpcd_with_apk(
        &self,
        candidate: &RpcdRelease,
        service: &mut impl Service,
    ) -> io::Result<Outcome> {
        let update = candidate
            .apk
            .as_ref()
            .ok_or_else(|| io::Error::other("original APK accounting update missing"))?;
        self.switch_rpcd_selected(candidate, service, Some(update), false)
    }

    fn switch_rpcd_selected(
        &self,
        candidate: &RpcdRelease,
        service: &mut impl Service,
        update: Option<&apk::Update>,
        journaled: bool,
    ) -> io::Result<Outcome> {
        self.switch_prepared(
            candidate.id(),
            service,
            update,
            journaled.then_some(candidate),
            || {
                let executable =
                    CString::new(format!("rpcd-{}", candidate.id())).map_err(io::Error::other)?;
                let module = CString::new(format!("ucode-{}.so", candidate.id()))
                    .map_err(io::Error::other)?;
                self.write_atomic(
                    c".rpcd-next",
                    &executable,
                    0o500,
                    &candidate.executable.bytes,
                )?;
                self.write_atomic(c".ucode-next", &module, 0o500, &candidate.module.bytes)
            },
        )
    }

    fn switch_prepared(
        &self,
        release: &str,
        service: &mut impl Service,
        update: Option<&apk::Update>,
        transaction: Option<&RpcdRelease>,
        prepare: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<Outcome> {
        check_release(release)?;
        let mut state = self.read()?;
        if state.pending.is_some() || state.active == release {
            return Err(io::Error::other(
                "release switch already pending or already active",
            ));
        }
        if state.apk.is_some() && update.is_none() {
            return Err(io::Error::other(
                "accounted release requires a joint APK switch",
            ));
        }
        let native = update.map(|_| NativeApkLock::acquire()).transpose()?;
        if let Some(previous) = &state.transaction
            && (!previous.finalized
                || transaction.is_none_or(|release| release.admitted == previous.admitted))
        {
            return Err(io::Error::other(
                "previous release transaction must be finalized and cannot be reused",
            ));
        }
        if let Some(release) = transaction
            && crate::package_preflight::state().map_err(io::Error::other)?
                != release.admitted.plan.before_fingerprint
        {
            return Err(io::Error::other(
                "package state changed before transaction switch",
            ));
        }
        if let Some(update) = update {
            if !update.original.matches(&apk::Snapshot::current()?) {
                return Err(io::Error::other(
                    "APK state differs from original candidate preparation",
                ));
            }
            if let Some(binding) = &state.apk
                && !apk::Snapshot::load(&self.dir, &binding.active)?
                    .matches_committed(&update.original)
            {
                return Err(io::Error::other(
                    "committed APK selection differs from original preparation",
                ));
            }
            state.apk = Some(apk::Binding {
                active: update.original.save(&self.dir)?,
                pending: Some(update.candidate.save(&self.dir)?),
            });
        }
        state.transaction = transaction
            .map(|release| transaction::Binding::capture(release, &state))
            .transpose()?;
        prepare()?;
        state.pending = Some(release.to_owned());
        self.write(&state)?;
        if let Some(native) = native {
            let mut selected = apk::Selected::open(&self.dir, &state, service, native)?;
            self.finish_switch(state, release, &mut selected)
        } else {
            self.finish_switch(state, release, service)
        }
    }

    fn finish_switch(
        &self,
        mut state: State,
        release: &str,
        service: &mut impl Service,
    ) -> io::Result<Outcome> {
        let switch = (|| {
            service.stop()?;
            service.prepare_switch(&state.active, release)?;
            service.start(release)?;
            service.check_health(release)?;
            service.sync_switch(release)
        })();
        if let Err(error) = switch {
            self.restore(state, service).map_err(|restore| {
                io::Error::other(format!(
                    "candidate failed ({error}); original release recovery failed ({restore})"
                ))
            })?;
            return Ok(Outcome::RolledBack {
                cause: error.to_string(),
            });
        }
        state.active = release.to_owned();
        state.pending = None;
        if let Some(apk) = &mut state.apk {
            apk.active = apk.pending.take().expect("validated pending APK selection");
        }
        self.write(&state)?;
        Ok(Outcome::Activated)
    }

    /// Call before starting the service after a process crash or system reboot.
    /// Any uncommitted candidate is discarded and the last verified release starts.
    pub fn recover(&self, service: &mut impl Service) -> io::Result<bool> {
        let state = self.read()?;
        if state.pending.is_none() {
            return Ok(false);
        }
        self.restore_selected(state, service)?;
        Ok(true)
    }

    /// Start the last committed release and check its health before returning.
    /// If a switch was interrupted, clear it only after recovery succeeds.
    pub fn start_committed(&self, service: &mut impl Service) -> io::Result<String> {
        let state = self.read()?;
        let release = state.active.clone();
        if state.apk.is_some() {
            let native = NativeApkLock::acquire()?;
            let mut selected = apk::Selected::open(&self.dir, &state, service, native)?;
            if state.pending.is_some() {
                self.restore(state, &mut selected)?;
            } else {
                restart(&mut selected, &release)?;
            }
        } else if state.pending.is_some() {
            self.restore(state, service)?;
        } else {
            restart(service, &release)?;
        }
        Ok(release)
    }

    fn restore(&self, mut state: State, service: &mut impl Service) -> io::Result<()> {
        restart(service, &state.active)?;
        state.pending = None;
        if let Some(apk) = &mut state.apk {
            apk.pending = None;
        }
        self.write(&state)
    }

    fn restore_selected(&self, state: State, service: &mut impl Service) -> io::Result<()> {
        if state.apk.is_some() {
            let native = NativeApkLock::acquire()?;
            let mut selected = apk::Selected::open(&self.dir, &state, service, native)?;
            self.restore(state, &mut selected)
        } else {
            self.restore(state, service)
        }
    }

    fn read(&self) -> io::Result<State> {
        read_state(&self.dir)
    }

    fn write(&self, state: &State) -> io::Result<()> {
        self.write_atomic(
            STAGING,
            STATE,
            0o600,
            &serde_json::to_vec(state).map_err(io::Error::other)?,
        )
    }

    fn write_atomic(&self, staging: &CStr, name: &CStr, mode: u32, bytes: &[u8]) -> io::Result<()> {
        atomic_write(&self.dir, staging, name, mode, |file| file.write_all(bytes))
    }
}

fn atomic_write(
    directory: &File,
    staging: &CStr,
    name: &CStr,
    mode: u32,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let dir = directory.as_raw_fd();
    // The held directory lock makes this scratch name exclusive across restarts.
    if unsafe { libc::unlinkat(dir, staging.as_ptr(), 0) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::NotFound {
            return Err(error);
        }
    }
    let fd = unsafe {
        libc::openat(
            dir,
            staging.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    write(&mut file)?;
    file.set_permissions(std::fs::Permissions::from_mode(mode))?;
    file.sync_all()?;
    if unsafe { libc::renameat(dir, staging.as_ptr(), dir, name.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    directory.sync_all()
}

fn check_release(release: &str) -> io::Result<()> {
    if release.is_empty()
        || release.len() > 64
        || !release
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid service release identity",
        ));
    }
    Ok(())
}

fn restart(service: &mut impl Service, release: &str) -> io::Result<()> {
    service.stop()?;
    service.start(release)?;
    service.check_health(release)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};

    struct Directory(PathBuf);

    impl Directory {
        fn new() -> Self {
            use std::time::{SystemTime, UNIX_EPOCH};
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir()
                .join(format!("elysium-activation-{}-{stamp}", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            Self(root)
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[derive(Default)]
    struct Instance {
        running: Option<String>,
        reject_old: bool,
        refuse_copy: bool,
        refuse_sync: bool,
    }

    impl Service for Instance {
        fn stop(&mut self) -> io::Result<()> {
            self.running = None;
            Ok(())
        }

        fn prepare_switch(&mut self, _active: &str, _candidate: &str) -> io::Result<()> {
            assert!(self.running.is_none());
            if self.refuse_copy {
                return Err(io::Error::other("state copy failed"));
            }
            Ok(())
        }

        fn start(&mut self, release: &str) -> io::Result<()> {
            assert!(self.running.replace(release.to_owned()).is_none());
            Ok(())
        }

        fn check_health(&mut self, release: &str) -> io::Result<()> {
            assert_eq!(self.running.as_deref(), Some(release));
            if release == "bad" || (release == "v1" && self.reject_old) {
                return Err(io::Error::other("unhealthy service"));
            }
            Ok(())
        }

        fn sync_switch(&mut self, candidate: &str) -> io::Result<()> {
            assert_eq!(self.running.as_deref(), Some(candidate));
            if self.refuse_sync {
                return Err(io::Error::other("state sync failed"));
            }
            Ok(())
        }
    }

    #[test]
    fn healthy_release_commits_and_unhealthy_release_restarts_previous_version() {
        let directory = Directory::new();
        let activation = Activation::open(&directory.0).unwrap();
        activation.initialize("v1").unwrap();
        assert!(Activation::open(&directory.0).is_err());
        assert!(activation.initialize("bad").is_err());
        let mut service = Instance::default();
        assert_eq!(
            activation.switch("v2", &mut service).unwrap(),
            Outcome::Activated
        );
        assert!(matches!(
            activation.switch("bad", &mut service).unwrap(),
            Outcome::RolledBack { .. }
        ));
        assert_eq!(activation.active_release().unwrap(), "v2");
        assert_eq!(service.running.as_deref(), Some("v2"));
        assert!(!activation.recover(&mut service).unwrap());
    }

    #[test]
    fn failed_rollback_leaves_pending_state_for_recovery_after_reopen() {
        let directory = Directory::new();
        let activation = Activation::open(&directory.0).unwrap();
        activation.initialize("v1").unwrap();
        let mut service = Instance {
            reject_old: true,
            ..Instance::default()
        };
        assert!(activation.switch("bad", &mut service).is_err());
        assert!(activation.switch("v2", &mut service).is_err());
        assert_eq!(activation.read().unwrap().pending.as_deref(), Some("bad"));
        drop(activation);
        let activation = Activation::open(&directory.0).unwrap();
        service.reject_old = false;
        assert_eq!(activation.start_committed(&mut service).unwrap(), "v1");
        assert_eq!(activation.active_release().unwrap(), "v1");
        assert_eq!(service.running.as_deref(), Some("v1"));
        assert!(!activation.recover(&mut service).unwrap());
        assert_eq!(activation.start_committed(&mut service).unwrap(), "v1");
    }

    #[test]
    fn copy_and_sync_failures_restore_the_original_release() {
        let directory = Directory::new();
        let activation = Activation::open(&directory.0).unwrap();
        activation.initialize("v1").unwrap();
        let mut service = Instance {
            running: Some("v1".into()),
            refuse_copy: true,
            ..Instance::default()
        };
        assert_eq!(
            activation.switch("v2", &mut service).unwrap(),
            Outcome::RolledBack {
                cause: "state copy failed".into()
            }
        );
        service.refuse_copy = false;
        service.refuse_sync = true;
        assert_eq!(
            activation.switch("v2", &mut service).unwrap(),
            Outcome::RolledBack {
                cause: "state sync failed".into()
            }
        );
        assert_eq!(activation.active_release().unwrap(), "v1");
        assert_eq!(service.running.as_deref(), Some("v1"));
        assert!(!activation.recover(&mut service).unwrap());
    }

    #[test]
    fn observer_reads_pending_state_while_the_switch_lock_is_held() {
        let directory = Directory::new();
        let activation = Activation::open(&directory.0).unwrap();
        activation.initialize("v1").unwrap();
        let observer = Observer::open(&directory.0).unwrap();
        let mut service = Instance {
            reject_old: true,
            ..Instance::default()
        };
        assert!(activation.switch("bad", &mut service).is_err());
        let observed = observer.status().unwrap();
        assert_eq!(observed.active_release, "v1");
        assert_eq!(observed.pending_release.as_deref(), Some("bad"));
        service.reject_old = false;
        activation.start_committed(&mut service).unwrap();
        assert!(observer.status().unwrap().pending_release.is_none());
    }

    #[test]
    fn observer_refuses_a_replacement_directory_with_valid_state() {
        let directory = Directory::new();
        let activation = Activation::open(&directory.0).unwrap();
        activation.initialize("v1").unwrap();
        let observer = Observer::open(&directory.0).unwrap();
        let moved = directory.0.with_extension("moved");
        fs::rename(&directory.0, &moved).unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory.0)
            .unwrap();
        let replacement = Activation::open(&directory.0).unwrap();
        replacement.initialize("v2").unwrap();
        assert!(observer.status().is_err());
        drop(replacement);
        fs::remove_dir_all(&directory.0).unwrap();
        fs::rename(moved, &directory.0).unwrap();
    }
}
