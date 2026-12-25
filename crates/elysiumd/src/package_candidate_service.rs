//! Persistent trusted service selection and its original journal/preparation.
//! No device discovery, automatic provisioning, activation or HTTP permission.
use crate::{
    package_activation::RpcdRelease,
    package_artifacts::PreparedArtifacts,
    package_candidate_parent::Completed,
    package_candidate_resources::open_directory,
    package_candidate_script_policy::rpcd_files,
    package_candidate_storage::{self as storage, Configuration, Directories, Mountpoints, Sizes},
    package_candidate_worker::Paths,
    package_coordinator::{Coordinator, Preparation},
    package_transaction::{Plan, State},
    package_transaction_store::directory,
    package_workspace_mount::private::Namespace,
    package_workspace_recovery::{self, Receipt},
    package_workspace_registry::Registry,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::{Component, Path, PathBuf},
};
const NAME: &str = "workspace-service.json";
const LIMIT: u64 = 16384;
fn invalid(message: &str) -> io::Error {
    io::Error::other(message)
}
fn identity(file: &File) -> io::Result<(u64, u64)> {
    let m = file.metadata()?;
    Ok((m.dev(), m.ino()))
}

/// Existing, service-owned directories. Journal is outside both mountpoints and
/// all role roots. No path is selected by package metadata or a browser.
#[derive(Clone, Copy)]
pub struct Layout<'a> {
    pub journal: &'a Path,
    pub workspaces: Paths<'a>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Manifest {
    schema_version: u32,
    paths: [PathBuf; 7],
    recovery_bytes: u64,
    candidate_bytes: u64,
}
impl Manifest {
    fn new(layout: Layout<'_>, sizes: Sizes) -> Self {
        let p = layout.workspaces;
        Self {
            schema_version: 1,
            paths: [
                layout.journal,
                p.recovery_catalog,
                p.recovery_images,
                p.recovery_root,
                p.candidate_catalog,
                p.candidate_images,
                p.candidate_root,
            ]
            .map(Path::to_path_buf),
            recovery_bytes: sizes.recovery_bytes,
            candidate_bytes: sizes.candidate_bytes,
        }
    }
    fn sizes(&self) -> Sizes {
        Sizes {
            recovery_bytes: self.recovery_bytes,
            candidate_bytes: self.candidate_bytes,
        }
    }
    fn workspaces(&self) -> Paths<'_> {
        Paths {
            recovery_catalog: &self.paths[1],
            recovery_images: &self.paths[2],
            recovery_root: &self.paths[3],
            candidate_catalog: &self.paths[4],
            candidate_images: &self.paths[5],
            candidate_root: &self.paths[6],
        }
    }
    fn validate(&self, root: &Path) -> io::Result<()> {
        if self.schema_version != 1
            || !crate::package_workspace_prepare::valid_size(self.recovery_bytes)
            || !crate::package_workspace_prepare::valid_size(self.candidate_bytes)
        {
            return Err(invalid("invalid service configuration"));
        }
        let paths = self
            .paths
            .iter()
            .map(PathBuf::as_path)
            .chain(std::iter::once(root))
            .collect::<Vec<_>>();
        for (i, p) in paths.iter().enumerate() {
            if !p.is_absolute()
                || **p == *Path::new("/")
                || p.components()
                    .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
                || p.as_os_str()
                    .as_encoded_bytes()
                    .split(|b| *b == b'/')
                    .any(|p| p == b".")
                || paths[..i]
                    .iter()
                    .any(|q| p.starts_with(q) || q.starts_with(p))
            {
                return Err(invalid("distinct absolute service roots required"));
            }
        }
        Ok(())
    }
}
fn read_config(root: &File) -> io::Result<(File, Vec<u8>)> {
    let fd = unsafe {
        libc::openat(
            root.as_raw_fd(),
            c"workspace-service.json".as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let m = file.metadata()?;
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o7777 != 0o600
        || m.nlink() != 1
        || m.len() == 0
        || m.len() > LIMIT
    {
        return Err(invalid("unsafe service configuration file"));
    }
    let mut bytes = Vec::new();
    (&file).take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != m.len() {
        return Err(invalid("service configuration changed"));
    }
    Ok((file, bytes))
}
struct Selection {
    path: PathBuf,
    root: File,
    file: File,
    bytes: Vec<u8>,
    manifest: Manifest,
    pins: [File; 7],
}
impl Selection {
    fn validate(&self) -> io::Result<()> {
        self.validate_phase(None)
    }
    fn validate_phase(&self, recovery: Option<&File>) -> io::Result<()> {
        if self.root.metadata()?.mode() & 0o7777 != 0o700
            || identity(&self.root)? != identity(&open_directory(&self.path)?)?
        {
            return Err(invalid("service configuration root changed"));
        }
        let names = fs::read_dir(format!("/proc/self/fd/{}", self.root.as_raw_fd()))?
            .map(|e| e.map(|e| e.file_name()))
            .collect::<io::Result<Vec<_>>>()?;
        if names.len() != 1 || names[0] != NAME {
            return Err(invalid("unknown service configuration entry"));
        }
        let (file, bytes) = read_config(&self.root)?;
        if identity(&file)? != identity(&self.file)? || bytes != self.bytes {
            return Err(invalid("service configuration changed"));
        }
        let mut seen = Vec::new();
        for (index, (path, pin)) in self.manifest.paths.iter().zip(&self.pins).enumerate() {
            let named = open_directory(path)?;
            let id = identity(pin)?;
            let expected = if index == 3 {
                recovery.unwrap_or(pin)
            } else {
                pin
            };
            if identity(&named)? != identity(expected)?
                || pin.metadata()?.mode() & 0o7777 != 0o700
                || named.metadata()?.mode() & 0o7777 != 0o700
                || seen.contains(&id)
            {
                return Err(invalid("configured service directory changed"));
            }
            seen.push(id);
        }
        Ok(())
    }
    fn allocation(&self) -> io::Result<Configuration> {
        let p = self.manifest.workspaces();
        Configuration::open(
            Directories {
                recovery_catalog: p.recovery_catalog,
                recovery_images: p.recovery_images,
                candidate_catalog: p.candidate_catalog,
                candidate_images: p.candidate_images,
            },
            self.manifest.sizes(),
        )
    }
}
pub struct Service {
    selection: Selection,
    coordinator: Coordinator,
    poisoned: bool,
}
/// Nonlocking originals keep inodes alive while another process opens the
/// original service. Not a permission or a substitute for its own locks.
pub(crate) struct DispatchSelection {
    pub(crate) fingerprint: String,
    _pins: Vec<File>,
}
/// Reopen for explicit owned-workload recovery. No preparation or execution
/// methods: the old worker may still own both role registry locks.
pub struct RecoveryService {
    service: Service,
    reconciled: bool,
}
pub struct Session<'a> {
    selection: &'a Selection,
    preparation: Preparation<'a>,
}
#[derive(Clone, Copy)]
pub enum RecoveryMode {
    Unowned,
    Owned,
}
impl Service {
    pub(crate) fn pin_dispatch(&self) -> io::Result<DispatchSelection> {
        self.validate()?;
        let root = open_directory(&self.selection.path)?;
        let (config, bytes) = read_config(&root)?;
        let mut pins = vec![root, config];
        pins.extend(
            self.selection
                .manifest
                .paths
                .iter()
                .map(|p| open_directory(p))
                .collect::<io::Result<Vec<_>>>()?,
        );
        let original = std::iter::once(&self.selection.root)
            .chain(std::iter::once(&self.selection.file))
            .chain(self.selection.pins.iter());
        for (pin, original) in pins.iter().zip(original) {
            if identity(pin)? != identity(original)? {
                return Err(invalid("dispatch configuration pin changed"));
            }
        }
        if bytes != self.selection.bytes {
            return Err(invalid("dispatch configuration changed"));
        }
        Ok(DispatchSelection {
            fingerprint: self.dispatch_fingerprint()?,
            _pins: pins,
        })
    }
    /// Bind a trusted dispatch selection to this exact configuration and all
    /// original directory inodes. This is an identity check, never authority.
    pub(crate) fn dispatch_fingerprint(&self) -> io::Result<String> {
        use sha2::{Digest, Sha256};
        use std::os::unix::ffi::OsStrExt;
        self.validate()?;
        let identities = std::iter::once(&self.selection.root)
            .chain(std::iter::once(&self.selection.file))
            .chain(self.selection.pins.iter())
            .map(identity)
            .collect::<io::Result<Vec<_>>>()?;
        let bytes = serde_json::to_vec(&(
            "elysium-reviewed-dispatch-selection-v1",
            self.selection.path.as_os_str().as_bytes(),
            &self.selection.bytes,
            identities,
        ))?;
        self.validate()?;
        Ok(format!("{:x}", Sha256::digest(bytes)))
    }
    pub(crate) fn open_for_dispatch(root: &Path, expected: &str) -> io::Result<Self> {
        if !crate::package_transaction::fingerprint(expected) {
            return Err(invalid("invalid dispatch service identity"));
        }
        let service = Self::open(root)?;
        if service.dispatch_fingerprint()? != expected {
            return Err(invalid("dispatch service selection changed"));
        }
        Ok(service)
    }
    pub(crate) fn require_journal(&self, expected: &Path) -> io::Result<()> {
        self.validate()?;
        if self.selection.manifest.paths[0] != expected {
            return Err(invalid("managed upgrade requires the native journal"));
        }
        Ok(())
    }
    /// Explicit configuration publication only. All journal/registry/mountpoint
    /// directories must already exist. Failure keeps the new partial root.
    pub fn initialize(root: &Path, layout: Layout<'_>, sizes: Sizes) -> io::Result<Self> {
        let manifest = Manifest::new(layout, sizes);
        manifest.validate(root)?;
        let dir = directory(root, true)?;
        let bytes = serde_json::to_vec(&manifest).map_err(io::Error::other)?;
        if bytes.len() as u64 > LIMIT {
            return Err(invalid("service configuration exceeds limit"));
        }
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                c"workspace-service.json".as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(&bytes)?;
        file.sync_all()?;
        dir.sync_all()?;
        Self::load(root, dir, true)
    }
    /// Existing private persistent configuration only. Never reconciles, formats,
    /// recreates missing directories, adopts images, or resumes package execution.
    pub fn open(root: &Path) -> io::Result<Self> {
        Self::load(root, directory(root, false)?, true)
    }
    fn load(path: &Path, root: File, verify_workspaces: bool) -> io::Result<Self> {
        let mut stats = std::mem::MaybeUninit::<libc::statfs>::uninit();
        if unsafe { libc::fstatfs(root.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if i128::from(unsafe { stats.assume_init() }.f_type) == i128::from(libc::TMPFS_MAGIC) {
            return Err(invalid("volatile service configuration"));
        }
        let (file, bytes) = read_config(&root)?;
        let manifest: Manifest = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        manifest.validate(path)?;
        let pins = manifest
            .paths
            .iter()
            .map(|p| open_directory(p))
            .collect::<io::Result<Vec<_>>>()?
            .try_into()
            .map_err(|_| invalid("service directory count differs"))?;
        let selection = Selection {
            path: path.to_path_buf(),
            root,
            file,
            bytes,
            manifest,
            pins,
        };
        selection.validate()?;
        let coordinator = Coordinator::open(&selection.manifest.paths[0])?;
        coordinator.verify_root(&selection.pins[0])?;
        if verify_workspaces {
            drop(selection.allocation()?);
        }
        selection.validate()?;
        Ok(Self {
            selection,
            coordinator,
            poisoned: false,
        })
    }
    fn validate(&self) -> io::Result<()> {
        if self.poisoned {
            return Err(invalid("service configuration requires reopen"));
        }
        self.selection.validate()?;
        self.coordinator.verify_root(&self.selection.pins[0])
    }
    pub fn inspect(&self) -> io::Result<Vec<(String, State)>> {
        self.validate()?;
        self.coordinator.inspect()
    }

    pub(crate) fn verified_dispatch_record(
        &self,
        id: &str,
    ) -> io::Result<crate::package_transaction::Record> {
        self.validate()?;
        let record = self
            .coordinator
            .inspect_projected(|name, record| (name == id).then(|| record.clone()))?
            .into_iter()
            .flatten()
            .next()
            .ok_or_else(|| invalid("original task record missing"))?;
        self.validate()?;
        crate::package_workload::Quiescent::observe(&record)?.verify(&record)?;
        Ok(record)
    }
    fn finish<T>(&mut self, result: io::Result<T>) -> io::Result<T> {
        let result = self.selection.validate().and(result);
        result.inspect_err(|_| self.poisoned = true)
    }
    pub fn prepare(&mut self, plan: Plan) -> io::Result<Session<'_>> {
        self.validate()?;
        let preparation = self.coordinator.prepare(plan)?;
        Ok(Session {
            selection: &self.selection,
            preparation,
        })
    }
    /// Trusted service integration only. Recompute the reviewed plan while the
    /// original coordinator/native locks are held; preserve its live scope.
    /// Does not authenticate a caller, provision resources or execute packages.
    pub fn prepare_reviewed(
        &mut self,
        intent: crate::package_preflight::Intent,
        expected_plan_id: &str,
    ) -> io::Result<Session<'_>> {
        self.validate()?;
        let preparation = self
            .coordinator
            .prepare_reviewed(intent, expected_plan_id)?;
        self.selection.validate()?;
        Ok(Session {
            selection: &self.selection,
            preparation,
        })
    }

    pub(crate) fn activate_rpcd(
        &mut self,
        release: &RpcdRelease,
        activation: &crate::package_activation::Activation,
        adapter: &mut impl crate::package_activation::Service,
    ) -> io::Result<crate::package_transaction::Record> {
        self.validate()?;
        let result = self
            .coordinator
            .complete_activation(release.admitted(), |journal| {
                let outcome = activation.switch_rpcd_transaction(release, journal, adapter)?;
                let expected = match outcome {
                    crate::package_activation::Outcome::Activated => State::Succeeded,
                    crate::package_activation::Outcome::RolledBack { .. } => State::RolledBack,
                };
                if activation.finalize_transaction(journal, adapter)? != expected {
                    return Err(invalid("service outcome and final journal differ"));
                }
                Ok(())
            });
        self.finish(result)
    }
    /// Explicit unowned history reconciliation; does not stop owned workloads.
    pub fn reconcile(&mut self) -> io::Result<Vec<(String, State)>> {
        self.validate()?;
        let result = self.coordinator.reconcile();
        self.finish(result)
    }
    pub fn reconcile_workloads(&mut self) -> io::Result<Vec<(String, State)>> {
        self.validate()?;
        let result = self.coordinator.reconcile_kernel_workloads();
        self.finish(result)
    }
    pub fn reconstruct(&mut self, plan: &str, mode: RecoveryMode) -> io::Result<Receipt> {
        self.validate()?;
        if !crate::package_transaction::fingerprint(plan) {
            return Err(invalid("invalid configured recovery plan"));
        }
        let result = (|| {
            let paths = self.selection.manifest.workspaces();
            let mut registry = Registry::open(paths.recovery_catalog, paths.recovery_images)?;
            let mut namespace = Namespace::enter()?;
            package_workspace_recovery::reconstruct_configured(
                &mut self.coordinator,
                &mut registry,
                &mut namespace,
                plan,
                paths.recovery_root,
                matches!(mode, RecoveryMode::Owned),
            )
        })();
        self.finish(result)
    }
}
impl RecoveryService {
    /// Pins the original private configuration and journal without trying to
    /// acquire the registry locks held by a surviving original worker. Does not
    /// signal anything or trust a role/image merely because it can be opened.
    pub fn open(root: &Path) -> io::Result<Self> {
        Ok(Self {
            service: Service::load(root, directory(root, false)?, false)?,
            reconciled: false,
        })
    }
    pub fn inspect(&self) -> io::Result<Vec<(String, State)>> {
        self.service.inspect()
    }
    pub fn reconcile_workloads(&mut self) -> io::Result<Vec<(String, State)>> {
        self.service.validate()?;
        self.reconciled = false;
        let result = self
            .service
            .coordinator
            .reconcile_kernel_workloads()
            .and_then(|states| {
                // Only after kernel-proven stop may we acquire and fully verify
                // both original role registries. Failures retain the stopped
                // history and poison this handle, never authorize a new run.
                drop(self.service.selection.allocation()?);
                Ok(states)
            });
        let states = self.service.finish(result)?;
        self.reconciled = true;
        Ok(states)
    }
    pub fn reconstruct(&mut self, plan: &str) -> io::Result<Receipt> {
        self.service.validate()?;
        if !self.reconciled {
            return Err(invalid("explicit owned startup reconciliation required"));
        }
        self.service.reconstruct(plan, RecoveryMode::Owned)
    }
}
impl<'a> Session<'a> {
    pub fn validate(&mut self) -> io::Result<()> {
        self.preparation
            .prepare_resources(|_, _| self.selection.validate())
    }
    /// Stage the original plan's frozen, authenticated inputs while retaining
    /// this live preparation, then enter the existing mounted update builder.
    /// Both paths are trusted service selections, never HTTP/package fields.
    /// Any failure keeps the original poisoned scope and partial evidence.
    pub fn prepare_frozen_update(
        &mut self,
        cache: &Path,
        staging: &Path,
    ) -> io::Result<storage::PreparationReport> {
        let selection = self.selection;
        let (artifacts, action) = self.preparation.prepare_resources(|_, plan| {
            selection.validate()?;
            crate::package_candidate_apk::validate_update(plan)?;
            let artifacts = crate::package_artifacts::prepare(plan, cache, staging)
                .map_err(io::Error::other)?;
            selection.validate()?;
            Ok((artifacts, plan.action))
        })?;
        match action {
            crate::package_preflight::Action::Install => self.prepare_install(&artifacts),
            crate::package_preflight::Action::Upgrade => self.prepare_upgrade(&artifacts),
            crate::package_preflight::Action::Remove => {
                unreachable!("update validation excludes removal")
            }
        }
    }

    pub(crate) fn prepare_frozen_operation(
        &mut self,
        cache: &Path,
        staging: &Path,
    ) -> io::Result<(crate::package_preflight::Action, storage::PreparationReport)> {
        use crate::package_preflight::Action;
        let action = self.preparation.validated_plan()?.action;
        let prepared = match action {
            Action::Install | Action::Upgrade => self.prepare_frozen_update(cache, staging),
            Action::Remove => {
                let selection = self.selection;
                self.preparation.prepare_resources(|preparation, _| {
                    selection.validate()?;
                    let selected = selection.allocation()?;
                    let paths = selection.manifest.workspaces();
                    let result = storage::prepare_removal(
                        preparation,
                        selected,
                        Mountpoints {
                            recovery: paths.recovery_root,
                            candidate: paths.candidate_root,
                        },
                    );
                    selection.validate()?;
                    result
                })
            }
        }?;
        Ok((action, prepared))
    }
    pub fn prepare_install(
        &mut self,
        artifacts: &PreparedArtifacts,
    ) -> io::Result<storage::PreparationReport> {
        self.prepare_update(artifacts, false)
    }
    pub fn prepare_upgrade(
        &mut self,
        artifacts: &PreparedArtifacts,
    ) -> io::Result<storage::PreparationReport> {
        self.prepare_update(artifacts, true)
    }
    fn prepare_update(
        &mut self,
        artifacts: &PreparedArtifacts,
        upgrade: bool,
    ) -> io::Result<storage::PreparationReport> {
        let selection = self.selection;
        self.preparation.prepare_resources(|preparation, _| {
            selection.validate()?;
            let selected = selection.allocation()?;
            let paths = selection.manifest.workspaces();
            let prepare = if upgrade {
                storage::prepare_upgrade
            } else {
                storage::prepare_install
            };
            let result = prepare(
                preparation,
                selected,
                Mountpoints {
                    recovery: paths.recovery_root,
                    candidate: paths.candidate_root,
                },
                artifacts,
            );
            selection.validate()?;
            result
        })
    }
    /// Dedicated single-thread service process only. Consumes the original
    /// preparation and trusted ELF descriptor; keeps recovery mounted until the
    /// fixed parent has stopped the original worker and payload. No caller
    /// command, environment, report-derived resources or transaction finalization.
    pub fn run_product(mut self, source: &File, expected_sha256: &str) -> io::Result<Completed> {
        self.run_selected(|plan, paths| {
            crate::package_candidate_resources::Prepared::capture(
                plan,
                paths,
                source,
                expected_sha256,
            )
        })
    }
    /// Trusted single-thread integration only. Consumes a code-bound immutable
    /// Runtime captured/received by this process, and the original live Session.
    /// Keeps the original memfd object through Plan binding and supervisor exec.
    /// No authority can be recreated from a receipt or reopened history.
    pub fn run_captured_product(
        mut self,
        runtime: crate::package_candidate_runtime::Runtime,
    ) -> io::Result<Completed> {
        self.run_selected(|plan, paths| {
            let runtime = runtime.bind_prepared(plan)?;
            crate::package_candidate_resources::Prepared::capture_runtime(plan, paths, runtime)
        })
    }
    /// Dedicated trusted service process. Export only the compiled signed
    /// executable and companion module after the live session detaches its workspaces.
    pub fn run_rpcd_upgrade(
        self,
        source: &File,
        expected_sha256: &str,
    ) -> io::Result<(Completed, RpcdRelease)> {
        self.run_rpcd_selected(source, expected_sha256, false)
    }

    /// Export a fixed rpcd version transition for joint accounting activation.
    /// The original preparation and stopped-workload checks remain held.
    pub fn run_rpcd_accounting_upgrade(
        self,
        source: &File,
        expected_sha256: &str,
    ) -> io::Result<(Completed, RpcdRelease)> {
        self.run_rpcd_selected(source, expected_sha256, true)
    }

    fn run_rpcd_selected(
        self,
        source: &File,
        expected_sha256: &str,
        accounting: bool,
    ) -> io::Result<(Completed, RpcdRelease)> {
        self.run_rpcd_with(accounting, |plan, paths| {
            crate::package_candidate_resources::Prepared::capture(
                plan,
                paths,
                source,
                expected_sha256,
            )
        })
    }

    pub(crate) fn run_captured_rpcd(
        self,
        runtime: crate::package_candidate_runtime::Runtime,
    ) -> io::Result<(Completed, RpcdRelease)> {
        self.run_rpcd_with(true, |plan, paths| {
            crate::package_candidate_resources::Prepared::capture_runtime(
                plan,
                paths,
                runtime.bind_prepared(plan)?,
            )
        })
    }

    fn run_rpcd_with(
        mut self,
        accounting: bool,
        capture: impl FnOnce(
            &Plan,
            Paths<'_>,
        ) -> io::Result<crate::package_candidate_resources::Prepared>,
    ) -> io::Result<(Completed, RpcdRelease)> {
        let plan = self.preparation.validated_plan()?;
        let files = rpcd_files(&plan)?;
        let completed = self.run_selected(capture)?;
        let digest = plan.digest();
        let admitted = self.preparation.activation_record()?;
        if admitted.digest() != completed.report.admitted_record_sha256 {
            return Err(invalid(
                "rpcd release admission differs from original history",
            ));
        }
        let result = (|| {
            if self.preparation.mount_quiescence()?.is_none() {
                return Err(invalid("rpcd export requires a stopped original workload"));
            }
            let output = completed
                .output
                .as_ref()
                .map_err(|error| io::Error::other(error.to_string()))?;
            let supervisor: serde_json::Value = serde_json::from_slice(&output.stdout)?;
            if !output.status.success()
                || completed.report.plan_sha256 != digest
                || supervisor["planSha256"] != digest
                || supervisor["workerSuccess"] != true
            {
                return Err(invalid("original rpcd upgrade did not succeed"));
            }
            let worker: serde_json::Value = serde_json::from_str(
                supervisor["workerStdout"]
                    .as_str()
                    .ok_or_else(|| invalid("original rpcd worker report missing"))?,
            )?;
            if worker["planSha256"] != digest
                || worker["payloadStopped"] != true
                || worker["candidateUnmounted"] != true
                || worker["result"]["execution"]["scope"] != "candidateUpgradeExecutionOnly"
            {
                return Err(invalid("original rpcd worker result differs"));
            }
            let paths = self.selection.manifest.workspaces();
            let mut namespace = Namespace::enter()?;
            let mut registry =
                Registry::open_candidate(paths.candidate_catalog, paths.candidate_images)?;
            registry.with_candidate_plan(&digest, |image| {
                namespace.with_candidate_mount(image, paths.candidate_root, true, |root, mount| {
                    if worker["candidateMount"]["backingInode"] != mount.backing_inode
                        || worker["candidateMount"]["backingDevice"] != mount.backing_device
                    {
                        return Err(invalid(
                            "rpcd candidate image differs from original execution",
                        ));
                    }
                    RpcdRelease::capture(&plan, root, files, accounting, admitted)
                })
            })
        })();
        let release = self
            .preparation
            .finish_mount_scope(&plan, self.selection.validate().and(result))?;
        Ok((completed, release))
    }

    /// The original signed upgrade and stopped owned workload remain held while
    /// the callback observes a read-only candidate and prepares private files.
    /// No deserialized report, reopened history or HTTP path can enter this scope.
    pub fn with_ordinary_file_upgrade<T>(
        self,
        source: &File,
        expected_sha256: &str,
        operation: impl FnOnce(&crate::package_file_publication::FileRelease<'_>) -> io::Result<T>,
    ) -> io::Result<(Completed, T)> {
        self.with_file_upgrade(source, expected_sha256, |_, _, release| operation(release))
    }

    /// Apply a prepared private publication only after its manifest digest is
    /// durable in the original transaction. Paths are chosen by trusted code.
    pub fn publish_bound_private_ordinary_upgrade(
        self,
        source: &File,
        expected_sha256: &str,
        target: &Path,
        publication_journal: &Path,
    ) -> io::Result<(Completed, crate::package_file_publication::Report)> {
        self.with_file_upgrade(source, expected_sha256, |preparation, admitted, release| {
            let mut publication = release.prepare_private(target, publication_journal)?;
            preparation.bind_file_publication(admitted, &publication)?;
            publication.apply()?;
            publication.report()
        })
    }

    /// The private target contains the original payload and five fixed APK records.
    /// Both sets are staged and bound to the original transaction before exchange.
    pub fn publish_bound_private_joint_upgrade(
        self,
        source: &File,
        expected_sha256: &str,
        target: &Path,
        publication_journal: &Path,
    ) -> io::Result<(Completed, crate::package_file_publication::Report)> {
        self.with_file_upgrade(source, expected_sha256, |preparation, admitted, release| {
            let mut publication = release.prepare_joint_private(target, publication_journal)?;
            preparation.bind_file_publication(admitted, &publication)?;
            publication.apply()?;
            publication.report()
        })
    }

    /// Trusted adapters must stop and exclude the selected payload's writers.
    /// This applies only the original selected payload, leaving APK accounting
    /// and the package transaction pending for their joint completion.
    pub fn publish_bound_active_ordinary_upgrade(
        self,
        source: &File,
        expected_sha256: &str,
        publication_journal: &Path,
        adapter: &mut impl crate::package_activation::Service,
    ) -> io::Result<(Completed, crate::package_file_publication::Report)> {
        self.with_file_upgrade(source, expected_sha256, |preparation, admitted, release| {
            release.publish_active(publication_journal, adapter, |publication| {
                preparation.bind_file_publication(admitted, publication)
            })
        })
    }

    /// The original native APK lock covers the selected payload and all five
    /// fixed APK records. Trusted adapters keep their consumers stopped until
    /// the complete joint window is applied or the original files are restored.
    pub fn publish_bound_active_joint_upgrade(
        self,
        source: &File,
        expected_sha256: &str,
        publication_journal: &Path,
        adapter: &mut impl crate::package_activation::Service,
    ) -> io::Result<(Completed, crate::package_file_publication::Report)> {
        self.with_file_upgrade_then(source, expected_sha256, |preparation, admitted, release| {
            let mut publication =
                release.stage_active_joint(publication_journal, adapter, |publication| {
                    preparation.bind_file_publication(admitted, publication)
                })?;
            Ok(move |_: &mut Preparation<'_>| publication.apply_active(adapter))
        })
    }

    pub fn finalize_bound_active_joint_upgrade(
        self,
        source: &File,
        expected_sha256: &str,
        publication_journal: &Path,
        adapter: &mut impl crate::package_activation::Service,
    ) -> io::Result<(Completed, crate::package_file_publication::Finalized)> {
        self.finalize_active_joint(source, expected_sha256, publication_journal, adapter, false)
    }

    /// The trusted startup caller owns this root and withholds the affected services.
    /// The exact transaction's empty journal directory must already be provisioned.
    pub fn finalize_boot_managed_active_joint_upgrade(
        self,
        source: &File,
        expected_sha256: &str,
        publication_root: &Path,
        adapter: &mut impl crate::package_activation::Service,
    ) -> io::Result<(Completed, crate::package_file_publication::Finalized)> {
        self.finalize_active_joint(source, expected_sha256, publication_root, adapter, true)
    }

    fn finalize_active_joint(
        self,
        source: &File,
        expected_sha256: &str,
        publication_path: &Path,
        adapter: &mut impl crate::package_activation::Service,
        at_boot: bool,
    ) -> io::Result<(Completed, crate::package_file_publication::Finalized)> {
        self.with_file_upgrade_then(source, expected_sha256, |preparation, admitted, release| {
            let original = admitted.clone();
            let bind = |p: &crate::package_file_publication::Publication| {
                preparation.bind_file_publication(admitted, p)
            };
            let mut publication = if at_boot {
                let parent = publication_path
                    .parent()
                    .ok_or_else(|| invalid("boot file publication root has no parent"))?;
                // The journal directory and its parent must survive an interrupted boot.
                open_directory(parent)?.sync_all()?;
                open_directory(publication_path)?.sync_all()?;
                let journal = publication_path.join(format!("tx-{}", admitted.plan.digest()));
                release.stage_active_joint_for_boot(&journal, adapter, bind)?
            } else {
                release.stage_active_joint(publication_path, adapter, bind)?
            };
            Ok(move |preparation: &mut Preparation<'_>| {
                let outcome = publication.apply_active_outcome(adapter)?;
                let mut finalized =
                    preparation.finalize_file_publication(&original, &mut publication, adapter)?;
                if let crate::package_activation::Outcome::RolledBack { cause } = outcome {
                    finalized.rollback_cause = Some(cause);
                }
                Ok(finalized)
            })
        })
    }

    fn with_file_upgrade<T>(
        self,
        source: &File,
        expected_sha256: &str,
        operation: impl FnOnce(
            &mut Preparation<'_>,
            &crate::package_transaction::Record,
            &crate::package_file_publication::FileRelease<'_>,
        ) -> io::Result<T>,
    ) -> io::Result<(Completed, T)> {
        self.with_file_upgrade_then(source, expected_sha256, |preparation, admitted, release| {
            let value = operation(preparation, admitted, release)?;
            Ok(move |_: &mut Preparation<'_>| Ok(value))
        })
    }

    fn with_file_upgrade_then<T, F>(
        mut self,
        source: &File,
        expected_sha256: &str,
        operation: impl FnOnce(
            &mut Preparation<'_>,
            &crate::package_transaction::Record,
            &crate::package_file_publication::FileRelease<'_>,
        ) -> io::Result<F>,
    ) -> io::Result<(Completed, T)>
    where
        F: FnOnce(&mut Preparation<'_>) -> io::Result<T>,
    {
        use crate::package_file_publication::FileRelease;
        let plan = self.preparation.validated_plan()?;
        let selection = FileRelease::select(&plan)?;
        let completed = self.run_selected(|plan, paths| {
            crate::package_candidate_resources::Prepared::capture(
                plan,
                paths,
                source,
                expected_sha256,
            )
        })?;
        let admitted = self.preparation.activation_record()?;
        let result = (|| {
            if admitted.digest() != completed.report.admitted_record_sha256
                || completed.report.plan_sha256 != plan.digest()
                || admitted.workload.as_ref() != Some(&completed.report.workload)
                || !completed.report.kernel_quiescent
                || self.preparation.mount_quiescence()?.is_none()
            {
                return Err(invalid(
                    "ordinary release differs from stopped original workload",
                ));
            }
            let output = completed
                .output
                .as_ref()
                .map_err(|error| io::Error::other(error.to_string()))?;
            let supervisor: serde_json::Value = serde_json::from_slice(&output.stdout)?;
            if !output.status.success()
                || supervisor["workerSuccess"] != true
                || supervisor["planSha256"] != plan.digest()
            {
                return Err(invalid("original ordinary-file upgrade did not succeed"));
            }
            let worker: serde_json::Value = serde_json::from_str(
                supervisor["workerStdout"]
                    .as_str()
                    .ok_or_else(|| invalid("original worker report missing"))?,
            )?;
            if worker["planSha256"] != plan.digest()
                || worker["payloadStopped"] != true
                || worker["candidateUnmounted"] != true
                || worker["result"]["execution"]["scope"] != "candidateUpgradeExecutionOnly"
            {
                return Err(invalid("original ordinary-file worker result differs"));
            }
            let paths = self.selection.manifest.workspaces();
            let mut namespace = Namespace::enter()?;
            let mut registry =
                Registry::open_candidate(paths.candidate_catalog, paths.candidate_images)?;
            registry.with_candidate_plan(&plan.digest(), |image| {
                namespace.with_candidate_mount(image, paths.candidate_root, true, |root, mount| {
                    if worker["candidateMount"]["backingInode"] != mount.backing_inode
                        || worker["candidateMount"]["backingDevice"] != mount.backing_device
                    {
                        return Err(invalid("ordinary candidate image changed"));
                    }
                    let release = FileRelease::capture(&plan, root, &admitted, &selection)?;
                    operation(&mut self.preparation, &admitted, &release)
                })
            })
        })();
        let finish = self
            .preparation
            .finish_mount_scope(&plan, self.selection.validate().and(result))?;
        let result = finish(&mut self.preparation);
        let post = self
            .selection
            .validate()
            .and_then(|()| self.preparation.verify_post_file_scope());
        let value = result?;
        post?;
        Ok((completed, value))
    }

    fn run_selected(
        &mut self,
        capture: impl FnOnce(
            &Plan,
            Paths<'_>,
        ) -> io::Result<crate::package_candidate_resources::Prepared>,
    ) -> io::Result<Completed> {
        self.validate()?;
        let plan = self.preparation.validated_plan()?;
        let selection = self.selection;
        let paths = selection.manifest.workspaces();
        let mut namespace = Namespace::enter()?;
        let result = namespace.with_registered_recovery(
            paths.recovery_catalog,
            paths.recovery_images,
            &plan.digest(),
            paths.recovery_root,
            |mounted| {
                let result = (|| {
                    selection.validate_phase(Some(mounted))?;
                    let resources = capture(&plan, paths)?;
                    crate::package_candidate_parent::run_product_retained(
                        &mut self.preparation,
                        resources,
                    )
                })();
                let proof = self.preparation.mount_quiescence()?;
                selection.validate_phase(Some(mounted))?;
                Ok((result, proof))
            },
        );
        let result = selection.validate().and(result);
        self.preparation.finish_mount_scope(&plan, result)
    }
    /// Trusted integration only: moves the original live preparation, never a
    /// receipt-derived token. Service and original configuration pins stay
    /// borrowed for the full callback. Caller still owns mount/stop discipline.
    pub fn with_original<T>(
        self,
        operation: impl FnOnce(Preparation<'a>, Paths<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        self.selection.validate()?;
        let result = operation(self.preparation, self.selection.manifest.workspaces());
        self.selection.validate()?;
        result
    }
}

#[cfg(test)]
#[path = "package_candidate_service_tests.rs"]
mod tests;
