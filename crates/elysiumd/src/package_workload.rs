//! Fixed service cgroup ownership and kernel-verified quiescence.
//! No PID adoption, APK invocation, untrusted path, or automatic garbage collection.
use crate::{
    package_transaction::{Plan, Record, State, WorkloadBinding},
    package_transaction_store::Store,
};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::{self, Read, Write},
    marker::PhantomData,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{fs::MetadataExt, process::CommandExt},
    },
    process::Command,
    rc::Rc,
    time::{Duration, Instant},
};
const ROOT: &CStr = c"/sys/fs/cgroup/elysium-packages";
#[path = "package_workload_limits.rs"]
pub(crate) mod limits;
#[path = "package_workload_memory.rs"]
pub(crate) mod memory;
fn invalid(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}
fn file(fd: i32) -> io::Result<File> {
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}
fn open_at(parent: &File, name: &CStr, flags: i32) -> io::Result<File> {
    file(unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )
    })
}
fn cgroup(dir: &File) -> io::Result<()> {
    let meta = dir.metadata()?;
    let mut st = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(dir.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if !meta.is_dir()
        || meta.uid() != 0
        || meta.mode() & 0o022 != 0
        || i128::from(unsafe { st.assume_init() }.f_type) != 0x63677270
    {
        return Err(invalid("untrusted service cgroup"));
    }
    Ok(())
}
fn manager_context() -> io::Result<()> {
    // The trusted host service must use the host cgroup namespace. A restricted
    // container cannot reinterpret the fixed path as the system service root.
    if std::fs::metadata("/proc/self/ns/cgroup")?.ino()
        != std::fs::metadata("/proc/1/ns/cgroup")?.ino()
    {
        return Err(invalid("service cgroup namespace differs"));
    }
    let mut membership = String::new();
    File::open("/proc/self/cgroup")?
        .take(4097)
        .read_to_string(&mut membership)?;
    if membership.len() > 4096
        || membership.lines().count() != 1
        || !membership.starts_with("0::/")
        || membership.trim() == "0::/elysium-packages"
        || membership.contains("/elysium-packages/")
    {
        return Err(invalid(
            "workload manager must remain outside its workload tree",
        ));
    }
    Ok(())
}
fn root() -> io::Result<File> {
    manager_context()?;
    let dir = file(unsafe {
        libc::open(
            ROOT.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    })?;
    cgroup(&dir)?;
    Ok(dir)
}
/// Explicit configured startup only, after persistent history has been opened
/// and locked. Creates only the fixed volatile root; never repairs an existing
/// root, enables controllers, creates transaction history or removes leftovers.
pub(crate) fn provision_root() -> io::Result<File> {
    manager_context()?;
    let parent = file(unsafe {
        libc::open(
            c"/sys/fs/cgroup".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    })?;
    cgroup(&parent)?;
    match root() {
        Ok(existing) => return Ok(existing),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    if unsafe { libc::mkdirat(parent.as_raw_fd(), c"elysium-packages".as_ptr(), 0o700) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(error);
        }
    }
    let created = open_at(
        &parent,
        c"elysium-packages",
        libc::O_RDONLY | libc::O_DIRECTORY,
    )?;
    cgroup(&created)?;
    if !same(&created, &root()?)? {
        return Err(invalid("service workload root changed during provision"));
    }
    Ok(created)
}
fn text(dir: &File, name: &CStr) -> io::Result<String> {
    let mut value = String::new();
    open_at(dir, name, libc::O_RDONLY)?
        .take(4097)
        .read_to_string(&mut value)?;
    if value.len() > 4096 {
        return Err(invalid("oversized cgroup observation"));
    }
    Ok(value)
}
fn write(dir: &File, name: &CStr, value: &[u8]) -> io::Result<()> {
    open_at(dir, name, libc::O_WRONLY)?.write_all(value)
}
fn boot() -> io::Result<String> {
    let f = file(unsafe {
        libc::open(
            c"/proc/sys/kernel/random/boot_id".as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    })?;
    let mut st = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(f.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if i128::from(unsafe { st.assume_init() }.f_type) != 0x9fa0 {
        return Err(invalid("boot identity not kernel procfs"));
    }
    let mut value = String::new();
    f.take(64).read_to_string(&mut value)?;
    Ok(value.trim().into())
}
fn name(binding: &WorkloadBinding) -> io::Result<CString> {
    CString::new(format!("run-{}", binding.run_id)).map_err(io::Error::other)
}
fn same(a: &File, b: &File) -> io::Result<bool> {
    let a = a.metadata()?;
    let b = b.metadata()?;
    Ok((a.dev(), a.ino()) == (b.dev(), b.ino()))
}
fn bound_record(record: &Record) -> io::Result<&WorkloadBinding> {
    if !matches!(record.state, State::Applying | State::RecoveryRequired) {
        return Err(invalid("workload history not recoverable"));
    }
    observed_binding(record)
}
fn observed_binding(record: &Record) -> io::Result<&WorkloadBinding> {
    let bound = record
        .workload
        .as_ref()
        .ok_or_else(|| invalid("workload ownership missing"))?;
    bound.validate(&record.plan).map_err(invalid)?;
    if !matches!(
        record.state,
        State::Applying | State::RecoveryRequired | State::Succeeded | State::RolledBack
    ) {
        return Err(invalid("workload history not recoverable"));
    }
    Ok(bound)
}
pub struct Workload {
    root: File,
    group: File,
    binding: WorkloadBinding,
    fresh: bool,
    branches: Option<SandboxBranches>,
    _thread: PhantomData<Rc<()>>,
}
struct SandboxBranches {
    worker: File,
    payload: File,
}
impl Workload {
    /// Requires an explicitly provisioned fixed cgroup root with cpu/memory/pids
    /// enabled by the service manager. Never changes global controller settings.
    /// Failures retain partial groups for diagnosis; they cannot admit workloads.
    pub fn create(plan: &Plan) -> io::Result<Self> {
        plan.validate().map_err(invalid)?;
        let root = root()?;
        let enabled = text(&root, c"cgroup.subtree_control")?;
        if ["cpu", "memory", "pids"]
            .iter()
            .any(|c| !enabled.split_whitespace().any(|v| v == *c))
        {
            return Err(invalid("service controllers not provisioned"));
        }
        let mut random = [0u8; 32];
        let mut offset = 0;
        while offset < random.len() {
            let n = unsafe {
                libc::getrandom(
                    random[offset..].as_mut_ptr().cast(),
                    random.len() - offset,
                    0,
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if n == 0 {
                return Err(invalid("kernel random source ended"));
            }
            offset += n as usize;
        }
        let mut binding = WorkloadBinding {
            schema_version: 1,
            plan_sha256: plan.digest(),
            run_id: random.iter().map(|b| format!("{b:02x}")).collect(),
            boot_id: boot()?,
            cgroup_device: 1,
            cgroup_inode: 1,
        };
        binding.validate(plan).map_err(invalid)?;
        let name = name(&binding)?;
        if unsafe { libc::mkdirat(root.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let group = open_at(&root, &name, libc::O_RDONLY | libc::O_DIRECTORY)?;
        cgroup(&group)?;
        let meta = group.metadata()?;
        binding.cgroup_device = meta.dev();
        binding.cgroup_inode = meta.ino();
        for (name, value) in limits::PARENT {
            write(&group, name, value)?;
        }
        limits::Pinned::open(&group, false)?;
        let owned = Self {
            root,
            group,
            binding,
            fresh: true,
            branches: None,
            _thread: PhantomData,
        };
        owned.verify()?;
        Ok(owned)
    }
    pub fn binding(&self) -> &WorkloadBinding {
        &self.binding
    }
    fn verify(&self) -> io::Result<()> {
        if boot()? != self.binding.boot_id || !same(&self.root, &root()?)? {
            return Err(invalid("workload boot or root changed"));
        }
        let current = open_at(
            &self.root,
            &name(&self.binding)?,
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?;
        cgroup(&current)?;
        let meta = self.group.metadata()?;
        if !same(&self.group, &current)?
            || (meta.dev(), meta.ino()) != (self.binding.cgroup_device, self.binding.cgroup_inode)
        {
            return Err(invalid("workload directory identity changed"));
        }
        Ok(())
    }
    fn admitted(&self, journal: &mut Store) -> io::Result<()> {
        if !self.fresh {
            return Err(invalid("reopened ownership cannot admit new execution"));
        }
        self.verify()?;
        let record = journal.verified_latest()?;
        if record.state != State::Applying || record.workload.as_ref() != Some(&self.binding) {
            return Err(invalid("workload not durably admitted"));
        }
        if text(&self.group, c"cgroup.freeze")?.trim() != "0" {
            return Err(invalid("workload already quiescing"));
        }
        Ok(())
    }
    fn branch(&self, held: &File, name: &CStr) -> io::Result<()> {
        self.verify()?;
        let current = open_at(&self.group, name, libc::O_RDONLY | libc::O_DIRECTORY)?;
        cgroup(&current)?;
        if !same(held, &current)? {
            return Err(invalid("sandbox branch identity changed"));
        }
        Ok(())
    }
    /// Separate the trusted launcher and sandbox payload beneath one persisted
    /// identity. Only the newly admitted owner may prepare the branches, once,
    /// before any process enters the parent. Partial failures retain evidence.
    pub fn prepare_sandbox(&mut self, journal: &mut Store) -> io::Result<()> {
        self.admitted(journal)?;
        if self.branches.is_some() || !text(&self.group, c"cgroup.procs")?.trim().is_empty() {
            return Err(invalid("sandbox branches require a fresh empty workload"));
        }
        limits::Pinned::open(&self.group, false)?;
        write(
            &self.group,
            c"cgroup.subtree_control",
            b"+cpu +memory +pids",
        )?;
        let create = |name: &CStr| -> io::Result<File> {
            if unsafe { libc::mkdirat(self.group.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let branch = open_at(&self.group, name, libc::O_RDONLY | libc::O_DIRECTORY)?;
            cgroup(&branch)?;
            Ok(branch)
        };
        let worker = create(c"worker")?;
        let payload = create(c"payload")?;
        for (name, value) in limits::PAYLOAD {
            write(&payload, name, value)?;
        }
        limits::Admission::open(&self.group, Some(&payload))?;
        self.branch(&worker, c"worker")?;
        self.branch(&payload, c"payload")?;
        self.branches = Some(SandboxBranches { worker, payload });
        Ok(())
    }
    /// Fixed, validated cgroup path for the trusted OCI launcher. Not supplied
    /// by package scripts, HTTP requests or persisted arbitrary path strings.
    pub fn payload_cgroup(&self) -> io::Result<String> {
        let branches = self
            .branches
            .as_ref()
            .ok_or_else(|| invalid("sandbox not prepared"))?;
        if !self.fresh {
            return Err(invalid("reopened ownership cannot admit a sandbox"));
        }
        self.branch(&branches.payload, c"payload")?;
        limits::Admission::open(&self.group, Some(&branches.payload))?;
        Ok(format!(
            "/elysium-packages/run-{}/payload",
            self.binding.run_id
        ))
    }
    /// Must see this exact durable Applying binding under the caller's journal
    /// lock before configuring child admission. Command execution is separate.
    pub fn configure(&self, journal: &mut Store, command: &mut Command) -> io::Result<()> {
        self.admitted(journal)?;
        let target = if let Some(branches) = &self.branches {
            self.branch(&branches.worker, c"worker")?;
            &branches.worker
        } else {
            &self.group
        };
        let limits =
            limits::Admission::open(&self.group, self.branches.as_ref().map(|b| &b.payload))?;
        let memory = memory::Admission::open(&self.group)?;
        Self::configure_member(target, command, limits, Some(memory))
    }
    pub fn configure_payload(&self, journal: &mut Store, command: &mut Command) -> io::Result<()> {
        self.admitted(journal)?;
        let branches = self
            .branches
            .as_ref()
            .ok_or_else(|| invalid("sandbox not prepared"))?;
        self.branch(&branches.payload, c"payload")?;
        let limits = limits::Admission::open(&self.group, Some(&branches.payload))?;
        Self::configure_member(&branches.payload, command, limits, None)
    }
    fn configure_member(
        target: &File,
        command: &mut Command,
        limits: limits::Admission,
        memory: Option<memory::Admission>,
    ) -> io::Result<()> {
        let member = open_at(target, c"cgroup.procs", libc::O_WRONLY)?;
        unsafe {
            command.pre_exec(move || {
                limits.verify()?;
                if let Some(memory) = &memory {
                    memory.verify()?;
                }
                loop {
                    let n = libc::write(member.as_raw_fd(), b"0".as_ptr().cast(), 1);
                    if n == 1 {
                        return Ok(());
                    }
                    let e = io::Error::last_os_error();
                    if n < 0 && e.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(if n < 0 {
                        e
                    } else {
                        io::Error::from_raw_os_error(libc::EIO)
                    });
                }
            });
        }
        Ok(())
    }
    /// Reopen only the fixed service-owned random name for this kernel boot.
    /// Missing or replaced groups are not proof of completion and are refused.
    pub fn reopen(record: &Record) -> io::Result<Self> {
        Self::reopen_binding(bound_record(record)?.clone())
    }
    fn reopen_binding(binding: WorkloadBinding) -> io::Result<Self> {
        if boot()? != binding.boot_id {
            return Err(invalid("workload belongs to another kernel boot"));
        }
        let root = root()?;
        let group = open_at(&root, &name(&binding)?, libc::O_RDONLY | libc::O_DIRECTORY)?;
        let owned = Self {
            root,
            group,
            binding,
            fresh: false,
            branches: None,
            _thread: PhantomData,
        };
        owned.verify()?;
        Ok(owned)
    }
    /// Freeze then recursively SIGKILL, retain the frozen empty original group.
    /// No automatic removal: the pinned tombstone remains through recovery.
    pub fn stop(self) -> io::Result<Quiescent> {
        self.verify()?;
        write(&self.group, c"cgroup.freeze", b"1")?;
        write(&self.group, c"cgroup.kill", b"1")?;
        let binding = self.binding.clone();
        let proof = Quiescent {
            evidence: Evidence::SameBoot(self),
        };
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            match proof.verify_binding(&binding) {
                Ok(()) => return Ok(proof),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(e) => return Err(e),
            }
        }
    }
}
/// One fresh candidate callback's execution ownership. Constructed only after
/// the coordinator has durably bound Applying and prepared both branches.
/// Journal and baseline locks outlive this borrow. Recovered history cannot
/// reconstruct this admission scope, and stopping permanently closes admission.
pub struct Candidate<'a> {
    journal: &'a mut Store,
    workload: Option<Workload>,
    proof: Option<Quiescent>,
}
impl<'a> Candidate<'a> {
    pub(crate) fn new(journal: &'a mut Store, workload: Workload) -> Self {
        Self {
            journal,
            workload: Some(workload),
            proof: None,
        }
    }
    pub fn configure(&mut self, command: &mut Command) -> io::Result<()> {
        self.workload
            .as_ref()
            .ok_or_else(|| invalid("candidate admission closed"))?
            .configure(self.journal, command)
    }
    pub fn payload_cgroup(&self) -> io::Result<String> {
        self.workload
            .as_ref()
            .ok_or_else(|| invalid("candidate admission closed"))?
            .payload_cgroup()
    }
    /// Immutable durable generation for a trusted independent recovery watcher.
    pub fn admitted_record(&mut self) -> io::Result<Record> {
        let workload = self
            .workload
            .as_ref()
            .ok_or_else(|| invalid("candidate admission closed"))?;
        workload.admitted(self.journal)?;
        self.journal.verified_latest()
    }
    /// Original directory pins for a trusted exec handoff: parent, worker,
    /// payload. The receiving launcher must verify sealed binding, kernel boot,
    /// membership and path identities. Never pass these handles to package code.
    pub fn sandbox_handles(&mut self) -> io::Result<[File; 3]> {
        let workload = self
            .workload
            .as_ref()
            .ok_or_else(|| invalid("candidate admission closed"))?;
        workload.admitted(self.journal)?;
        let branches = workload
            .branches
            .as_ref()
            .ok_or_else(|| invalid("sandbox not prepared"))?;
        workload.branch(&branches.worker, c"worker")?;
        workload.branch(&branches.payload, c"payload")?;
        Ok([
            workload.group.try_clone()?,
            branches.worker.try_clone()?,
            branches.payload.try_clone()?,
        ])
    }
    pub fn binding(&self) -> &WorkloadBinding {
        // The binding is immutable for the locked Applying generation.
        self.journal
            .latest()
            .workload
            .as_ref()
            .expect("owned candidate binding")
    }
    /// Required before reopening any candidate filesystem after uncertain work.
    /// Repeated calls recheck the same kernel proof; no work can be admitted again.
    pub fn quiesce(&mut self) -> io::Result<&Quiescent> {
        if let Some(workload) = self.workload.take() {
            self.proof = Some(workload.stop()?);
        }
        let proof = self
            .proof
            .as_ref()
            .ok_or_else(|| invalid("candidate stop failed"))?;
        proof.verify(&self.journal.verified_latest()?)?;
        Ok(proof)
    }
    pub(crate) fn finish(mut self) -> io::Result<Quiescent> {
        self.quiesce()?;
        self.proof
            .take()
            .ok_or_else(|| invalid("candidate proof missing"))
    }
}

/// Kernel-derived stop or prior-boot proof, never constructible from JSON.
/// Thread-bound and revalidated on every use; no live activation authority.
pub struct Quiescent {
    evidence: Evidence,
}
enum Evidence {
    SameBoot(Workload),
    PreviousBoot {
        root: File,
        binding: WorkloadBinding,
        current_boot: String,
        _thread: PhantomData<Rc<()>>,
    },
}
impl Quiescent {
    /// Same kernel requires actual stopping. A different kernel requires its
    /// procfs boot identity and absence of this old run under the trusted root.
    /// Never infer completion from a missing same-boot group or kill a new group.
    pub fn recover(record: &Record) -> io::Result<Self> {
        let binding = bound_record(record)?;
        if boot()? == binding.boot_id {
            Workload::reopen(record)?.stop()
        } else {
            Self::after_reboot(record)
        }
    }
    /// Read-only re-observation: never freeze or kill as a consequence of an
    /// authenticated status request. A previously cleared group must stay empty.
    pub fn observe(record: &Record) -> io::Result<Self> {
        let binding = observed_binding(record)?;
        let proof = if boot()? == binding.boot_id {
            Self {
                evidence: Evidence::SameBoot(Workload::reopen_binding(binding.clone())?),
            }
        } else {
            Self::after_reboot(record)?
        };
        proof.verify(record)?;
        Ok(proof)
    }
    pub fn after_reboot(record: &Record) -> io::Result<Self> {
        let binding = observed_binding(record)?.clone();
        let current_boot = boot()?;
        if current_boot == binding.boot_id {
            return Err(invalid("workload kernel has not rebooted"));
        }
        let proof = Self {
            evidence: Evidence::PreviousBoot {
                root: root()?,
                binding,
                current_boot,
                _thread: PhantomData,
            },
        };
        proof.verify(record)?;
        Ok(proof)
    }
    pub(crate) fn verify_binding(&self, binding: &WorkloadBinding) -> io::Result<()> {
        let workload = match &self.evidence {
            Evidence::SameBoot(workload) => workload,
            Evidence::PreviousBoot {
                root: held,
                binding: original,
                current_boot,
                ..
            } => {
                if binding != original
                    || boot()? != *current_boot
                    || *current_boot == binding.boot_id
                    || !same(held, &root()?)?
                {
                    return Err(invalid("reboot quiescence identity changed"));
                }
                // fstatat also refuses an unexpected symlink or non-directory
                // with this name; no kind of existing entry is ignored.
                let mut meta = std::mem::MaybeUninit::<libc::stat>::uninit();
                let result = unsafe {
                    libc::fstatat(
                        held.as_raw_fd(),
                        name(binding)?.as_ptr(),
                        meta.as_mut_ptr(),
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                };
                if result == 0 {
                    return Err(invalid("old run name exists in new kernel"));
                }
                let error = io::Error::last_os_error();
                return if error.kind() == io::ErrorKind::NotFound {
                    Ok(())
                } else {
                    Err(error)
                };
            }
        };
        if binding != &workload.binding {
            return Err(invalid("quiescence belongs to another workload"));
        }
        workload.verify()?;
        let events = text(&workload.group, c"cgroup.events")?;
        let mut populated = None;
        let mut frozen = None;
        for line in events.lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() != 2 {
                return Err(invalid("malformed cgroup events"));
            }
            let slot = match fields[0] {
                "populated" => Some(&mut populated),
                "frozen" => Some(&mut frozen),
                _ => None,
            };
            if let Some(slot) = slot
                && slot.replace(fields[1]).is_some()
            {
                return Err(invalid("duplicate cgroup event"));
            }
        }
        if populated != Some("0")
            || frozen != Some("1")
            || text(&workload.group, c"cgroup.freeze")?.trim() != "1"
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "workload not frozen and empty",
            ));
        }
        Ok(())
    }
    pub fn verify(&self, record: &Record) -> io::Result<()> {
        self.verify_binding(observed_binding(record)?)
    }
}

/// Called only with every transaction locked. Unknown or duplicate service run
/// directories block startup before any known workload is signalled.
pub(crate) fn validate_inventory(records: &[Record]) -> io::Result<()> {
    let mut allowed = std::collections::BTreeSet::new();
    for record in records {
        if let Some(binding) = record.workload.as_ref() {
            binding.validate(&record.plan).map_err(invalid)?;
            if !matches!(
                record.state,
                State::Applying | State::RecoveryRequired | State::Succeeded | State::RolledBack
            ) || !allowed.insert(format!("run-{}", binding.run_id))
            {
                return Err(invalid("invalid or duplicate owned workload history"));
            }
        }
    }
    let held = match root() {
        Ok(held) => held,
        Err(e) if e.kind() == io::ErrorKind::NotFound && allowed.is_empty() => return Ok(()),
        Err(e) => return Err(e),
    };
    if !text(&held, c"cgroup.procs")?.trim().is_empty() {
        return Err(invalid("unowned process in service workload root"));
    }
    let mut count = 0;
    for entry in std::fs::read_dir(format!("/proc/self/fd/{}", held.as_raw_fd()))? {
        let entry = entry?;
        count += 1;
        if count > 1024 {
            return Err(invalid("service workload inventory too large"));
        }
        let kind = entry.file_type()?;
        if kind.is_symlink() {
            return Err(invalid("unexpected service workload link"));
        }
        if kind.is_dir()
            && !entry
                .file_name()
                .to_str()
                .is_some_and(|name| allowed.contains(name))
        {
            return Err(invalid("unknown service workload blocks recovery"));
        }
    }
    if !same(&held, &root()?)? {
        return Err(invalid("service workload root changed during inventory"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package_transaction::{BackupBinding, ServiceObservationBinding};

    #[test]
    fn two_valid_plans_cannot_claim_one_run_before_any_kernel_access() {
        let make = |version: &str| {
            let plan: Plan = serde_json::from_value(serde_json::json!({
                "action":"install","package":"sample","beforeFingerprint":"a".repeat(64),
                "changes":[{"action":"install","package":"sample","fromVersion":null,"toVersion":version}]
            })).unwrap();
            let prepared = Record::prepared(plan.clone()).unwrap();
            let bound = prepared
                .bind_backup(BackupBinding {
                    manifest_sha256: "b".repeat(64),
                    plan_sha256: plan.digest(),
                    scope: "candidateFilesOnly".into(),
                    service_observation: Some(ServiceObservationBinding {
                        file_sha256: "c".repeat(64),
                        plan_sha256: plan.digest(),
                        bytes: 100,
                        scope: "persistentProcdObservationOnly".into(),
                    }),
                })
                .unwrap();
            bound
                .applying_with_workload(WorkloadBinding {
                    schema_version: 1,
                    plan_sha256: plan.digest(),
                    run_id: "d".repeat(64),
                    boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
                    cgroup_device: 1,
                    cgroup_inode: 2,
                })
                .unwrap()
        };
        let records = [make("1-r0"), make("2-r0")];
        assert_ne!(records[0].plan.digest(), records[1].plan.digest());
        assert_eq!(
            validate_inventory(&records).unwrap_err().to_string(),
            "invalid or duplicate owned workload history"
        );
    }
}
