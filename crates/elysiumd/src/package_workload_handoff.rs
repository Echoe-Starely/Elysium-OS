//! Sealed, inherited ownership for trusted candidate launchers.
//! This binds an admitted workload, not artifact trust, sandboxing or activation.
//! Package scripts receive neither these descriptors nor the journal binding.
use crate::{
    package_transaction::{Plan, Record, State, WorkloadBinding},
    package_workload::Candidate,
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{FileExt, MetadataExt},
            process::CommandExt,
        },
    },
    process::Command,
};
const SEALS: i32 = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    plan: Plan,
    workload: WorkloadBinding,
    record: Record,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resources_sha256: Option<String>,
}
pub struct Handoff {
    files: [File; 4],
}
pub struct Context {
    envelope: Envelope,
    pins: [File; 3],
    transport: File,
    worker: bool,
    resources: Option<crate::package_candidate_resources::Request>,
}
fn invalid(reason: &str) -> io::Error {
    io::Error::other(reason)
}
fn open(parent: &File, name: &CStr) -> io::Result<File> {
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn trusted(file: &File) -> io::Result<()> {
    let meta = file.metadata()?;
    let mut raw = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(file.as_raw_fd(), raw.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if !meta.is_dir()
        || meta.uid() != 0
        || meta.mode() & 0o022 != 0
        || i128::from(unsafe { raw.assume_init() }.f_type) != 0x63677270
    {
        return Err(invalid("untrusted ownership descriptor"));
    }
    Ok(())
}
fn same(a: &File, b: &File) -> io::Result<bool> {
    let a = a.metadata()?;
    let b = b.metadata()?;
    Ok((a.dev(), a.ino()) == (b.dev(), b.ino()))
}
fn decode(file: &mut File, plan: &str) -> io::Result<Envelope> {
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 0
        || meta.len() == 0
        || meta.len() > 65536
        || unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) } != SEALS
    {
        return Err(invalid("ownership transport not sealed"));
    }
    // Inherited/duplicated descriptors share a cursor. Concurrent trusted
    // receivers must never move it while decoding the same sealed transport.
    let mut bytes = vec![0u8; meta.len() as usize];
    file.read_exact_at(&mut bytes, 0)?;
    let envelope: Envelope = serde_json::from_slice(&bytes)?;
    envelope.plan.validate().map_err(invalid)?;
    envelope
        .workload
        .validate(&envelope.plan)
        .map_err(invalid)?;
    if envelope
        .resources_sha256
        .as_ref()
        .is_some_and(|v| !crate::package_transaction::fingerprint(v))
    {
        return Err(invalid("invalid service resource binding"));
    }
    if envelope.record.plan != envelope.plan
        || envelope.record.workload.as_ref() != Some(&envelope.workload)
        || envelope.record.state != State::Applying
        || envelope
            .record
            .backup
            .as_ref()
            .and_then(|b| b.service_observation.as_ref())
            .is_none()
    {
        return Err(invalid("ownership transport record differs"));
    }
    if envelope.plan.digest() != plan {
        return Err(invalid("ownership transport plan differs"));
    }
    Ok(envelope)
}
// Command owns these duplicates until spawn/exec or command destruction. Raw
// descriptor numbers alone must not outlive the Handoff/Context that supplied them.
fn inherit_handles(command: &mut Command, files: [File; 4]) {
    command.args(files.each_ref().map(|file| file.as_raw_fd().to_string()));
    unsafe {
        command.pre_exec(move || {
            for file in &files {
                if libc::fcntl(file.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}
fn duplicate(files: [&File; 4]) -> io::Result<[File; 4]> {
    Ok([
        files[0].try_clone()?,
        files[1].try_clone()?,
        files[2].try_clone()?,
        files[3].try_clone()?,
    ])
}
impl Handoff {
    pub fn prepare(
        plan: &Plan,
        scope: &mut Candidate<'_>,
        command: &mut Command,
    ) -> io::Result<Self> {
        Self::prepare_inner(plan, scope, command, true, None)
    }
    pub fn observer(
        plan: &Plan,
        scope: &mut Candidate<'_>,
        command: &mut Command,
    ) -> io::Result<Self> {
        Self::prepare_inner(plan, scope, command, false, None)
    }
    pub fn observer_with_resources(
        plan: &Plan,
        scope: &mut Candidate<'_>,
        command: &mut Command,
        resources: crate::package_candidate_resources::Prepared,
    ) -> io::Result<Self> {
        Self::prepare_inner(plan, scope, command, false, Some(resources))
    }
    fn prepare_inner(
        plan: &Plan,
        scope: &mut Candidate<'_>,
        command: &mut Command,
        worker: bool,
        resources: Option<crate::package_candidate_resources::Prepared>,
    ) -> io::Result<Self> {
        scope.binding().validate(plan).map_err(invalid)?;
        let record = scope.admitted_record()?;
        let resources = resources.map(|r| r.bind(&record)).transpose()?;
        let bytes = serde_json::to_vec(&Envelope {
            plan: plan.clone(),
            workload: scope.binding().clone(),
            record,
            resources_sha256: resources.as_ref().map(|r| r.digest().to_owned()),
        })?;
        if bytes.len() > 65536 {
            return Err(invalid("ownership transport too large"));
        }
        let pins = scope.sandbox_handles()?;
        let raw = unsafe {
            libc::memfd_create(
                c"elysium-owned-launcher".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut file = unsafe { File::from_raw_fd(raw) };
        file.write_all(&bytes)?;
        if decode(&mut file, &plan.digest()).is_ok() {
            return Err(invalid("unsealed ownership accepted"));
        }
        if unsafe { libc::fcntl(raw, libc::F_ADD_SEALS, SEALS) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if file.write_all(b"changed").is_ok()
            || file.set_len(0).is_ok()
            || decode(&mut file, &"0".repeat(64)).is_ok()
        {
            return Err(invalid("ownership seal not enforced"));
        }
        decode(&mut file, &plan.digest())?;
        let [parent, worker_pin, payload] = pins;
        let handoff = Self {
            files: [file, parent, worker_pin, payload],
        };
        let inherited = duplicate(handoff.files.each_ref())?;
        if worker {
            scope.configure(command)?;
        }
        if let Some(resources) = resources {
            resources.forward(command)?;
        }
        inherit_handles(command, inherited);
        Ok(handoff)
    }
}
impl Context {
    /// One-shot trusted process entry, before starting threads. Descriptor numbers
    /// are borrowed and duplicated; originals remain open but close on exec.
    /// Syntax and four open distinct handles grant no admission: receive/observer
    /// still validate seals, the original plan, roles and live kernel identity.
    pub fn receive_inherited(plan: &str, arguments: &[String]) -> io::Result<Self> {
        Self::receive(plan, Self::inherited(plan, arguments)?)
    }
    pub fn observer_inherited(plan: &str, arguments: &[String]) -> io::Result<Self> {
        Self::observer(plan, Self::inherited(plan, arguments)?)
    }
    fn inherited(plan: &str, arguments: &[String]) -> io::Result<[File; 4]> {
        if unsafe { libc::geteuid() } != 0 || !crate::package_transaction::fingerprint(plan) {
            return Err(invalid("internal ownership protocol required"));
        }
        crate::package_inherited_handles::duplicate(arguments)
    }
    /// Consume four already-owned inherited handles, never arbitrary fd numbers.
    /// The receiver must be the trusted worker in the original worker cgroup.
    pub fn receive(plan: &str, files: [File; 4]) -> io::Result<Self> {
        Self::receive_inner(plan, files, true, None)
    }
    /// The trusted supervisor/guardian must remain outside the workload tree.
    pub fn observer(plan: &str, files: [File; 4]) -> io::Result<Self> {
        Self::receive_inner(plan, files, false, None)
    }
    pub fn receive_resources_inherited(plan: &str, arguments: &[String]) -> io::Result<Self> {
        Self::resources_inherited(plan, arguments, true)
    }
    pub fn observer_resources_inherited(plan: &str, arguments: &[String]) -> io::Result<Self> {
        Self::resources_inherited(plan, arguments, false)
    }
    fn resources_inherited(plan: &str, arguments: &[String], worker: bool) -> io::Result<Self> {
        if unsafe { libc::geteuid() } != 0 || !crate::package_transaction::fingerprint(plan) {
            return Err(invalid("internal ownership protocol required"));
        }
        let [
            request,
            runtime,
            d0,
            d1,
            d2,
            d3,
            d4,
            d5,
            transport,
            parent,
            worker_pin,
            payload,
        ] = crate::package_inherited_handles::duplicate::<12>(arguments)?;
        Self::receive_inner(
            plan,
            [transport, parent, worker_pin, payload],
            worker,
            Some([request, runtime, d0, d1, d2, d3, d4, d5]),
        )
    }

    pub fn take_resources(&mut self) -> io::Result<crate::package_candidate_resources::Request> {
        self.verify_worker()?;
        self.resources
            .as_ref()
            .ok_or_else(|| invalid("service resources absent or consumed"))?
            .validate_before_mount()?;
        self.resources
            .take()
            .ok_or_else(|| invalid("service resources absent or consumed"))
    }
    pub(crate) fn verify_product_executable(&self) -> io::Result<()> {
        self.verify()?;
        self.resources
            .as_ref()
            .ok_or_else(|| invalid("service resources absent or consumed"))?
            .verify_executable()
    }
    pub(crate) fn verify_resources(&self, digest: &str, record: &str) -> io::Result<()> {
        self.verify_worker()?;
        if self.envelope.resources_sha256.as_deref() != Some(digest)
            || self.envelope.record.digest() != record
        {
            return Err(invalid("service resource binding differs"));
        }
        Ok(())
    }
    fn receive_inner(
        plan: &str,
        files: [File; 4],
        worker: bool,
        selected: Option<[File; 8]>,
    ) -> io::Result<Self> {
        for file in &files {
            if file.as_raw_fd() <= 2 {
                return Err(invalid("standard ownership handle"));
            }
            if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let [mut file, parent, worker_pin, payload] = files;
        let envelope = decode(&mut file, plan)?;
        let mut context = Self {
            resources: None,
            envelope,
            transport: file,
            worker,
            pins: [parent, worker_pin, payload],
        };
        context.verify()?;
        context.resources = match (selected, context.envelope.resources_sha256.as_deref()) {
            (Some(files), Some(expected)) => {
                Some(crate::package_candidate_resources::Request::receive(
                    files,
                    expected,
                    plan,
                    &context.envelope.record.digest(),
                )?)
            }
            (None, None) => None,
            (None, Some(_)) if !worker => None, // Stop-only guardian receives no resource capability.
            _ => return Err(invalid("service resource transport required")),
        };
        Ok(context)
    }
    pub fn forward(&self, command: &mut Command, worker: bool) -> io::Result<()> {
        self.verify()?;
        if self.worker {
            return Err(invalid("workload worker cannot grant manager handoff"));
        }
        let mut freeze = String::new();
        let fd = unsafe {
            libc::openat(
                self.pins[0].as_raw_fd(),
                c"cgroup.freeze".as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe { File::from_raw_fd(fd) }
            .take(32)
            .read_to_string(&mut freeze)?;
        if freeze.trim() != "0" {
            return Err(invalid("stopped ownership cannot be forwarded"));
        }
        // A stop-only observer must remain forwardable if admission policy
        // drifted. Only a new worker receives these original pinned checks.
        let limits = if worker {
            Some(crate::package_workload::limits::Admission::open(
                &self.pins[0],
                Some(&self.pins[2]),
            )?)
        } else {
            None
        };
        let memory = if worker {
            Some(crate::package_workload::memory::Admission::open(
                &self.pins[0],
            )?)
        } else {
            None
        };
        let inherited = duplicate([&self.transport, &self.pins[0], &self.pins[1], &self.pins[2]])?;
        let member = if worker {
            let fd = unsafe {
                libc::openat(
                    self.pins[1].as_raw_fd(),
                    c"cgroup.procs".as_ptr(),
                    libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Some(unsafe { File::from_raw_fd(fd) })
        } else {
            None
        };
        unsafe {
            command.pre_exec(move || {
                if let Some(limits) = &limits {
                    limits.verify()?;
                }
                if let Some(memory) = &memory {
                    memory.verify()?;
                }
                if let Some(member) = &member {
                    loop {
                        let n = libc::write(member.as_raw_fd(), b"0".as_ptr().cast(), 1);
                        if n == 1 {
                            break;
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
                }
                Ok(())
            });
        }
        if worker && self.envelope.resources_sha256.is_some() {
            self.resources
                .as_ref()
                .ok_or_else(|| invalid("service resources unavailable for worker"))?
                .forward(command)?;
        }
        inherit_handles(command, inherited);
        Ok(())
    }
    pub(crate) fn verify_worker(&self) -> io::Result<()> {
        self.verify()?;
        if !self.worker {
            return Err(invalid("candidate policy requires original worker"));
        }
        crate::package_workload::limits::Admission::open(&self.pins[0], Some(&self.pins[2]))?;
        Ok(())
    }
    /// New work only. Never a prerequisite for identity-only stop or recovery.
    pub(crate) fn admit_memory(&self) -> io::Result<crate::package_workload::memory::Admission> {
        self.verify_worker()?;
        crate::package_workload::memory::Admission::open(&self.pins[0])
    }
    pub(crate) fn verify_observer(&self) -> io::Result<()> {
        self.verify()?;
        if self.worker {
            return Err(invalid("worker cannot act as independent guardian"));
        }
        Ok(())
    }
    pub fn stop_owned(&self) -> io::Result<crate::package_workload::Quiescent> {
        self.verify()?;
        if self.worker {
            return Err(invalid("worker cannot act as independent guardian"));
        }
        let proof = crate::package_workload::Workload::reopen(&self.envelope.record)?.stop()?;
        self.verify()?;
        proof.verify(&self.envelope.record)?;
        Ok(proof)
    }
    pub fn observe_stopped(&self) -> io::Result<()> {
        self.verify()?;
        crate::package_workload::Quiescent::observe(&self.envelope.record)?
            .verify(&self.envelope.record)
    }
    pub fn verify_candidate_baseline(
        &self,
        root: &std::path::Path,
    ) -> io::Result<crate::package_candidate_tree::Observation> {
        let snapshot = self.capture_candidate_baseline(root)?;
        Ok(crate::package_candidate_tree::observation(&snapshot))
    }
    pub(crate) fn capture_candidate_baseline(
        &self,
        root: &std::path::Path,
    ) -> io::Result<crate::package_backup::TreeSnapshot> {
        self.capture_candidate_baseline_inner(root, false)
    }
    pub(crate) fn capture_candidate_baseline_for_preparation(
        &self,
        root: &std::path::Path,
    ) -> io::Result<crate::package_backup::TreeSnapshot> {
        self.capture_candidate_baseline_inner(root, true)
    }
    fn capture_candidate_baseline_inner(
        &self,
        root: &std::path::Path,
        preparation: bool,
    ) -> io::Result<crate::package_backup::TreeSnapshot> {
        self.verify()?;
        let expected = self
            .envelope
            .record
            .backup
            .as_ref()
            .ok_or_else(|| invalid("owned baseline missing"))?;
        let observed = if preparation {
            crate::package_candidate_tree::snapshot_for_preparation(
                root,
                self.envelope.plan.digest(),
            )
        } else {
            crate::package_candidate_tree::snapshot(root, self.envelope.plan.digest())
        }
        .map_err(invalid)?;
        if observed.digest() != expected.manifest_sha256 || observed.plan() != expected.plan_sha256
        {
            return Err(invalid("candidate differs from bound full-tree baseline"));
        }
        self.verify()?;
        Ok(observed)
    }
    pub fn plan(&self) -> &Plan {
        &self.envelope.plan
    }
    pub fn payload_path(&self) -> io::Result<String> {
        self.verify()?;
        Ok(format!(
            "/elysium-packages/run-{}/payload",
            self.envelope.workload.run_id
        ))
    }
    pub fn stop_payload(&self) -> io::Result<()> {
        self.verify()?;
        let fd = unsafe {
            libc::openat(
                self.pins[2].as_raw_fd(),
                c"cgroup.kill".as_ptr(),
                libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe { File::from_raw_fd(fd) }.write_all(b"1")?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
        loop {
            self.verify()?;
            let fd = unsafe {
                libc::openat(
                    self.pins[2].as_raw_fd(),
                    c"cgroup.events".as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut events = String::new();
            unsafe { File::from_raw_fd(fd) }
                .take(4097)
                .read_to_string(&mut events)?;
            if events.lines().any(|line| line == "populated 0") {
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                return Err(invalid("owned payload still populated"));
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    pub fn verify(&self) -> io::Result<()> {
        let binding = &self.envelope.workload;
        let mut boot = String::new();
        File::open("/proc/sys/kernel/random/boot_id")?
            .take(65)
            .read_to_string(&mut boot)?;
        let mut member = String::new();
        File::open("/proc/self/cgroup")?
            .take(4097)
            .read_to_string(&mut member)?;
        if boot.trim() != binding.boot_id
            || if self.worker {
                member.trim() != format!("0::/elysium-packages/run-{}/worker", binding.run_id)
            } else {
                member.len() > 4096
                    || member.lines().count() != 1
                    || !member.starts_with("0::/")
                    || member.trim() == "0::/elysium-packages"
                    || member.contains("/elysium-packages/")
            }
            || std::fs::metadata("/proc/self/ns/cgroup")?.ino()
                != std::fs::metadata("/proc/1/ns/cgroup")?.ino()
        {
            return Err(invalid("owned launcher boot or membership differs"));
        }
        for pin in &self.pins {
            trusted(pin)?;
        }
        let meta = self.pins[0].metadata()?;
        if (meta.dev(), meta.ino()) != (binding.cgroup_device, binding.cgroup_inode)
            || !same(&self.pins[1], &open(&self.pins[0], c"worker")?)?
            || !same(&self.pins[2], &open(&self.pins[0], c"payload")?)?
        {
            return Err(invalid("owned launcher pin identity differs"));
        }
        let root = File::open("/sys/fs/cgroup")?;
        trusted(&root)?;
        let service = open(&root, c"elysium-packages")?;
        trusted(&service)?;
        let name = CString::new(format!("run-{}", binding.run_id)).map_err(io::Error::other)?;
        if !same(&self.pins[0], &open(&service, &name)?)? {
            return Err(invalid("owned launcher parent replaced"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package_transaction::{
        BackupBinding, ChangeAction, PlannedChange, ServiceObservationBinding,
    };
    use std::io::{Seek, SeekFrom};
    fn envelope() -> Envelope {
        let plan = Plan {
            action: crate::package_preflight::Action::Install,
            package: "sample".into(),
            before_fingerprint: "a".repeat(64),
            changes: vec![PlannedChange {
                action: ChangeAction::Install,
                package: "sample".into(),
                from_version: None,
                to_version: Some("1-r0".into()),
            }],
        };
        let workload = WorkloadBinding {
            schema_version: 1,
            plan_sha256: plan.digest(),
            run_id: "b".repeat(64),
            boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
            cgroup_device: 1,
            cgroup_inode: 2,
        };
        let record = Record::prepared(plan.clone())
            .unwrap()
            .bind_backup(BackupBinding {
                manifest_sha256: "c".repeat(64),
                plan_sha256: plan.digest(),
                scope: "candidateFilesOnly".into(),
                service_observation: Some(ServiceObservationBinding {
                    file_sha256: "d".repeat(64),
                    plan_sha256: plan.digest(),
                    bytes: 123,
                    scope: "persistentProcdObservationOnly".into(),
                }),
            })
            .unwrap()
            .applying_with_workload(workload.clone())
            .unwrap();
        Envelope {
            plan,
            workload,
            record,
            resources_sha256: None,
        }
    }
    fn transport(bytes: &[u8], seals: i32) -> File {
        let fd = unsafe {
            libc::memfd_create(
                c"handoff-unit".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        assert!(fd >= 0);
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(bytes).unwrap();
        if seals != 0 {
            assert_eq!(unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) }, 0);
        }
        file
    }
    #[test]
    fn transport_requires_all_seals_bounded_bytes_and_matching_plan() {
        let envelope = envelope();
        let bytes = serde_json::to_vec(&envelope).unwrap();
        for seals in [0, SEALS & !libc::F_SEAL_WRITE, SEALS & !libc::F_SEAL_SHRINK] {
            assert!(decode(&mut transport(&bytes, seals), &envelope.plan.digest()).is_err());
        }
        let mut file = transport(&bytes, SEALS);
        assert_eq!(
            decode(&mut file, &envelope.plan.digest()).unwrap().record,
            envelope.record
        );
        assert!(file.write_all(b"changed").is_err());
        assert!(file.set_len(0).is_err());
        assert!(decode(&mut file, &"e".repeat(64)).is_err());
        assert!(
            decode(
                &mut transport(&vec![b' '; 65537], SEALS),
                &envelope.plan.digest()
            )
            .is_err()
        );
        assert!(decode(&mut transport(&[], SEALS), &envelope.plan.digest()).is_err());
    }
    #[test]
    fn sealed_envelope_does_not_allow_mixed_plan_binding_or_record() {
        let envelope = envelope();
        let original = serde_json::to_value(&envelope).unwrap();
        for n in 0..5 {
            let mut value = original.clone();
            match n {
                0 => value["record"]["state"] = serde_json::json!("prepared"),
                1 => value["record"]["workload"]["runId"] = serde_json::json!("f".repeat(64)),
                2 => {
                    value["record"]["plan"]["beforeFingerprint"] = serde_json::json!("f".repeat(64))
                }
                3 => value["record"]["backup"]["serviceObservation"] = serde_json::Value::Null,
                _ => value["unexpected"] = serde_json::json!(true),
            }
            assert!(
                decode(
                    &mut transport(&serde_json::to_vec(&value).unwrap(), SEALS),
                    &envelope.plan.digest()
                )
                .is_err()
            );
        }
    }
    #[test]
    fn concurrent_receivers_do_not_move_the_shared_transport_cursor() {
        let envelope = envelope();
        let mut file = transport(&serde_json::to_vec(&envelope).unwrap(), SEALS);
        file.seek(SeekFrom::Start(17)).unwrap();
        let mut handles = Vec::new();
        for _ in 0..4 {
            let mut cloned = file.try_clone().unwrap();
            let expected = envelope.record.clone();
            let plan = envelope.plan.digest();
            handles.push(std::thread::spawn(move || {
                for _ in 0..32 {
                    assert_eq!(decode(&mut cloned, &plan).unwrap().record, expected);
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(file.stream_position().unwrap(), 17);
    }
    #[test]
    fn command_retains_handles_after_the_suppliers_are_dropped() {
        let supplied = [
            transport(b"one\n", SEALS),
            transport(b"two\n", SEALS),
            transport(b"three\n", SEALS),
            transport(b"four\n", SEALS),
        ];
        let held = duplicate(supplied.each_ref()).unwrap();
        let fds = held.each_ref().map(AsRawFd::as_raw_fd);
        let mut command = Command::new("/bin/sh");
        command.args([
            "-c",
            "for fd do cat /proc/self/fd/$fd || exit 1; done",
            "handoff-test",
        ]);
        inherit_handles(&mut command, held);
        drop(supplied);
        for _ in 0..2 {
            for fd in fds {
                assert_ne!(
                    unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
                    0
                );
            }
            let output = command.output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(output.stdout, b"one\ntwo\nthree\nfour\n");
        }
    }
}
