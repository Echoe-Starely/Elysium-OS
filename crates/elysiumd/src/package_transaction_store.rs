//! Linux journal primitive, deliberately not wired to an HTTP or package execution path.
//! One private directory holds one transaction; uncertain history cannot be reset here.
use crate::package_transaction::{Plan, Record, State};
use serde::{Deserialize, Serialize};
use std::{
    ffi::CString,
    fs::{self, File},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path},
};

const MAX_RECORD_BYTES: u64 = 512 * 1024;
#[path = "package_transaction_file_link.rs"]
mod file_link;
use file_link::{LINK_NAME, Link};
#[path = "package_file_completion.rs"]
mod file_completion;
use file_completion::{COMPLETE_NAME, Completion, METADATA_BYTES};

fn verify_activation_history(
    admitted: &Record,
    current: &Record,
    state: State,
    after: &str,
) -> io::Result<()> {
    if !matches!(state, State::Succeeded | State::RolledBack) {
        return Err(invalid("invalid activation outcome"));
    }
    let original = Record::prepared(admitted.plan.clone())
        .map_err(invalid)?
        .bind_backup(
            admitted
                .backup
                .clone()
                .ok_or_else(|| invalid("activation backup missing"))?,
        )
        .map_err(invalid)?
        .applying_with_workload(
            admitted
                .workload
                .clone()
                .ok_or_else(|| invalid("activation workload missing"))?,
        )
        .map_err(invalid)?;
    if original != *admitted {
        return Err(invalid("invalid activation admission"));
    }
    let recovered = admitted
        .next(State::RecoveryRequired, None)
        .map_err(invalid)?;
    let direct = admitted
        .next(state, Some(after.to_owned()))
        .map_err(invalid)?;
    let restarted = recovered
        .next(state, Some(after.to_owned()))
        .map_err(invalid)?;
    if current != admitted && *current != recovered && *current != direct && *current != restarted {
        return Err(invalid(
            "activation does not match verified transaction history",
        ));
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    record: Record,
    digest: String,
}

pub struct Store {
    directory: File,
    latest: Option<Record>,
    file_link: Option<Link>,
    file_completion: Option<Completion>,
    poisoned: bool,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn cstring(bytes: &[u8]) -> io::Result<CString> {
    CString::new(bytes).map_err(|_| invalid("invalid path"))
}
fn file_from_fd(fd: i32) -> io::Result<File> {
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

// Walk every component through directory descriptors, never following symlinks.
// Caller chooses a service-owned parent; only the final directory may be created.
pub(crate) fn directory(path: &Path, create: bool) -> io::Result<File> {
    if !path.is_absolute() {
        return Err(invalid("absolute journal path required"));
    }
    let parts = path.components().collect::<Vec<_>>();
    if parts.len() < 2
        || parts
            .iter()
            .skip(1)
            .any(|p| !matches!(p, Component::Normal(_)))
    {
        return Err(invalid("invalid journal path"));
    }
    let mut parent = File::open("/")?;
    for (index, part) in parts.iter().enumerate().skip(1) {
        let name = cstring(part.as_os_str().as_bytes())?;
        if create && index == parts.len() - 1 {
            if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
                return Err(io::Error::last_os_error());
            }
            parent.sync_all()?;
        }
        parent = file_from_fd(unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;
    }
    let metadata = parent.metadata()?;
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
        return Err(invalid(
            "journal directory must be private and owned by service",
        ));
    }
    if unsafe { libc::flock(parent.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(parent)
}

pub(crate) fn directory_at(parent: &File, child: &str, create: bool) -> io::Result<File> {
    if child.is_empty()
        || child.len() > 128
        || !child
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(invalid("invalid transaction directory name"));
    }
    let name = cstring(child.as_bytes())?;
    if create {
        if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
            return Err(io::Error::last_os_error());
        }
        parent.sync_all()?;
    }
    let file = file_from_fd(unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    })?;
    let meta = file.metadata()?;
    if meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o077 != 0
        || meta.dev() != parent.metadata()?.dev()
    {
        return Err(invalid("unsafe transaction directory"));
    }
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

impl Store {
    pub(crate) fn create_at(parent: &File, name: &str, plan: Plan) -> io::Result<Self> {
        let first = Record::prepared(plan).map_err(invalid)?;
        let mut store = Self {
            directory: directory_at(parent, name, true)?,
            latest: None,
            file_link: None,
            file_completion: None,
            poisoned: false,
        };
        store.append(first)?;
        Ok(store)
    }
    pub(crate) fn open_at(parent: &File, name: &str) -> io::Result<Self> {
        let mut store = Self {
            directory: directory_at(parent, name, false)?,
            latest: None,
            file_link: None,
            file_completion: None,
            poisoned: false,
        };
        store.reload()?;
        Ok(store)
    }
    pub fn bind_backup(&mut self, backup: &crate::package_backup::Backup) -> io::Result<()> {
        self.bind_recovery(backup, None)
    }

    /// Atomically bind verified file and service observations in the existing
    /// Prepared generation. This is still not a complete recovery/execute permit.
    pub fn bind_recovery(
        &mut self,
        backup: &crate::package_backup::Backup,
        services: Option<&crate::package_service_state::store::Stored>,
    ) -> io::Result<()> {
        if self.poisoned {
            return Err(invalid("journal requires reopen"));
        }
        self.reload().inspect_err(|_| self.poisoned = true)?;
        let receipt = backup.verified_receipt().map_err(invalid)?;
        let service_observation = services
            .map(|services| {
                services.validate().map_err(invalid)?;
                let binding = services.binding();
                Ok::<_, io::Error>(crate::package_transaction::ServiceObservationBinding {
                    file_sha256: binding.file_sha256,
                    plan_sha256: binding.plan_sha256,
                    bytes: binding.bytes,
                    scope: binding.scope.into(),
                })
            })
            .transpose()?;
        let next = self
            .latest()
            .bind_backup(crate::package_transaction::BackupBinding {
                manifest_sha256: receipt.manifest_sha256,
                plan_sha256: receipt.plan_sha256,
                scope: receipt.scope,
                service_observation,
            })
            .map_err(invalid)?;
        self.append(next)
    }
    pub fn create(path: &Path, plan: Plan) -> io::Result<Self> {
        let first = Record::prepared(plan).map_err(invalid)?;
        let mut store = Self {
            directory: directory(path, true)?,
            latest: None,
            file_link: None,
            file_completion: None,
            poisoned: false,
        };
        store.append(first)?;
        Ok(store)
    }

    pub fn open(path: &Path) -> io::Result<Self> {
        let mut store = Self {
            directory: directory(path, false)?,
            latest: None,
            file_link: None,
            file_completion: None,
            poisoned: false,
        };
        store.reload()?;
        Ok(store)
    }

    pub fn latest(&self) -> &Record {
        self.latest.as_ref().expect("initialized journal")
    }

    pub(crate) fn verified_latest(&mut self) -> io::Result<Record> {
        if self.poisoned {
            return Err(invalid("journal requires reopen"));
        }
        self.reload().inspect_err(|_| self.poisoned = true)?;
        Ok(self.latest().clone())
    }

    /// Remaining bounded generations on this original locked journal inode.
    /// Existing records already consume observed free space. The publication
    /// hard link shares the pending file's allocation; directory growth keeps
    /// an additional eight-unit allowance. This is not a physical reservation.
    pub(crate) fn remaining_demand(
        &mut self,
    ) -> io::Result<crate::package_transaction_budget::Demand> {
        use crate::package_transaction_budget::{Demand, Purpose, observe};
        let record = self.verified_latest()?;
        if record.state != State::Prepared {
            return Err(invalid("journal budget requires original preparation"));
        }
        let volume = observe(&self.directory).map_err(invalid)?;
        let remaining = u64::from(crate::package_transaction::MAX_RECORD_GENERATIONS)
            .checked_sub(u64::from(record.revision))
            .ok_or_else(|| invalid("invalid remaining journal generations"))?;
        let record_bytes =
            crate::package_footprint::rounded(MAX_RECORD_BYTES, volume.allocation_unit)
                .map_err(invalid)?;
        let metadata = crate::package_footprint::rounded(METADATA_BYTES, volume.allocation_unit)
            .map_err(invalid)?;
        let bytes = record_bytes
            .checked_mul(remaining)
            .and_then(|n| metadata.checked_mul(2).and_then(|m| n.checked_add(m)))
            .and_then(|n| {
                volume
                    .allocation_unit
                    .checked_mul(8)
                    .and_then(|m| n.checked_add(m))
            })
            .ok_or_else(|| invalid("journal budget overflow"))?;
        Ok(Demand {
            purpose: Purpose::Journal,
            volume,
            additional_bytes: bytes,
            additional_inodes: remaining + 2,
        })
    }

    pub(crate) fn verify_location(&self, parent: &File, name: &str) -> io::Result<()> {
        let name = cstring(name.as_bytes())?;
        let named = file_from_fd(unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;
        let current = named.metadata()?;
        let held = self.directory.metadata()?;
        if (current.dev(), current.ino()) != (held.dev(), held.ino()) {
            return Err(invalid("transaction directory replaced"));
        }
        Ok(())
    }

    /// Internal recovery of a new private directory only; no live activation.
    /// Paths come from service-owned configuration, never HTTP request values.
    pub fn recovery_inputs(
        &mut self,
        backup: &Path,
        services: &Path,
    ) -> io::Result<crate::package_recovery_inputs::RecoveryInputs<'_>> {
        crate::package_recovery_inputs::RecoveryInputs::open(self, backup, services)
    }

    /// Called BEFORE an executor could mutate anything. Caller still needs separate
    /// authorization, verified artifacts and a full recovery point. Candidate
    /// file backups alone are insufficient; no product executor is connected.
    pub fn record_applying(&mut self, observed_fingerprint: &str) -> io::Result<()> {
        if observed_fingerprint != self.latest().plan.before_fingerprint {
            return Err(invalid("stale preflight"));
        }
        self.transition(State::Applying, None)
    }

    /// Trusted internal bookkeeping only. The binding is not a spawn permit;
    /// live cgroup ownership and admission must be established separately.
    pub fn record_applying_with_workload(
        &mut self,
        observed_fingerprint: &str,
        workload: crate::package_transaction::WorkloadBinding,
    ) -> io::Result<()> {
        let current = self.verified_latest()?;
        if observed_fingerprint != current.plan.before_fingerprint {
            return Err(invalid("stale preflight"));
        }
        let next = current.applying_with_workload(workload).map_err(invalid)?;
        self.append(next)
    }

    /// A kernel-derived pinned quiescence scope is required; an on-disk flag
    /// or caller assertion cannot authorize transition of owned workloads.
    pub fn reconcile_quiescent(
        &mut self,
        proof: &crate::package_workload::Quiescent,
    ) -> io::Result<State> {
        let record = self.verified_latest()?;
        proof.verify(&record)?;
        if record.state == State::Applying {
            self.append(
                record
                    .next(State::RecoveryRequired, None)
                    .map_err(invalid)?,
            )?;
        } else if record.state != State::RecoveryRequired {
            return Err(invalid("owned transaction not recoverable"));
        }
        proof
            .verify(self.latest())
            .inspect_err(|_| self.poisoned = true)?;
        Ok(self.latest().state)
    }

    pub fn quiescent_recovery_inputs<'a>(
        &'a mut self,
        proof: &'a crate::package_workload::Quiescent,
        backup: &Path,
        services: &Path,
    ) -> io::Result<crate::package_recovery_inputs::RecoveryInputs<'a>> {
        crate::package_recovery_inputs::RecoveryInputs::open_quiescent(
            self, proof, backup, services,
        )
    }

    /// The future executor must independently verify installed files and services;
    /// an APK exit code or state hash alone is not proof of a successful installation.
    pub fn record_verified_success(&mut self, after_fingerprint: String) -> io::Result<()> {
        self.transition(State::Succeeded, Some(after_fingerprint))
    }

    /// Only the release finalizer calls this after checking its durable selection,
    /// native APK snapshot and actual service health under the native lock.
    pub(crate) fn finalize_activation(
        &mut self,
        admitted: &Record,
        state: State,
        after: String,
        proof: &crate::package_workload::Quiescent,
    ) -> io::Result<()> {
        let current = self.verified_latest()?;
        verify_activation_history(admitted, &current, state, &after)?;
        proof.verify(&current)?;
        if current.state != state {
            self.append(current.next(state, Some(after)).map_err(invalid)?)?;
        }
        proof
            .verify(self.latest())
            .inspect_err(|_| self.poisoned = true)
    }

    pub(crate) fn verify_activation_admission(&mut self, admitted: &Record) -> io::Result<()> {
        let current = self.verified_latest()?;
        if admitted.state != State::Applying || admitted.workload.is_none() || current != *admitted
        {
            return Err(invalid("release is outside original Applying history"));
        }
        crate::package_workload::Quiescent::observe(&current)?.verify(&current)
    }

    /// Restart reconciliation never reruns APK and never claims rollback occurred.
    /// Prepared had no mutation started; Applying is permanently blocked for review.
    pub fn reconcile_interruption(&mut self) -> io::Result<State> {
        if self.poisoned {
            return Err(invalid("journal requires reopen after I/O failure"));
        }
        if let Err(error) = self.reload() {
            self.poisoned = true;
            return Err(error);
        }
        let target = match self.latest().state {
            State::Prepared => Some(State::Cancelled),
            State::Applying => Some(State::RecoveryRequired),
            _ => None,
        };
        if let Some(state) = target {
            self.transition(state, None)?;
        }
        Ok(self.latest().state)
    }

    fn transition(&mut self, state: State, after: Option<String>) -> io::Result<()> {
        if self.poisoned {
            return Err(invalid("journal requires reopen after I/O failure"));
        }
        // Detect history changes before appending, even while holding the cooperative lock.
        if let Err(error) = self.reload() {
            self.poisoned = true;
            return Err(error);
        }
        // Until the persistent ownership/cleanup protocol supplies a verified
        // quiescence scope, owned Applying cannot be called recovered or done.
        // Reopening the journal or acquiring its lock is not proof of death.
        if self.latest().workload.is_some() {
            return Err(invalid("owned workload quiescence has not been verified"));
        }
        let next = self.latest().next(state, after).map_err(invalid)?;
        self.append(next)
    }

    fn reload(&mut self) -> io::Result<()> {
        let mut names = Vec::new();
        let mut has_file_link = false;
        let mut has_file_completion = false;
        // Kernel-provided descriptor path keeps enumeration anchored to the locked inode.
        for entry in fs::read_dir(format!("/proc/self/fd/{}", self.directory.as_raw_fd()))? {
            let name = entry?
                .file_name()
                .into_string()
                .map_err(|_| invalid("invalid journal entry"))?;
            if name == LINK_NAME && !has_file_link {
                has_file_link = true;
                continue;
            }
            if name == COMPLETE_NAME && !has_file_completion {
                has_file_completion = true;
                continue;
            }
            if names.len() >= usize::from(crate::package_transaction::MAX_RECORD_GENERATIONS)
                || !["001.json", "002.json", "003.json", "004.json", "005.json"]
                    .contains(&name.as_str())
            {
                return Err(invalid("unexpected or unfinished journal entry"));
            }
            names.push(name);
        }
        names.sort();
        if names.is_empty() {
            return Err(invalid("journal history missing"));
        }
        let mut previous: Option<Record> = None;
        let mut admission = None;
        for (index, name) in names.iter().enumerate() {
            if name != &format!("{:03}.json", index + 1) {
                return Err(invalid("journal history gap"));
            }
            let name = cstring(name.as_bytes())?;
            let file = file_from_fd(unsafe {
                libc::openat(
                    self.directory.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            })?;
            let metadata = file.metadata()?;
            if !metadata.is_file()
                || metadata.len() > MAX_RECORD_BYTES
                || metadata.nlink() != 1
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o077 != 0
            {
                return Err(invalid("unsafe journal record"));
            }
            let mut bytes = Vec::new();
            (&file).take(MAX_RECORD_BYTES + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 != metadata.len() {
                return Err(invalid("journal changed during read"));
            }
            let envelope: Envelope =
                serde_json::from_slice(&bytes).map_err(|_| invalid("corrupt journal"))?;
            if envelope.digest != envelope.record.digest() {
                return Err(invalid("journal checksum mismatch"));
            }
            envelope
                .record
                .validate(previous.as_ref())
                .map_err(invalid)?;
            if has_file_link
                && envelope.record.state == State::Applying
                && envelope.record.workload.is_some()
            {
                admission = Some(envelope.digest);
            }
            previous = Some(envelope.record);
        }
        if self
            .latest
            .as_ref()
            .is_some_and(|old| previous.as_ref() != Some(old))
        {
            return Err(invalid("journal changed outside locked writer"));
        }
        let link = if has_file_link {
            let record = previous
                .as_ref()
                .ok_or_else(|| invalid("missing file publication history"))?;
            Some(Link::read(
                &self.directory,
                &record.plan,
                admission.as_deref(),
            )?)
        } else {
            None
        };
        if self.latest.is_some() && self.file_link != link {
            return Err(invalid(
                "file publication link changed outside locked writer",
            ));
        }
        let completion = if has_file_completion {
            let record = previous
                .as_ref()
                .ok_or_else(|| invalid("file completion history missing"))?;
            let binding = link
                .as_ref()
                .ok_or_else(|| invalid("file completion link missing"))?;
            Some(Completion::read(
                &self.directory,
                record,
                binding.manifest_sha256(),
            )?)
        } else {
            None
        };
        if self.latest.is_some() && self.file_completion != completion {
            return Err(invalid("file completion changed outside locked writer"));
        }
        self.latest = previous;
        self.file_link = link;
        self.file_completion = completion;
        Ok(())
    }

    fn append(&mut self, record: Record) -> io::Result<()> {
        let outcome = self.persist(&record);
        match outcome {
            Ok(()) => {
                self.latest = Some(record);
                Ok(())
            }
            Err(error) => {
                self.poisoned = true;
                Err(error)
            }
        }
    }

    fn persist(&self, record: &Record) -> io::Result<()> {
        record.validate(self.latest.as_ref()).map_err(invalid)?;
        let bytes = serde_json::to_vec(&Envelope {
            record: record.clone(),
            digest: record.digest(),
        })?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(invalid("journal record too large"));
        }
        let destination = cstring(format!("{:03}.json", record.revision).as_bytes())?;
        self.persist_named(c".pending", &destination, &bytes)
    }

    fn persist_named(
        &self,
        temporary: &std::ffi::CStr,
        destination: &std::ffi::CStr,
        bytes: &[u8],
    ) -> io::Result<()> {
        let mut file = file_from_fd(unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                temporary.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        })?;
        file.write_all(bytes)?;
        file.sync_all()?;
        // Link publishes a complete generation without replacing an existing one.
        // A crash leaving .pending (including a second hard link) fails closed on open.
        if unsafe {
            libc::linkat(
                self.directory.as_raw_fd(),
                temporary.as_ptr(),
                self.directory.as_raw_fd(),
                destination.as_ptr(),
                0,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        self.directory.sync_all()?;
        if unsafe { libc::unlinkat(self.directory.as_raw_fd(), temporary.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.directory.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod workload_tests {
    use super::*;
    use crate::package_transaction::{
        BackupBinding, ChangeAction, PlannedChange, ServiceObservationBinding, WorkloadBinding,
    };
    #[test]
    fn owned_applying_survives_reopen_without_authorizing_recovery_or_success() {
        let root = std::env::temp_dir().join(format!(
            "elysium-owned-journal-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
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
        let mut store = Store::create(&root, plan.clone()).unwrap();
        let first_bytes = fs::read(root.join("001.json")).unwrap();
        let first_demand = store.remaining_demand().unwrap();
        assert_eq!(first_demand.additional_inodes, 6);
        let unit = first_demand.volume.allocation_unit;
        let maximum_record = crate::package_footprint::rounded(MAX_RECORD_BYTES, unit).unwrap();
        let metadata = crate::package_footprint::rounded(METADATA_BYTES, unit).unwrap();
        assert_eq!(
            first_demand.additional_bytes,
            4 * maximum_record + 8 * unit + 2 * metadata
        );
        assert_eq!(fs::read(root.join("001.json")).unwrap(), first_bytes);
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        // Synthetic bindings exercise the journal protocol; no baseline files or
        // actual cgroup are created, so they must never authorize reconstruction.
        let bound = store
            .latest()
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
        store.append(bound).unwrap();
        let second_demand = store.remaining_demand().unwrap();
        assert_eq!(second_demand.additional_inodes, 5);
        assert_eq!(
            second_demand.additional_bytes,
            3 * maximum_record + 8 * unit + 2 * metadata
        );
        assert_eq!(fs::read(root.join("001.json")).unwrap(), first_bytes);
        assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
        let owner = WorkloadBinding {
            schema_version: 1,
            plan_sha256: plan.digest(),
            run_id: "d".repeat(64),
            boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
            cgroup_device: 28,
            cgroup_inode: 42,
        };
        let before = store.latest().digest();
        assert!(
            store
                .record_applying_with_workload(&"e".repeat(64), owner.clone())
                .is_err()
        );
        assert_eq!(store.latest().digest(), before);
        store
            .record_applying_with_workload(&plan.before_fingerprint, owner.clone())
            .unwrap();
        let applying = store.latest().clone();
        for state in [State::Succeeded, State::RolledBack] {
            let after = if state == State::Succeeded {
                "f".repeat(64)
            } else {
                plan.before_fingerprint.clone()
            };
            let recovered = applying.next(State::RecoveryRequired, None).unwrap();
            let direct = applying.next(state, Some(after.clone())).unwrap();
            let restarted = recovered.next(state, Some(after.clone())).unwrap();
            assert_eq!(restarted.revision, 5);
            for current in [&applying, &recovered, &direct, &restarted] {
                verify_activation_history(&applying, current, state, &after).unwrap();
            }
            let other = if state == State::Succeeded {
                State::RolledBack
            } else {
                State::Succeeded
            };
            assert!(
                verify_activation_history(&applying, &direct, other, &plan.before_fingerprint)
                    .is_err()
            );
            assert!(
                direct
                    .next(other, Some(plan.before_fingerprint.clone()))
                    .is_err()
            );
            let mut forged = applying.clone();
            forged.workload.as_mut().unwrap().run_id = "e".repeat(64);
            assert!(verify_activation_history(&forged, &recovered, state, &after).is_err());
        }
        assert!(
            applying
                .next(State::RolledBack, Some("f".repeat(64)))
                .is_err()
        );
        assert_eq!(applying.revision, 3);
        assert!(store.remaining_demand().is_err());
        assert_eq!(store.latest(), &applying);
        drop(store);
        for _ in 0..2 {
            let mut reopened = Store::open(&root).unwrap();
            assert_eq!(reopened.latest(), &applying);
            assert!(
                reopened
                    .reconcile_interruption()
                    .unwrap_err()
                    .to_string()
                    .contains("quiescence")
            );
            assert!(reopened.record_verified_success("f".repeat(64)).is_err());
            assert!(reopened.record_applying(&plan.before_fingerprint).is_err());
            assert!(
                reopened
                    .record_applying_with_workload(&plan.before_fingerprint, owner.clone())
                    .is_err()
            );
            assert!(
                reopened
                    .recovery_inputs(&root.join("missing-backup"), &root.join("missing-services"))
                    .is_err()
            );
            assert_eq!(reopened.latest(), &applying);
            assert_eq!(fs::read_dir(&root).unwrap().count(), 3);
        }
        // Remove only this test-created journal's three known files, then its empty directory.
        for name in ["001.json", "002.json", "003.json"] {
            fs::remove_file(root.join(name)).unwrap();
        }
        fs::remove_dir(root).unwrap();
    }
}
