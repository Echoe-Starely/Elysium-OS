//! Bounded ordinary-file exchange with original-candidate source bindings.
//! Active directories require the trusted session and service adapter bridge.
use crate::{
    auth::{SecureRandom, SystemSecureRandom},
    package_backup_flags::{self, NOATIME},
    package_candidate_resources::open_directory,
    package_candidate_state::with_state_file,
    package_transaction::{ChangeAction, Plan, fingerprint},
    package_transaction_store::directory,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    ffi::CString,
    fs::{self, File, FileTimes},
    io::{self, Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    time::{Duration, UNIX_EPOCH},
};
#[path = "package_file_release.rs"]
mod release;
pub use release::FileRelease;
#[path = "package_joint_private_publication.rs"]
mod joint;
use joint::Inputs;
#[path = "package_active_accounting.rs"]
mod active;
#[path = "package_file_boot_identity.rs"]
mod boot_identity;

pub(crate) const LIMIT: usize = 8;
const DIRECTORY_ENTRIES: usize = 64;
pub(crate) const FILE_BYTES: usize = 64 * 1024;
const MANIFEST_BYTES: usize = 16 * 1024;
const SLOT_BYTES: usize = 4096;
const PREFIX: &str = ".elysium-payload-";
const MANIFEST: &str = "manifest.json";
const STATE: &str = "state.json";
const SPARE: &str = "state-next.json";

fn invalid(message: impl std::fmt::Display) -> io::Error {
    io::Error::other(message.to_string())
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
pub(crate) fn name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('.')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+._-".contains(&b))
}
fn text(value: &str) -> io::Result<CString> {
    CString::new(value).map_err(invalid)
}
fn from_fd(fd: i32) -> io::Result<File> {
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}
fn file_flags(file: &File) -> io::Result<u32> {
    let meta = file.metadata()?;
    if meta.uid() != 0
        || meta.gid() != 0
        || meta.nlink() != 1
        || !meta.is_file()
        || !matches!(meta.mode() & 0o7777, 0o600 | 0o644 | 0o700 | 0o755)
        || !crate::package_backup_attributes::read(file)
            .map_err(invalid)?
            .is_empty()
    {
        return Err(invalid("unsupported publication file attributes"));
    }
    let flags = package_backup_flags::read(file).map_err(invalid)?;
    if flags & !NOATIME != 0 {
        return Err(invalid("unsupported publication file flags"));
    }
    Ok(flags)
}

fn no_flags(flags: &u32) -> bool {
    *flags == 0
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct Identity {
    device: u64,
    inode: u64,
}
impl Identity {
    fn of(file: &File) -> io::Result<Self> {
        let meta = file.metadata()?;
        Ok(Self {
            device: meta.dev(),
            inode: meta.ino(),
        })
    }
}

struct Root {
    path: PathBuf,
    file: File,
    identity: Identity,
    mode: u32,
    flags: u32,
    active: bool,
    allowed_flags: u32,
}
impl Root {
    fn open(path: &Path) -> io::Result<Self> {
        Self::open_mode(path, 0o700, false, 0)
    }
    fn open_boot_journal(path: &Path) -> io::Result<Self> {
        Self::open_mode(path, 0o700, false, NOATIME)
    }
    fn open_active(path: &Path) -> io::Result<Self> {
        Self::open_mode(path, 0o755, true, NOATIME)
    }
    fn open_accounting(path: &Path) -> io::Result<Self> {
        let mode = open_directory(path)?.metadata()?.mode() & 0o7777;
        if !matches!(mode, 0o700 | 0o755) {
            return Err(invalid("unsupported active APK directory mode"));
        }
        Self::open_mode(path, mode, true, NOATIME)
    }
    fn open_mode(path: &Path, mode: u32, active: bool, allowed_flags: u32) -> io::Result<Self> {
        if unsafe { libc::getuid() } != 0
            || unsafe { libc::geteuid() } != 0
            || unsafe { libc::getegid() } != 0
        {
            return Err(invalid("root-owned private publication process required"));
        }
        let file = if !active {
            directory(path, false)?
        } else {
            let file = open_directory(path)?;
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err(io::Error::last_os_error());
            }
            file
        };
        let identity = Identity::of(&file)?;
        let flags = package_backup_flags::read(&file).map_err(invalid)?;
        let root = Self {
            path: path.into(),
            file,
            identity,
            mode,
            flags,
            active,
            allowed_flags,
        };
        root.validate()?;
        Ok(root)
    }
    fn validate(&self) -> io::Result<()> {
        let named = open_directory(&self.path)?;
        let meta = named.metadata()?;
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatfs(named.as_raw_fd(), &mut stat) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if Identity::of(&named)? != self.identity
            || Identity::of(&self.file)? != self.identity
            || meta.uid() != 0
            || meta.gid() != 0
            || meta.mode() & 0o7777 != self.mode
            || stat.f_type as u64 != 0xef53
            || !crate::package_backup_attributes::read(&named)
                .map_err(invalid)?
                .is_empty()
            || package_backup_flags::read(&named).map_err(invalid)? != self.flags
            || self.flags & !self.allowed_flags != 0
        {
            return Err(invalid(format!(
                "publication root identity or filesystem changed: {}",
                self.path.display()
            )));
        }
        Ok(())
    }
    fn names(&self) -> io::Result<BTreeSet<String>> {
        let mut names = BTreeSet::new();
        for entry in fs::read_dir(format!("/proc/self/fd/{}", self.file.as_raw_fd()))? {
            if names.len() == self.entry_limit() {
                return Err(invalid("publication directory entry limit exceeded"));
            }
            let name = entry?
                .file_name()
                .into_string()
                .map_err(|_| invalid("invalid publication member"))?;
            if name.len() > 255 || !names.insert(name) {
                return Err(invalid("invalid publication directory member"));
            }
        }
        Ok(names)
    }
    fn entry_limit(&self) -> usize {
        if self.active { 1024 } else { DIRECTORY_ENTRIES }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Image {
    identity: Identity,
    mode: u32,
    modified: u64,
    nanos: u32,
    bytes: u64,
    sha256: String,
    #[serde(default, skip_serializing_if = "no_flags")]
    flags: u32,
}
impl Image {
    fn read(root: &File, name: &str, limit: usize) -> io::Result<(Self, Vec<u8>)> {
        with_state_file(root, name, limit, |file, length| {
            let flags = file_flags(file)?;
            let meta = file.metadata()?;
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(length as usize + 1)
                .map_err(|_| io::Error::from_raw_os_error(libc::ENOMEM))?;
            file.take(length + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 != length {
                return Err(invalid("publication source changed"));
            }
            Ok((
                Self {
                    identity: Identity {
                        device: meta.dev(),
                        inode: meta.ino(),
                    },
                    mode: meta.mode() & 0o7777,
                    modified: u64::try_from(meta.mtime()).map_err(invalid)?,
                    nanos: u32::try_from(meta.mtime_nsec()).map_err(invalid)?,
                    bytes: length,
                    sha256: digest(&bytes),
                    flags,
                },
                bytes,
            ))
        })
    }
    fn same_content(&self, other: &Self) -> bool {
        self.mode == other.mode
            && self.modified == other.modified
            && self.nanos == other.nanos
            && self.bytes == other.bytes
            && self.sha256 == other.sha256
            && self.flags == other.flags
    }
    fn validate(&self, device: u64, limit: usize) -> io::Result<()> {
        if self.identity.device != device
            || self.identity.inode == 0
            || self.bytes > limit as u64
            || !fingerprint(&self.sha256)
            || self.nanos >= 1_000_000_000
            || !matches!(self.mode, 0o600 | 0o644 | 0o700 | 0o755)
            || self.flags & !NOATIME != 0
        {
            return Err(invalid("invalid publication image"));
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Member {
    name: String,
    before: Image,
    after: Image,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version: u8,
    plan_sha256: String,
    target: Identity,
    nonce: String,
    state_files: [Identity; 2],
    members: Vec<Member>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    release: Option<ReleaseBinding>,
    #[serde(default, skip_serializing_if = "ordinary_only")]
    joint_accounting: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active_parent: Option<ActiveParent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active_accounting: Option<active::Accounting>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot_volumes: Option<boot_identity::Volumes>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ActiveParent {
    path: String,
    flags: u32,
}

fn ordinary_only(joint: &bool) -> bool {
    !joint
}

/// Comparison data retained with the file journal, never an execution grant.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleaseBinding {
    pub admitted_record_sha256: String,
    pub artifact_sha256: String,
    pub installed_database_sha256: String,
    pub candidate_database_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accounting: Option<AccountingBinding>,
}

/// Content digests of APK's original and candidate records in their private scope.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountingBinding {
    pub original_state_sha256: String,
    pub candidate_state_sha256: String,
    pub original_list_sha256: String,
    pub candidate_list_sha256: String,
}
impl AccountingBinding {
    fn valid(&self) -> bool {
        [
            &self.original_state_sha256,
            &self.candidate_state_sha256,
            &self.original_list_sha256,
            &self.candidate_list_sha256,
        ]
        .into_iter()
        .all(|value| fingerprint(value))
    }
}
impl ReleaseBinding {
    fn valid(&self) -> bool {
        [
            &self.admitted_record_sha256,
            &self.artifact_sha256,
            &self.installed_database_sha256,
            &self.candidate_database_sha256,
        ]
        .into_iter()
        .all(|value| fingerprint(value))
            && self
                .accounting
                .as_ref()
                .is_none_or(AccountingBinding::valid)
    }
}
impl Manifest {
    fn file_limit(&self, name: &str) -> usize {
        joint::file_limit(self.joint_accounting, name)
    }

    fn validate(&self, plan: &str, target: Identity) -> io::Result<()> {
        if self.schema_version != 1
            || self.plan_sha256 != plan
            || !fingerprint(&self.nonce)
            || self.target != target
            || self.members.is_empty()
            || self.members.len() > joint::member_limit(self.joint_accounting)
            || self.active_parent.as_ref().is_some_and(|parent| {
                (self.joint_accounting != self.active_accounting.is_some())
                    || self.release.is_none()
                    || !release::active_parent(&parent.path)
                    || parent.flags & !NOATIME != 0
            })
            || self.state_files[0] == self.state_files[1]
            || (self.boot_volumes.is_some() && self.active_accounting.is_none())
            || self
                .release
                .as_ref()
                .is_some_and(|release| !release.valid())
        {
            return Err(invalid("invalid publication manifest"));
        }
        let mut names = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for member in &self.members {
            if !name(&member.name) || !names.insert(&member.name) {
                return Err(invalid("invalid publication scope"));
            }
            for image in [&member.before, &member.after] {
                image.validate(target.device, self.file_limit(&member.name))?;
                if !ids.insert(image.identity) {
                    return Err(invalid("aliased publication image"));
                }
            }
        }
        if self.joint_accounting {
            joint::verify_accounting_members(&self.members, self.release.as_ref())?;
        }
        if let Some(accounting) = &self.active_accounting {
            if self.active_parent.is_none() || !self.joint_accounting {
                return Err(invalid(
                    "active APK publication requires the payload window",
                ));
            }
            accounting.validate(target)?;
        }
        Ok(())
    }
    fn temporary(&self, index: usize) -> String {
        format!("{PREFIX}{}-{index}", self.nonce)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Phase {
    Prepared,
    Switching,
    Applied,
    Restoring,
    Restored,
    Committed,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct State {
    schema_version: u8,
    manifest_sha256: String,
    generation: u8,
    phase: Phase,
}
impl State {
    fn encode(&self) -> io::Result<Vec<u8>> {
        let json = serde_json::to_vec(self).map_err(invalid)?;
        if json.len() > SLOT_BYTES - 48 {
            return Err(invalid("publication state too large"));
        }
        let mut bytes = vec![0; SLOT_BYTES];
        bytes[..8].copy_from_slice(b"ELYFP001");
        bytes[8..16].copy_from_slice(&(json.len() as u64).to_le_bytes());
        bytes[16..48].copy_from_slice(&Sha256::digest(&json));
        bytes[48..48 + json.len()].copy_from_slice(&json);
        Ok(bytes)
    }
    fn decode(bytes: &[u8], expected: &str) -> io::Result<Self> {
        if bytes.len() != SLOT_BYTES || &bytes[..8] != b"ELYFP001" {
            return Err(invalid("invalid publication state"));
        }
        let len = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        if len as u128 > (SLOT_BYTES - 48) as u128 {
            return Err(invalid("invalid publication state size"));
        }
        let len = len as usize;
        let json = &bytes[48..48 + len];
        if bytes[16..48] != Sha256::digest(json)[..] || bytes[48 + len..].iter().any(|b| *b != 0) {
            return Err(invalid("damaged publication state"));
        }
        let state: Self = serde_json::from_slice(json).map_err(invalid)?;
        let valid = match state.phase {
            Phase::Prepared => state.generation == 0,
            Phase::Switching => state.generation == 1,
            Phase::Applied => state.generation == 2,
            Phase::Committed => state.generation == 3,
            Phase::Restoring => (1..=3).contains(&state.generation),
            Phase::Restored => (2..=4).contains(&state.generation),
        };
        if state.schema_version != 1 || state.manifest_sha256 != expected || !valid {
            return Err(invalid("publication state binding differs"));
        }
        Ok(state)
    }
}

/// A private file-window report, never package success or execution authority.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub schema_version: u8,
    pub scope: &'static str,
    pub plan_id: String,
    pub manifest_sha256: String,
    pub phase: Phase,
    pub files: usize,
    pub read_only: bool,
    pub can_execute: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release: Option<ReleaseBinding>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Finalized {
    pub record: crate::package_transaction::Record,
    pub publication: Report,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rollback_cause: Option<String>,
}

/// A file window retains original inodes until confirmation or restoration.
pub struct Publication {
    target: Root,
    extra_targets: Vec<Root>,
    journal: Root,
    manifest: Manifest,
    hash: String,
    state: State,
    fresh: bool,
    live_applied: bool,
}

pub(crate) fn plan_digest(plan: &Plan) -> io::Result<String> {
    plan.validate().map_err(invalid)?;
    if crate::package_preflight::protected(&plan.package)
        || plan.action != crate::package_preflight::Action::Upgrade
        || plan.changes.len() != 1
        || plan.changes[0].package != plan.package
        || plan.changes[0].action != ChangeAction::Upgrade
    {
        return Err(invalid("publication requires one non-core upgrade"));
    }
    Ok(plan.digest())
}

fn create(
    root: &Root,
    name: &str,
    bytes: &[u8],
    mode: u32,
    modified: Option<(u64, u32)>,
    flags: u32,
) -> io::Result<File> {
    let name = text(name)?;
    let mut file = from_fd(unsafe {
        libc::openat(
            root.file.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    })?;
    if !bytes.is_empty() {
        let code = unsafe { libc::posix_fallocate(file.as_raw_fd(), 0, bytes.len() as i64) };
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code));
        }
    }
    file.write_all(bytes)?;
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    if let Some((seconds, nanos)) = modified {
        file.set_times(
            FileTimes::new().set_modified(
                UNIX_EPOCH
                    .checked_add(Duration::new(seconds, nanos))
                    .ok_or_else(|| invalid("unsupported publication time"))?,
            ),
        )?;
    }
    if file_flags(&file)? != flags {
        package_backup_flags::apply(&file, flags).map_err(invalid)?;
    }
    file.sync_all()?;
    if file_flags(&file)? != flags {
        return Err(invalid("publication staging file flags differ"));
    }
    Ok(file)
}

fn exchange(root: &Root, left: &str, right: &str) -> io::Result<()> {
    let left = text(left)?;
    let right = text(right)?;
    if unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            root.file.as_raw_fd(),
            left.as_ptr(),
            root.file.as_raw_fd(),
            right.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    root.file.sync_all()
}

fn room(target: &Root, journal: &Root, sizes: &[usize], extra: &[Root]) -> io::Result<()> {
    let mut target_volume =
        crate::package_transaction_budget::observe(&target.file).map_err(invalid)?;
    let journal_volume =
        crate::package_transaction_budget::observe(&journal.file).map_err(invalid)?;
    for root in extra {
        let observed = crate::package_transaction_budget::observe(&root.file).map_err(invalid)?;
        if observed.device != target_volume.device
            || observed.allocation_unit != target_volume.allocation_unit
        {
            return Err(invalid("active joint files require the same filesystem"));
        }
        target_volume.available_bytes = target_volume.available_bytes.min(observed.available_bytes);
        target_volume.available_inodes = target_volume
            .available_inodes
            .min(observed.available_inodes);
    }
    let rounded = |n: u64, unit: u64| crate::package_footprint::rounded(n, unit).map_err(invalid);
    let mut target_bytes = 4 * target_volume.allocation_unit * (extra.len() as u64 + 1);
    for size in sizes {
        target_bytes += rounded(*size as u64, target_volume.allocation_unit)?;
    }
    let journal_bytes = rounded(
        (MANIFEST_BYTES + 2 * SLOT_BYTES) as u64,
        journal_volume.allocation_unit,
    )? + 4 * journal_volume.allocation_unit;
    if target_volume.device == journal_volume.device {
        if target_volume.allocation_unit != journal_volume.allocation_unit {
            return Err(invalid("publication filesystem observations differ"));
        }
        target_volume.available_bytes = target_volume
            .available_bytes
            .min(journal_volume.available_bytes);
        target_volume.available_inodes = target_volume
            .available_inodes
            .min(journal_volume.available_inodes);
    }
    for (volume, bytes, inodes) in if target_volume.device == journal_volume.device {
        vec![(
            target_volume,
            target_bytes + journal_bytes,
            sizes.len() as u64 + 3,
        )]
    } else {
        vec![
            (target_volume, target_bytes, sizes.len() as u64),
            (journal_volume, journal_bytes, 3),
        ]
    } {
        if volume.available_bytes < bytes + crate::package_artifacts::FREE_FLOOR
            || volume.available_inodes < inodes + 128
        {
            return Err(invalid("insufficient publication storage"));
        }
    }
    Ok(())
}

impl Publication {
    /// Replacements only, at most eight existing direct-child regular files.
    /// Preparation may leave owned staging on I/O failure; never discard it blindly.
    pub fn prepare(
        target: &Path,
        candidate: &Path,
        journal: &Path,
        plan: &Plan,
        names: Vec<String>,
    ) -> io::Result<Self> {
        Self::prepare_bound(target, candidate, journal, plan, names, Inputs::Unbound)
    }

    fn prepare_bound(
        target: &Path,
        candidate: &Path,
        journal: &Path,
        plan: &Plan,
        mut names: Vec<String>,
        inputs: Inputs<'_>,
    ) -> io::Result<Self> {
        let plan_sha256 = plan_digest(plan)?;
        let joint_accounting = inputs.joint();
        if names.is_empty()
            || names.len() > joint::member_limit(joint_accounting)
            || names.iter().any(|value| !name(value))
        {
            return Err(invalid("unsupported publication scope"));
        }
        names.sort();
        if names.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(invalid("duplicate publication member"));
        }
        let paths = [target, candidate, journal];
        for (i, path) in paths.iter().enumerate() {
            if paths[..i]
                .iter()
                .any(|other| path.starts_with(other) || other.starts_with(path))
            {
                return Err(invalid("overlapping publication roots"));
            }
        }
        let active_parent = inputs.active_parent()?;
        let target = if active_parent.is_some() {
            Root::open_active(target)?
        } else {
            Root::open(target)?
        };
        let candidate = Root::open(candidate)?;
        let journal = if inputs.boot_recovery() {
            Root::open_boot_journal(journal)?
        } else {
            Root::open(journal)?
        };
        if let Some(release) = inputs.release() {
            release.validate(&candidate, plan)?;
        }
        let (active_accounting, extra_targets) = inputs.active_accounting()?;
        if let Some(accounting) = &active_accounting {
            accounting.validate(target.identity)?;
        }
        let boot_volumes = inputs
            .boot_recovery()
            .then(|| boot_identity::Volumes::capture(&target, &journal))
            .transpose()?;
        active::fresh(
            &target,
            &candidate,
            &journal,
            &extra_targets,
            active_accounting.as_ref(),
            &names,
        )?;
        let mut captured = vec![];
        for name in &names {
            let limit = joint::file_limit(joint_accounting, name);
            let (destination, leaf) =
                active::destination(name, &target, &extra_targets, active_accounting.as_ref());
            with_state_file(&destination.file, &leaf, limit, |file, _| {
                file_flags(file)?;
                file.sync_all()
            })?;
            let (before, _) = Image::read(&destination.file, &leaf, limit)?;
            before.validate(target.identity.device, limit)?;
            let path = inputs.path(name)?;
            let (after, body) = Image::read(&candidate.file, path, limit)?;
            after.validate(candidate.identity.device, limit)?;
            inputs.check(name, &before, &after)?;
            captured.push((before, after, body));
        }
        room(
            &target,
            &journal,
            &captured
                .iter()
                .map(|(_, _, body)| body.len())
                .collect::<Vec<_>>(),
            &extra_targets,
        )?;
        let mut random = [0; 32];
        SystemSecureRandom.fill(&mut random)?;
        let nonce = random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let mut manifest = Manifest {
            schema_version: 1,
            plan_sha256,
            target: target.identity,
            nonce,
            state_files: [journal.identity; 2],
            members: vec![],
            release: inputs.release().map(FileRelease::binding),
            joint_accounting,
            active_parent: active_parent.map(|path| ActiveParent {
                path,
                flags: target.flags,
            }),
            active_accounting,
            boot_volumes,
        };
        for (index, (name, (before, source, body))) in names.into_iter().zip(&captured).enumerate()
        {
            for root in std::iter::once(&target).chain(&extra_targets) {
                root.validate()?;
            }
            candidate.validate()?;
            journal.validate()?;
            let limit = manifest.file_limit(&name);
            let path = inputs.path(&name)?;
            let (destination, leaf) = active::destination(
                &name,
                &target,
                &extra_targets,
                manifest.active_accounting.as_ref(),
            );
            if Image::read(&destination.file, &leaf, limit)?.0 != *before
                || Image::read(&candidate.file, path, limit)?.0 != *source
            {
                return Err(invalid("publication input changed"));
            }
            create(
                destination,
                &manifest.temporary(index),
                body,
                source.mode,
                Some((source.modified, source.nanos)),
                source.flags,
            )?;
            let after = Image::read(&destination.file, &manifest.temporary(index), limit)?.0;
            if !after.same_content(source) {
                return Err(invalid("publication staging differs"));
            }
            manifest.members.push(Member {
                name,
                before: before.clone(),
                after,
            });
        }
        for root in std::iter::once(&target).chain(&extra_targets) {
            root.file.sync_all()?;
        }
        let first = create(&journal, STATE, &vec![0; SLOT_BYTES], 0o600, None, 0)?;
        let second = create(&journal, SPARE, &vec![0; SLOT_BYTES], 0o600, None, 0)?;
        manifest.state_files = [Identity::of(&first)?, Identity::of(&second)?];
        manifest.validate(&manifest.plan_sha256, target.identity)?;
        let bytes = serde_json::to_vec(&manifest).map_err(invalid)?;
        if bytes.len() > MANIFEST_BYTES {
            return Err(invalid("publication manifest too large"));
        }
        let hash = digest(&bytes);
        create(&journal, MANIFEST, &bytes, 0o600, None, 0)?;
        let state = State {
            schema_version: 1,
            manifest_sha256: hash.clone(),
            generation: 0,
            phase: Phase::Prepared,
        };
        for mut slot in [first, second] {
            slot.seek(SeekFrom::Start(0))?;
            slot.write_all(&state.encode()?)?;
            slot.sync_all()?;
        }
        journal.file.sync_all()?;
        let publication = Self {
            target,
            extra_targets,
            journal,
            manifest,
            hash,
            state,
            fresh: true,
            live_applied: false,
        };
        publication.verify(false, false)?;
        Ok(publication)
    }

    /// Recovery takes an independently retained manifest binding. Reopening is
    /// not permission to resume publication or confirm an unobserved application.
    pub fn open(target: &Path, journal: &Path, plan: &Plan, expected: &str) -> io::Result<Self> {
        Self::open_selected(target, journal, plan, expected, None, false, false)
    }
    pub(crate) fn open_active(journal: &Path, plan: &Plan, expected: &str) -> io::Result<Self> {
        Self::open_active_selected(journal, plan, expected, false)
    }

    pub(crate) fn open_active_after_reboot(
        journal: &Path,
        plan: &Plan,
        expected: &str,
    ) -> io::Result<Self> {
        Self::open_active_selected(journal, plan, expected, true)
    }

    fn open_active_selected(
        journal: &Path,
        plan: &Plan,
        expected: &str,
        after_reboot: bool,
    ) -> io::Result<Self> {
        let (_, bytes) = Image::read(&open_directory(journal)?, MANIFEST, MANIFEST_BYTES)?;
        if !fingerprint(expected) || digest(&bytes) != expected {
            return Err(invalid("active publication manifest hash differs"));
        }
        let observed: Manifest = serde_json::from_slice(&bytes).map_err(invalid)?;
        let parent = if observed.active_accounting.is_some() {
            let parent = observed
                .active_parent
                .as_ref()
                .ok_or_else(|| invalid("active payload parent missing"))?;
            if !crate::package_candidate_script_policy::allows_ordinary_parent(
                &plan.package,
                &parent.path,
            ) {
                return Err(invalid("active parent differs from original package"));
            }
            parent.path.clone()
        } else {
            release::parent(&FileRelease::select(plan)?)?
        };
        Self::open_selected(
            &Path::new("/").join(&parent),
            journal,
            plan,
            expected,
            Some(&parent),
            after_reboot,
            observed.boot_volumes.is_some(),
        )
    }
    fn open_selected(
        target: &Path,
        journal: &Path,
        plan: &Plan,
        expected: &str,
        active_parent: Option<&str>,
        after_reboot: bool,
        boot_journal: bool,
    ) -> io::Result<Self> {
        let original_plan = plan;
        let plan = plan_digest(plan)?;
        if !fingerprint(expected) {
            return Err(invalid("invalid publication binding"));
        }
        if target.starts_with(journal) || journal.starts_with(target) {
            return Err(invalid("overlapping publication roots"));
        }
        let target = if active_parent.is_some() {
            Root::open_active(target)?
        } else {
            Root::open(target)?
        };
        let journal = if boot_journal {
            Root::open_boot_journal(journal)?
        } else {
            Root::open(journal)?
        };
        let (image, bytes) = Image::read(&journal.file, MANIFEST, MANIFEST_BYTES)?;
        if image.mode != 0o600 || image.flags != 0 || digest(&bytes) != expected {
            return Err(invalid("publication manifest hash differs"));
        }
        let mut manifest: Manifest = serde_json::from_slice(&bytes).map_err(invalid)?;
        if manifest.active_parent.as_ref().map(|p| p.path.as_str()) != active_parent
            || manifest.boot_volumes.is_some() != boot_journal
            || manifest
                .active_parent
                .as_ref()
                .is_some_and(|p| p.flags != target.flags)
        {
            return Err(invalid("publication target profile differs"));
        }
        if after_reboot {
            manifest.rebind_boot_devices(&plan, &target, &journal)?;
        } else if let Some(volumes) = &manifest.boot_volumes {
            volumes.verify(&target, &journal)?;
        }
        manifest.validate(&plan, target.identity)?;
        let extra_targets = match &manifest.active_accounting {
            Some(accounting) => accounting.open(
                &active::installed_root(
                    &target.path,
                    active_parent.ok_or_else(|| invalid("active parent missing"))?,
                )?,
                target.identity,
            )?,
            None => vec![],
        };
        let roots: Vec<_> = std::iter::once(&target).chain(&extra_targets).collect();
        if roots.iter().any(|r| {
            r.identity == journal.identity
                || r.path.starts_with(&journal.path)
                || journal.path.starts_with(&r.path)
        }) {
            return Err(invalid("overlapping active journal directory"));
        }
        let (_, bytes) = Image::read(&journal.file, STATE, SLOT_BYTES)?;
        let state = State::decode(&bytes, expected)?;
        let publication = Self {
            target,
            extra_targets,
            journal,
            manifest,
            hash: expected.into(),
            state,
            fresh: false,
            live_applied: false,
        };
        publication.validate()?;
        publication.verify_active_recovery_scope(original_plan)?;
        Ok(publication)
    }

    pub fn manifest_sha256(&self) -> &str {
        &self.hash
    }
    pub(crate) fn supports_boot_recovery(&self) -> bool {
        self.manifest.boot_volumes.is_some()
    }
    pub fn report(&self) -> io::Result<Report> {
        self.validate()?;
        Ok(Report {
            schema_version: 1,
            scope: if self.manifest.active_accounting.is_some() {
                "activePayloadAndApkPublication"
            } else if self.manifest.active_parent.is_some() {
                "activeOrdinaryFilePublication"
            } else if self.manifest.joint_accounting {
                "privatePayloadAndApkPublication"
            } else {
                "privateOrdinaryFilePublication"
            },
            plan_id: format!("tx-{}", self.manifest.plan_sha256),
            manifest_sha256: self.hash.clone(),
            phase: self.state.phase,
            files: self.manifest.members.len(),
            read_only: true,
            can_execute: false,
            release: self.manifest.release.clone(),
        })
    }
    fn validate(&self) -> io::Result<()> {
        self.target.validate()?;
        if let Some(accounting) = &self.manifest.active_accounting {
            accounting.verify(&self.extra_targets)?;
        }
        self.journal.validate()?;
        if self.journal.names()?
            != [MANIFEST.into(), STATE.into(), SPARE.into()]
                .into_iter()
                .collect()
        {
            return Err(invalid("unexpected publication journal member"));
        }
        let (image, bytes) = Image::read(&self.journal.file, MANIFEST, MANIFEST_BYTES)?;
        if image.mode != 0o600 || image.flags != 0 || digest(&bytes) != self.hash {
            return Err(invalid("publication manifest changed"));
        }
        let mut ids = vec![];
        for name in [STATE, SPARE] {
            let (image, bytes) = Image::read(&self.journal.file, name, SLOT_BYTES)?;
            if image.mode != 0o600 || image.flags != 0 || image.bytes != SLOT_BYTES as u64 {
                return Err(invalid("publication state file changed"));
            }
            if name == STATE && State::decode(&bytes, &self.hash)? != self.state {
                return Err(invalid("publication state changed"));
            }
            ids.push(image.identity);
        }
        ids.sort();
        let mut expected = self.manifest.state_files;
        expected.sort();
        if ids != expected {
            return Err(invalid("publication state identity changed"));
        }
        for root in std::iter::once(&self.target).chain(&self.extra_targets) {
            let owned = (0..self.manifest.members.len())
                .filter(|n| self.location(*n).0.identity == root.identity)
                .map(|n| self.manifest.temporary(n))
                .collect::<BTreeSet<_>>();
            if root
                .names()?
                .iter()
                .any(|n| n.starts_with(PREFIX) && !owned.contains(n))
            {
                return Err(invalid("foreign publication staging"));
            }
        }
        Ok(())
    }
    fn advance(&mut self, phase: Phase) -> io::Result<()> {
        self.validate()?;
        if !matches!(
            (self.state.phase, phase),
            (Phase::Prepared, Phase::Switching | Phase::Restoring)
                | (Phase::Switching, Phase::Applied | Phase::Restoring)
                | (Phase::Applied, Phase::Committed | Phase::Restoring)
                | (Phase::Restoring, Phase::Restored)
        ) {
            return Err(invalid("invalid publication transition"));
        }
        let next = State {
            schema_version: 1,
            manifest_sha256: self.hash.clone(),
            generation: self.state.generation + 1,
            phase,
        };
        let spare = text(SPARE)?;
        let mut file = from_fd(unsafe {
            libc::openat(
                self.journal.file.as_raw_fd(),
                spare.as_ptr(),
                libc::O_RDWR | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        })?;
        if !self.manifest.state_files.contains(&Identity::of(&file)?) {
            return Err(invalid("publication spare replaced"));
        }
        file.write_all(&next.encode()?)?;
        file.sync_all()?;
        self.validate()?;
        exchange(&self.journal, STATE, SPARE)?;
        self.state = next;
        self.validate()
    }
    fn orientation(&self, index: usize, missing: bool) -> io::Result<bool> {
        let member = &self.manifest.members[index];
        let limit = self.manifest.file_limit(&member.name);
        let (root, leaf) = self.location(index);
        let target = Image::read(&root.file, &leaf, limit)?.0;
        let temporary = match Image::read(&root.file, &self.manifest.temporary(index), limit) {
            Ok((image, _)) => Some(image),
            Err(error) if missing && error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        if target == member.before
            && (temporary.as_ref() == Some(&member.after) || (missing && temporary.is_none()))
        {
            return Ok(false);
        }
        if target == member.after
            && (temporary.as_ref() == Some(&member.before) || (missing && temporary.is_none()))
        {
            return Ok(true);
        }
        Err(invalid("publication files changed outside this operation"))
    }
    fn verify(&self, after: bool, missing: bool) -> io::Result<()> {
        self.validate()?;
        for index in 0..self.manifest.members.len() {
            if self.orientation(index, missing)? != after {
                return Err(invalid("publication selection differs"));
            }
        }
        Ok(())
    }
    fn swap_member(&self, index: usize, after: bool) -> io::Result<()> {
        self.validate()?;
        if self.orientation(index, false)? != after {
            exchange(
                self.location(index).0,
                &self.location(index).1,
                &self.manifest.temporary(index),
            )?;
        }
        if self.orientation(index, false)? != after {
            return Err(invalid("publication exchange verification failed"));
        }
        Ok(())
    }
    pub fn apply(&mut self) -> io::Result<()> {
        if !self.fresh || self.state.phase != Phase::Prepared {
            return Err(invalid("fresh publication required"));
        }
        self.fresh = false;
        self.verify(false, false)?;
        self.advance(Phase::Switching)?;
        for index in 0..self.manifest.members.len() {
            self.swap_member(index, true)?;
        }
        self.verify(true, false)?;
        self.advance(Phase::Applied)?;
        self.live_applied = true;
        Ok(())
    }
    fn cleanup(&self, after: bool) -> io::Result<()> {
        self.verify(after, true)?;
        // A reopened terminal slot may be visible after its directory sync failed.
        // Make the selected slot durable before removing any recovery image.
        self.journal.file.sync_all()?;
        for index in 0..self.manifest.members.len() {
            self.validate()?;
            if self.orientation(index, true)? != after {
                return Err(invalid("publication selection changed during cleanup"));
            }
            let name = text(&self.manifest.temporary(index))?;
            let root = self.location(index).0;
            if unsafe { libc::unlinkat(root.file.as_raw_fd(), name.as_ptr(), 0) } != 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::NotFound {
                    return Err(error);
                }
            }
            root.file.sync_all()?;
        }
        self.verify(after, true)
    }
    pub fn restore(&mut self) -> io::Result<()> {
        self.validate()?;
        self.fresh = false;
        if self.state.phase == Phase::Committed {
            return Err(invalid("committed publication cannot restore"));
        }
        if self.state.phase == Phase::Restored {
            return self.cleanup(false);
        }
        for index in 0..self.manifest.members.len() {
            self.orientation(index, false)?;
        }
        if self.state.phase != Phase::Restoring {
            self.advance(Phase::Restoring)?;
        }
        for index in 0..self.manifest.members.len() {
            self.swap_member(index, false)?;
        }
        self.verify(false, false)?;
        self.advance(Phase::Restored)?;
        self.cleanup(false)
    }
    /// File-window confirmation only. No package journal or service health is
    /// inferred; an original coordinator bridge is required before live adoption.
    pub fn confirm(&mut self) -> io::Result<()> {
        self.validate()?;
        if self.state.phase == Phase::Committed {
            return self.cleanup(true);
        }
        if !self.live_applied || self.state.phase != Phase::Applied {
            return Err(invalid("original applied handle required"));
        }
        self.verify(true, false)?;
        self.advance(Phase::Committed)?;
        self.live_applied = false;
        self.cleanup(true)
    }
}

#[cfg(test)]
#[path = "package_file_publication_tests.rs"]
mod tests;
