//! Immutable private persistence of an observation, not service replay state.
use super::{MAX_BYTES, Snapshot, Unique};
use crate::{package_transaction::fingerprint, package_transaction_store::directory};
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::Path,
};

const MAX_FILE: u64 = MAX_BYTES as u64 + 512;
const NAME: &str = "service-state.json";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StoredObservation<'a> {
    // Keep the canonical key order used by the existing JSON object.
    plan_sha256: &'a str,
    registry: &'a Map<String, Value>,
    schema_version: u8,
}
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Binding {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub file_sha256: String,
    pub bytes: u64,
    pub can_execute: bool,
}
pub struct Stored {
    directory: File,
    snapshot: Option<Snapshot>,
    binding: Binding,
}
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn persistent(dir: &File) -> Result<()> {
    let meta = dir.metadata().map_err(|_| "serviceStoreIo")?;
    if meta.mode() & 0o7777 != 0o700 {
        return Err("unsafeServiceStore");
    }
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(dir.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err("serviceStoreIo");
    }
    if i128::from(unsafe { stat.assume_init() }.f_type) == i128::from(libc::TMPFS_MAGIC) {
        return Err("volatileServiceStore");
    }
    Ok(())
}
fn entries(dir: &File, published: bool) -> Result<()> {
    let names =
        fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())).map_err(|_| "serviceStoreIo")?;
    let mut count = 0;
    for entry in names {
        let entry = entry.map_err(|_| "serviceStoreIo")?;
        if !published || entry.file_name() != NAME {
            return Err("unexpectedServiceStoreEntry");
        }
        count += 1;
        if count > 1 {
            return Err("unexpectedServiceStoreEntry");
        }
    }
    if published && count != 1 {
        return Err("missingServiceState");
    }
    Ok(())
}
fn read<T>(
    dir: &File,
    consume: impl FnOnce(&mut io::Take<&mut File>) -> io::Result<(u64, T)>,
) -> Result<T> {
    entries(dir, true)?;
    let raw = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c"service-state.json".as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err("serviceStoreIo");
    }
    let pinned = unsafe { File::from_raw_fd(raw) };
    let before = pinned.metadata().map_err(|_| "serviceStoreIo")?;
    let valid = |m: &fs::Metadata| {
        m.is_file()
            && m.len() <= MAX_FILE
            && m.nlink() == 1
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o7777 == 0o600
    };
    if !valid(&before) {
        return Err("unsafeServiceStateFile");
    }
    let mut file = File::open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
        .map_err(|_| "serviceStoreIo")?;
    let (length, result) =
        consume(&mut (&mut file).take(MAX_FILE + 1)).map_err(|_| "serviceStoreIo")?;
    let after = file.metadata().map_err(|_| "serviceStoreIo")?;
    let named = fs::symlink_metadata(format!("/proc/self/fd/{}/{NAME}", dir.as_raw_fd()))
        .map_err(|_| "serviceStateChanged")?;
    if !valid(&after)
        || length != before.len()
        || before.len() != after.len()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
        || before.dev() != named.dev()
        || before.ino() != named.ino()
        || !valid(&named)
    {
        return Err("serviceStateChanged");
    }
    entries(dir, true)?;
    Ok(result)
}
fn decode(bytes: &[u8], plan: &str) -> Result<Snapshot> {
    let Unique(value) =
        serde_json::from_slice::<Unique>(bytes).map_err(|_| "invalidStoredServiceState")?;
    let map = value.as_object().ok_or("invalidStoredServiceState")?;
    if map.len() != 3
        || value["schemaVersion"] != 1
        || value["planSha256"] != plan
        || !map.contains_key("registry")
    {
        return Err("invalidStoredServiceState");
    }
    let registry =
        serde_json::to_vec(&value["registry"]).map_err(|_| "invalidStoredServiceState")?;
    drop(value);
    Snapshot::parse(plan, &registry)
}
impl Stored {
    /// Parent is provisioned by the service. Refuse an existing destination;
    /// failed/partial stores remain visible for explicit recovery, never reset.
    pub fn create(path: &Path, snapshot: &Snapshot) -> Result<Self> {
        let bytes = serde_json::to_vec(&StoredObservation {
            plan_sha256: &snapshot.plan,
            registry: &snapshot.registry,
            schema_version: 1,
        })
        .map_err(|_| "invalidStoredServiceState")?;
        if bytes.len() as u64 > MAX_FILE {
            return Err("serviceStateTooLarge");
        }
        let dir = directory(path, true).map_err(|_| "unsafeServiceStore")?;
        persistent(&dir)?;
        entries(&dir, false)?;
        let volume = crate::package_transaction_budget::observe(&dir)?;
        let allocated =
            crate::package_footprint::rounded(bytes.len() as u64, volume.allocation_unit)?;
        if volume.available_bytes < allocated + crate::package_artifacts::FREE_FLOOR
            || volume.available_inodes < 129
        {
            return Err("insufficientServiceStateSpace");
        }
        let raw = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                c".pending".as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if raw < 0 {
            return Err("serviceStoreIo");
        }
        let mut pending = unsafe { File::from_raw_fd(raw) };
        if unsafe { libc::posix_fallocate(pending.as_raw_fd(), 0, bytes.len() as i64) } != 0 {
            return Err("serviceStateAllocationFailed");
        }
        pending.write_all(&bytes).map_err(|_| "serviceStoreIo")?;
        pending.sync_all().map_err(|_| "serviceStoreIo")?;
        if unsafe {
            libc::linkat(
                dir.as_raw_fd(),
                c".pending".as_ptr(),
                dir.as_raw_fd(),
                c"service-state.json".as_ptr(),
                0,
            )
        } != 0
        {
            return Err("serviceStoreIo");
        }
        dir.sync_all().map_err(|_| "serviceStoreIo")?;
        if unsafe { libc::unlinkat(dir.as_raw_fd(), c".pending".as_ptr(), 0) } != 0 {
            return Err("serviceStoreIo");
        }
        dir.sync_all().map_err(|_| "serviceStoreIo")?;
        let digest = hash(&bytes);
        drop(bytes);
        Self::load(dir, &digest, &snapshot.plan)
    }
    /// Expected digest/plan must come from trusted transaction/supervisor state,
    /// never a receipt in the same untrusted directory.
    pub fn open(path: &Path, expected_digest: &str, plan: &str) -> Result<Self> {
        if !fingerprint(expected_digest) || !fingerprint(plan) {
            return Err("invalidServiceStateBinding");
        }
        let dir = directory(path, false).map_err(|_| "unsafeServiceStore")?;
        persistent(&dir)?;
        Self::load(dir, expected_digest, plan)
    }
    fn load(dir: File, expected_digest: &str, plan: &str) -> Result<Self> {
        let bytes = read(&dir, |reader| {
            let mut bytes = Vec::new();
            let length = reader.read_to_end(&mut bytes)? as u64;
            Ok((length, bytes))
        })?;
        if hash(&bytes) != expected_digest {
            return Err("serviceStateDigestMismatch");
        }
        let snapshot = decode(&bytes, plan)?;
        let binding = Binding {
            scope: "persistentProcdObservationOnly",
            plan_sha256: plan.into(),
            file_sha256: expected_digest.into(),
            bytes: bytes.len() as u64,
            can_execute: false,
        };
        Ok(Self {
            directory: dir,
            snapshot: Some(snapshot),
            binding,
        })
    }
    pub fn binding(&self) -> Binding {
        self.binding.clone()
    }
    /// Re-read held storage before consuming the snapshot, including changes by
    /// non-cooperating writers despite the advisory directory lock.
    pub fn validate(&self) -> Result<()> {
        persistent(&self.directory)?;
        let digest = read(&self.directory, |reader| {
            let mut digest = Sha256::new();
            let length = io::copy(reader, &mut digest)?;
            Ok((length, digest.finalize()))
        })?;
        if format!("{digest:x}") != self.binding.file_sha256 {
            return Err("serviceStateDigestMismatch");
        }
        Ok(())
    }
    pub fn snapshot(&self) -> Result<&Snapshot> {
        self.validate()?;
        self.snapshot.as_ref().ok_or("serviceSnapshotReleased")
    }

    /// Keep the validated persisted binding and lock for preparation. The
    /// caller still compares its two fresh observations directly.
    pub(crate) fn release_snapshot(&mut self) {
        self.snapshot = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        time::{SystemTime, UNIX_EPOCH},
    };
    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            let base = std::env::var_os("ELYSIUM_BACKUP_TEST_ROOT")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let path = base.join(format!(
                "service-state-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
        fn create(&self) -> Stored {
            Stored::create(&self.0.join("saved"),&Snapshot::parse(&"a".repeat(64),br#"{"demo":{"instances":{"main":{"running":true,"pid":20,"env":{"TOKEN":"private"}}}}}"#).unwrap()).unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn transaction_joint_binding_revalidates_store_and_survives_reopen() {
        use crate::{
            package_backup::Backup,
            package_preflight::Action,
            package_transaction::{ChangeAction, Plan, PlannedChange, State},
            package_transaction_store::Store,
        };
        let f = Fixture::new();
        let plan = Plan {
            action: Action::Install,
            package: "sample".into(),
            before_fingerprint: "a".repeat(64),
            changes: vec![PlannedChange {
                action: ChangeAction::Install,
                package: "sample".into(),
                from_version: None,
                to_version: Some("1-r0".into()),
            }],
        };
        let source = f.0.join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("data"), b"before").unwrap();
        let backup = Backup::capture(
            &File::open(source).unwrap(),
            &f.0.join("backup"),
            plan.digest(),
            ["data".into()].into(),
        )
        .unwrap();
        let wrong = Stored::create(
            &f.0.join("wrong"),
            &Snapshot::parse(&"b".repeat(64), b"{}").unwrap(),
        )
        .unwrap();
        let snapshot = Snapshot::parse(&plan.digest(), b"{}").unwrap();
        let mut good = Stored::create(&f.0.join("good"), &snapshot).unwrap();
        good.release_snapshot();
        assert_eq!(good.snapshot().err(), Some("serviceSnapshotReleased"));
        let damaged = Stored::create(&f.0.join("damaged"), &snapshot).unwrap();
        fs::write(f.0.join("damaged/service-state.json"), b"{}").unwrap();
        let path = f.0.join("journal");
        let mut journal = Store::create(&path, plan.clone()).unwrap();
        assert!(journal.bind_recovery(&backup, Some(&wrong)).is_err());
        assert!(journal.bind_recovery(&backup, Some(&damaged)).is_err());
        assert_eq!(journal.latest().revision, 1);
        journal.bind_recovery(&backup, Some(&good)).unwrap();
        assert!(journal.bind_recovery(&backup, Some(&good)).is_err());
        journal.record_applying(&plan.before_fingerprint).unwrap();
        drop(journal);
        let mut reopened = Store::open(&path).unwrap();
        assert_eq!(
            reopened.reconcile_interruption().unwrap(),
            State::RecoveryRequired
        );
        assert_eq!(reopened.latest().revision, 4);
        let bound = reopened
            .latest()
            .backup
            .as_ref()
            .unwrap()
            .service_observation
            .as_ref()
            .unwrap();
        assert_eq!(bound.file_sha256, good.binding().file_sha256);
        drop(good);
        let baseline =
            Stored::open(&f.0.join("good"), &bound.file_sha256, &bound.plan_sha256).unwrap();
        assert_eq!(baseline.snapshot().unwrap().receipt().services, 0);
        assert!(reopened.record_applying(&plan.before_fingerprint).is_err());
    }

    #[test]
    fn persistent_roundtrip_lock_plan_digest_and_modified_content() {
        let f = Fixture::new();
        let stored = f.create();
        let binding = stored.binding();
        assert!(
            Stored::open(
                &f.0.join("saved"),
                &binding.file_sha256,
                &binding.plan_sha256
            )
            .is_err()
        );
        assert_eq!(stored.snapshot().unwrap().receipt().running, 1);
        drop(stored);
        assert!(Stored::open(&f.0.join("saved"), &"b".repeat(64), &binding.plan_sha256).is_err());
        assert!(Stored::open(&f.0.join("saved"), &binding.file_sha256, &"b".repeat(64)).is_err());
        let reopened = Stored::open(
            &f.0.join("saved"),
            &binding.file_sha256,
            &binding.plan_sha256,
        )
        .unwrap();
        assert_eq!(reopened.snapshot().unwrap().receipt().running, 1);
        fs::write(f.0.join("saved/service-state.json"), b"{}").unwrap();
        assert!(reopened.snapshot().is_err());
    }
    #[test]
    fn partial_publication_extra_files_and_existing_destinations_rejected() {
        let f = Fixture::new();
        let stored = f.create();
        let binding = stored.binding();
        drop(stored);
        let snapshot = Snapshot::parse(&"a".repeat(64), b"{}").unwrap();
        assert!(Stored::create(&f.0.join("saved"), &snapshot).is_err());
        fs::hard_link(
            f.0.join("saved/service-state.json"),
            f.0.join("saved/.pending"),
        )
        .unwrap();
        assert!(
            Stored::open(
                &f.0.join("saved"),
                &binding.file_sha256,
                &binding.plan_sha256
            )
            .is_err()
        );
        fs::remove_file(f.0.join("saved/.pending")).unwrap();
        fs::write(f.0.join("saved/unknown"), b"x").unwrap();
        assert!(
            Stored::open(
                &f.0.join("saved"),
                &binding.file_sha256,
                &binding.plan_sha256
            )
            .is_err()
        );
    }
    #[test]
    fn symlink_hardlink_fifo_permissions_and_volatile_storage_rejected() {
        let f = Fixture::new();
        let stored = f.create();
        let binding = stored.binding();
        drop(stored);
        let path = f.0.join("saved/service-state.json");
        let open = || {
            Stored::open(
                &f.0.join("saved"),
                &binding.file_sha256,
                &binding.plan_sha256,
            )
        };
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(open().is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::hard_link(&path, f.0.join("alias")).unwrap();
        assert!(open().is_err());
        fs::remove_file(f.0.join("alias")).unwrap();
        fs::rename(&path, f.0.join("original")).unwrap();
        symlink(f.0.join("original"), &path).unwrap();
        assert!(open().is_err());
        fs::remove_file(&path).unwrap();
        let name = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(open().is_err());
        if Path::new("/dev/shm").is_dir() {
            let path = Path::new("/dev/shm").join(f.0.file_name().unwrap());
            let result = Stored::create(&path, &Snapshot::parse(&"a".repeat(64), b"{}").unwrap());
            assert!(matches!(result, Err("volatileServiceStore")));
            fs::remove_dir(path).unwrap();
        }
    }
}
