//! Fixed rpcd accounting files, tied to the same durable release selection.
use super::{atomic_write, check_release};
use crate::{
    package_candidate_resources::open_directory,
    package_candidate_script_policy::RpcdFile,
    package_candidate_state::with_state_file,
    package_native_lock::NativeApkLock,
    package_transaction::{ChangeAction, Plan},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::{File, FileTimes},
    io::{self, Read, Write},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
    time::{Duration, UNIX_EPOCH},
};

const MIGRATION: &str = "etc/uci-defaults/50-migrate-rpcd-ubus-sock.sh";
const FILES: [(&str, usize); 8] = [
    ("lib/apk/db/installed", 32 * 1024 * 1024),
    ("lib/apk/db/scripts.tar.gz", 16 * 1024 * 1024),
    ("lib/apk/db/triggers", 1024 * 1024),
    ("etc/apk/world", 1024 * 1024),
    ("lib/apk/packages/rpcd.list", 65536),
    ("lib/apk/packages/rpcd.conffiles", 65536),
    ("lib/apk/packages/rpcd.conffiles_static", 65536),
    (MIGRATION, 65536),
];
const MAGIC: &[u8; 8] = b"ELYAPK02";
const MAX_BYTES: usize = 51 * 1024 * 1024;
const PAYLOAD: [&str; 5] = [
    "sbin/rpcd",
    "usr/lib/rpcd/ucode.so",
    "etc/config/rpcd",
    "etc/init.d/rpcd",
    "usr/share/rpcd/acl.d/unauthenticated.json",
];

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    pub(super) active: String,
    pub(super) pending: Option<String>,
}

impl Binding {
    pub(super) fn validate(&self, pending: bool) -> io::Result<()> {
        if !crate::package_transaction::fingerprint(&self.active)
            || self.pending.is_some() != pending
            || self.pending.as_ref().is_some_and(|hash| {
                !crate::package_transaction::fingerprint(hash) || *hash == self.active
            })
        {
            return Err(invalid("invalid APK release binding"));
        }
        Ok(())
    }
}

#[derive(PartialEq, Eq)]
struct Entry {
    mode: u32,
    modified: u64,
    nanos: u32,
    bytes: Vec<u8>,
}

pub(super) struct Snapshot {
    entries: Vec<Option<Entry>>,
}

pub(super) struct Update {
    pub(super) original: Snapshot,
    pub(super) candidate: Snapshot,
}

impl Update {
    /// The production adapter admits only the new socket setting. The fixed
    /// signed migration is a no-op there, so it must never be published in a
    /// pending native transaction where a boot could execute it prematurely.
    pub(super) fn omit_already_applied_socket_migration(&mut self) -> io::Result<()> {
        let index = FILES
            .iter()
            .position(|(path, _)| *path == MIGRATION)
            .expect("migration entry");
        let migration = self.candidate.entries[index]
            .as_ref()
            .ok_or_else(|| invalid("signed socket migration missing"))?;
        if self.original.entries[index].is_some()
            || format!("{:x}", Sha256::digest(&migration.bytes))
                != "6649018dc746c571c558685b06ec7a2b3bfab721b96d46a40e0ff54865e81b7e"
        {
            return Err(invalid(
                "only the verified, already applied socket migration may be omitted",
            ));
        }
        self.candidate.entries[index] = None;
        Ok(())
    }

    pub(super) fn capture(
        plan: &Plan,
        candidate_root: &File,
        migration: RpcdFile,
    ) -> io::Result<Self> {
        // This first accounting integration supports an exact rpcd version
        // transition with unchanged steady-state payload and one authenticated
        // OpenWrt migration script. Other payloads need their own apply scope.
        if plan.package != "rpcd"
            || plan.changes.len() != 1
            || plan.changes[0].package != "rpcd"
            || plan.changes[0].action != ChangeAction::Upgrade
        {
            return Err(invalid("APK activation requires a single rpcd upgrade"));
        }
        let original_root = open_directory(Path::new("/"))?;
        for path in PAYLOAD {
            let before = read_entry(&original_root, path, 1024 * 1024);
            let after = read_entry(candidate_root, path, 1024 * 1024);
            match (before, after) {
                (Ok(before), Ok(after))
                    if before.mode == after.mode && before.bytes == after.bytes => {}
                (Err(before), Err(after))
                    if before.kind() == io::ErrorKind::NotFound
                        && after.kind() == io::ErrorKind::NotFound => {}
                (before, after) => {
                    let describe = |entry: io::Result<Entry>| match entry {
                        Ok(entry) => format!(
                            "mode={:o},bytes={},sha256={:x}",
                            entry.mode,
                            entry.bytes.len(),
                            Sha256::digest(&entry.bytes)
                        ),
                        Err(error) => error.to_string(),
                    };
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "rpcd payload {path} requires a wider activation scope (original {}, candidate {})",
                            describe(before),
                            describe(after)
                        ),
                    ));
                }
            }
        }
        let script = read_entry(candidate_root, MIGRATION, 65536)?;
        if migration.path != MIGRATION
            || script.mode != migration.mode
            || script.bytes.len() != migration.bytes
            || format!("{:x}", Sha256::digest(&script.bytes)) != migration.sha256
        {
            return Err(invalid("rpcd migration differs from the signed artifact"));
        }
        Ok(Self {
            original: Snapshot::capture(&original_root)?,
            candidate: Snapshot::capture(candidate_root)?,
        })
    }
}

fn read_entry(root: &File, path: &str, limit: usize) -> io::Result<Entry> {
    with_state_file(root, path, limit, |file, size| {
        let metadata = file.metadata()?;
        let mut bytes = vec![0; usize::try_from(size).map_err(io::Error::other)?];
        file.read_exact(&mut bytes)?;
        Ok(Entry {
            mode: metadata.mode() & 0o7777,
            modified: u64::try_from(metadata.mtime()).map_err(io::Error::other)?,
            nanos: u32::try_from(metadata.mtime_nsec()).map_err(io::Error::other)?,
            bytes,
        })
    })
}

impl Snapshot {
    pub(super) fn has_socket_migration(&self) -> bool {
        FILES
            .iter()
            .zip(&self.entries)
            .any(|((path, _), entry)| *path == MIGRATION && entry.is_some())
    }
    fn capture(root: &File) -> io::Result<Self> {
        Ok(Self {
            entries: FILES
                .iter()
                .map(|(path, limit)| match read_entry(root, path, *limit) {
                    Ok(entry) => Ok(Some(entry)),
                    Err(error) if *path == MIGRATION && error.kind() == io::ErrorKind::NotFound => {
                        Ok(None)
                    }
                    Err(error) => Err(error),
                })
                .collect::<io::Result<_>>()?,
        })
    }

    pub(super) fn current() -> io::Result<Self> {
        Self::capture(&open_directory(Path::new("/"))?)
    }

    fn write(&self, output: &mut impl Write) -> io::Result<()> {
        output.write_all(MAGIC)?;
        for entry in &self.entries {
            let Some(entry) = entry else {
                output.write_all(&[0])?;
                continue;
            };
            output.write_all(&[1])?;
            output.write_all(&entry.mode.to_le_bytes())?;
            output.write_all(&entry.modified.to_le_bytes())?;
            output.write_all(&entry.nanos.to_le_bytes())?;
            output.write_all(&(entry.bytes.len() as u64).to_le_bytes())?;
            output.write_all(&entry.bytes)?;
        }
        Ok(())
    }

    pub(super) fn digest(&self) -> String {
        struct Hasher(Sha256);
        impl Write for Hasher {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.update(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut hash = Hasher(Sha256::new());
        self.write(&mut hash).expect("in-memory digest cannot fail");
        format!("{:x}", hash.0.finalize())
    }

    pub(super) fn matches(&self, other: &Self) -> bool {
        // APK may preserve or update timestamps without changing its records.
        self.entries
            .iter()
            .zip(&other.entries)
            .all(|(left, right)| same_entry(left, right))
    }

    pub(super) fn matches_committed(&self, other: &Self) -> bool {
        FILES
            .iter()
            .zip(self.entries.iter().zip(&other.entries))
            .all(|((path, _), (left, right))| {
                same_entry(left, right) || (*path == MIGRATION && right.is_none())
            })
    }

    pub(super) fn save(&self, dir: &File) -> io::Result<String> {
        let digest = self.digest();
        let name = CString::new(format!("apk-{digest}")).map_err(io::Error::other)?;
        atomic_write(dir, c".apk-next", &name, 0o600, |file| self.write(file))?;
        Ok(digest)
    }

    pub(super) fn load(dir: &File, digest: &str) -> io::Result<Self> {
        if !crate::package_transaction::fingerprint(digest) {
            return Err(invalid("invalid APK snapshot identity"));
        }
        let path = format!("apk-{digest}");
        let snapshot = with_state_file(dir, &path, MAX_BYTES, |file, _| {
            let mut magic = [0; 8];
            file.read_exact(&mut magic)?;
            if &magic != MAGIC {
                return Err(invalid("invalid APK snapshot header"));
            }
            let mut entries = Vec::with_capacity(FILES.len());
            for (path, limit) in FILES {
                let mut present = [0];
                file.read_exact(&mut present)?;
                if present[0] == 0 && path == MIGRATION {
                    entries.push(None);
                    continue;
                }
                if present[0] != 1 {
                    return Err(invalid("required APK snapshot file missing"));
                }
                let mut header = [0; 24];
                file.read_exact(&mut header)?;
                let mode = u32::from_le_bytes(header[0..4].try_into().unwrap());
                let modified = u64::from_le_bytes(header[4..12].try_into().unwrap());
                let nanos = u32::from_le_bytes(header[12..16].try_into().unwrap());
                let size = u64::from_le_bytes(header[16..24].try_into().unwrap());
                if size > limit as u64
                    || mode & !0o777 != 0
                    || mode & 0o022 != 0
                    || nanos >= 1_000_000_000
                {
                    return Err(invalid("invalid APK snapshot entry"));
                }
                let mut bytes = vec![0; size as usize];
                file.read_exact(&mut bytes)?;
                entries.push(Some(Entry {
                    mode,
                    modified,
                    nanos,
                    bytes,
                }));
            }
            if file.read(&mut [0])? != 0 {
                return Err(invalid("trailing APK snapshot bytes"));
            }
            Ok(Self { entries })
        })?;
        if snapshot.digest() != digest {
            return Err(invalid("APK snapshot hash differs"));
        }
        Ok(snapshot)
    }

    pub(super) fn apply(&self, alternative: Option<&Self>, lock: &NativeApkLock) -> io::Result<()> {
        self.apply_at(Path::new("/"), alternative, || lock.validate())
    }

    fn apply_at(
        &self,
        root: &Path,
        alternative: Option<&Self>,
        validate: impl Fn() -> io::Result<()>,
    ) -> io::Result<()> {
        validate()?;
        let current = Self::capture(&open_directory(root)?)?;
        for (index, entry) in current.entries.iter().enumerate() {
            let consumed = alternative.is_none() && FILES[index].0 == MIGRATION && entry.is_none();
            if !same_entry(entry, &self.entries[index])
                && !consumed
                && !alternative.is_some_and(|other| same_entry(entry, &other.entries[index]))
            {
                return Err(invalid("APK state changed outside this release switch"));
            }
        }
        for (index, ((path, _), entry)) in FILES.iter().zip(&self.entries).enumerate() {
            validate()?;
            if alternative.is_none() && *path == MIGRATION && current.entries[index].is_none() {
                continue;
            }
            let path = Path::new(path);
            let directory = open_directory(&root.join(path.parent().unwrap()))?;
            let name = CString::new(path.file_name().unwrap().as_encoded_bytes())
                .map_err(io::Error::other)?;
            let Some(entry) = entry else {
                if unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) } != 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() != io::ErrorKind::NotFound {
                        return Err(error);
                    }
                }
                directory.sync_all()?;
                continue;
            };
            atomic_write(
                &directory,
                c".elysium-apk-next",
                &name,
                entry.mode,
                |file| {
                    file.write_all(&entry.bytes)?;
                    file.set_times(
                        FileTimes::new().set_modified(
                            UNIX_EPOCH
                                .checked_add(Duration::new(entry.modified, entry.nanos))
                                .ok_or_else(|| {
                                    invalid("APK timestamp exceeds the supported clock")
                                })?,
                        ),
                    )
                },
            )?;
        }
        validate()?;
        let after = Self::capture(&open_directory(root)?)?;
        if !(if alternative.is_none() {
            self.matches_committed(&after)
        } else {
            self.matches(&after)
        }) {
            return Err(invalid("APK publication verification failed"));
        }
        Ok(())
    }
}

fn same_entry(left: &Option<Entry>, right: &Option<Entry>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => left.mode == right.mode && left.bytes == right.bytes,
        (None, None) => true,
        _ => false,
    }
}

pub(super) struct Selected<'a, S> {
    service: &'a mut S,
    lock: NativeApkLock,
    active: String,
    active_snapshot: Snapshot,
    pending: Option<(String, Snapshot)>,
}

impl<'a, S: super::Service> Selected<'a, S> {
    pub(super) fn open(
        dir: &File,
        state: &super::State,
        service: &'a mut S,
        lock: NativeApkLock,
    ) -> io::Result<Self> {
        let binding = state
            .apk
            .as_ref()
            .ok_or_else(|| invalid("APK binding missing"))?;
        Ok(Self {
            service,
            lock,
            active: state.active.clone(),
            active_snapshot: Snapshot::load(dir, &binding.active)?,
            pending: state
                .pending
                .as_deref()
                .zip(binding.pending.as_deref())
                .map(|(release, hash)| {
                    Snapshot::load(dir, hash).map(|snapshot| (release.to_owned(), snapshot))
                })
                .transpose()?,
        })
    }
}

impl<S: super::Service> super::Service for Selected<'_, S> {
    fn stop(&mut self) -> io::Result<()> {
        self.service.stop()
    }
    fn prepare_switch(&mut self, active: &str, candidate: &str) -> io::Result<()> {
        self.service.prepare_switch(active, candidate)
    }
    fn start(&mut self, release: &str) -> io::Result<()> {
        check_release(release)?;
        if release == self.active {
            self.active_snapshot.apply(
                self.pending.as_ref().map(|(_, snapshot)| snapshot),
                &self.lock,
            )?;
        } else if let Some((pending, snapshot)) = &self.pending {
            if release != *pending {
                return Err(invalid("service release is outside APK selection"));
            }
            snapshot.apply(Some(&self.active_snapshot), &self.lock)?;
        } else {
            return Err(invalid("service release is outside APK selection"));
        }
        self.service.start(release)
    }
    fn check_health(&mut self, release: &str) -> io::Result<()> {
        self.service.check_health(release)
    }
    fn sync_switch(&mut self, candidate: &str) -> io::Result<()> {
        self.lock.validate()?;
        self.service.sync_switch(candidate)?;
        let snapshot = self
            .pending
            .as_ref()
            .filter(|(release, _)| release == candidate)
            .map(|(_, snapshot)| snapshot)
            .ok_or_else(|| invalid("pending APK selection missing"))?;
        if !snapshot.matches(&Snapshot::current()?) {
            return Err(invalid("APK records changed during service verification"));
        }
        self.lock.validate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, fs, os::unix::fs::PermissionsExt, path::PathBuf};

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let stamp = std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root =
                std::env::temp_dir().join(format!("apk-activation-{}-{stamp}", std::process::id()));
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            for (path, _) in FILES {
                let path = root.join(path);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(&path, b"original").unwrap();
            }
            Self(root)
        }

        fn snapshot(&self) -> Snapshot {
            Snapshot::capture(&open_directory(&self.0).unwrap()).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn interrupted_file_publication_can_restore_the_original_records() {
        let fixture = Fixture::new();
        let original = fixture.snapshot();
        for (path, _) in FILES {
            fs::write(fixture.0.join(path), b"candidate").unwrap();
        }
        let candidate = fixture.snapshot();
        original
            .apply_at(&fixture.0, Some(&candidate), || Ok(()))
            .unwrap();
        let calls = Cell::new(0);
        assert!(
            candidate
                .apply_at(&fixture.0, Some(&original), || {
                    calls.set(calls.get() + 1);
                    if calls.get() == 4 {
                        Err(invalid("injected interruption"))
                    } else {
                        Ok(())
                    }
                })
                .is_err()
        );
        let partial = fixture.snapshot();
        assert!(!partial.matches(&original) && !partial.matches(&candidate));
        original
            .apply_at(&fixture.0, Some(&candidate), || Ok(()))
            .unwrap();
        assert!(fixture.snapshot().matches(&original));
        candidate
            .apply_at(&fixture.0, Some(&original), || Ok(()))
            .unwrap();
        assert!(fixture.snapshot().matches(&candidate));
    }

    #[test]
    fn snapshot_tampering_and_unrelated_package_edits_are_rejected() {
        let fixture = Fixture::new();
        let original = fixture.snapshot();
        let directory = open_directory(&fixture.0).unwrap();
        let hash = original.save(&directory).unwrap();
        assert!(
            Snapshot::load(&directory, &hash)
                .unwrap()
                .matches(&original)
        );
        let archive = fixture.0.join(format!("apk-{hash}"));
        let mut bytes = fs::read(&archive).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(archive, bytes).unwrap();
        assert!(Snapshot::load(&directory, &hash).is_err());
        let changed = fixture.0.join(FILES[0].0);
        fs::write(&changed, b"unrelated package operation").unwrap();
        assert!(original.apply_at(&fixture.0, None, || Ok(())).is_err());
        assert_eq!(fs::read(changed).unwrap(), b"unrelated package operation");
    }

    #[test]
    fn native_socket_migration_is_omitted_only_after_exact_signed_content_and_original_absence() {
        let fixture = Fixture::new();
        let migration = fixture.0.join(MIGRATION);
        fs::remove_file(&migration).unwrap();
        let original = fixture.snapshot();
        let signed = b"#!/bin/sh\n\n[ \"$(uci get rpcd.@rpcd[0].socket)\" = \"/var/run/ubus.sock\" ] || exit 0\n\nuci set rpcd.@rpcd[0].socket='/var/run/ubus/ubus.sock'\nuci commit rpcd\n\nexit 0\n";
        fs::write(&migration, signed).unwrap();
        let candidate = fixture.snapshot();
        let mut update = Update {
            original,
            candidate,
        };
        assert!(update.candidate.has_socket_migration());
        update.omit_already_applied_socket_migration().unwrap();
        assert!(!update.candidate.has_socket_migration());
        assert!(update.omit_already_applied_socket_migration().is_err());

        let original = fixture.snapshot();
        let candidate = fixture.snapshot();
        assert!(
            Update {
                original,
                candidate
            }
            .omit_already_applied_socket_migration()
            .is_err()
        );
        fs::remove_file(&migration).unwrap();
        let original = fixture.snapshot();
        fs::write(&migration, b"unreviewed migration").unwrap();
        let candidate = fixture.snapshot();
        assert!(
            Update {
                original,
                candidate
            }
            .omit_already_applied_socket_migration()
            .is_err()
        );
    }

    #[test]
    fn migration_absence_rolls_back_and_consumed_scripts_stay_absent() {
        let fixture = Fixture::new();
        let migration = fixture.0.join(MIGRATION);
        fs::remove_file(&migration).unwrap();
        let original = fixture.snapshot();
        fs::write(&migration, b"reviewed one-time migration").unwrap();
        let candidate = fixture.snapshot();
        original
            .apply_at(&fixture.0, Some(&candidate), || Ok(()))
            .unwrap();
        assert!(!migration.exists());
        let directory = open_directory(&fixture.0).unwrap();
        let hash = original.save(&directory).unwrap();
        assert!(
            Snapshot::load(&directory, &hash)
                .unwrap()
                .matches(&original)
        );
        candidate
            .apply_at(&fixture.0, Some(&original), || Ok(()))
            .unwrap();
        assert!(migration.exists());
        fs::remove_file(&migration).unwrap();
        candidate.apply_at(&fixture.0, None, || Ok(())).unwrap();
        assert!(!migration.exists());
    }
}
