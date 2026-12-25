//! Fixed baseline shell entries and includes; not all package script execution.
#[path = "package_candidate_shell_directory.rs"]
mod directory;
use crate::package_candidate_inputs::{ChildMount, open, seal_source};
pub use directory::Report as DirectoryReport;
pub(crate) use directory::{DESTINATION as FUNCTION_DIRECTORY, SNAPSHOT as FUNCTION_SNAPSHOT};
use serde::Serialize;
use serde_json::{Value, json};
#[cfg(test)]
use sha2::{Digest, Sha256};
#[cfg(test)]
use std::os::unix::fs::FileExt;
use std::{
    ffi::CString,
    fs::File,
    io,
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::Path,
};

pub(crate) const SOURCES: [(&str, &str); 15] = [
    ("/lib/functions.sh", "shell-functions"),
    ("/etc/rc.common", "shell-rc-common"),
    ("/lib/functions/service.sh", "shell-service"),
    ("/lib/functions/procd.sh", "shell-procd"),
    ("/lib/config/uci.sh", "shell-uci"),
    ("/usr/share/libubox/jshn.sh", "shell-jshn"),
    ("/lib/functions/caldata.sh", "shell-caldata"),
    ("/lib/functions/ipv4.sh", "shell-ipv4"),
    ("/lib/functions/leds.sh", "shell-leds"),
    ("/lib/functions/migrations.sh", "shell-migrations"),
    ("/lib/functions/network.sh", "shell-network"),
    ("/lib/functions/preinit.sh", "shell-preinit"),
    ("/lib/functions/system.sh", "shell-system"),
    ("/lib/functions/uci-defaults.sh", "shell-uci-defaults"),
    ("/lib/functions/fsck/e2fsck.sh", "shell-fsck-e2fsck"),
];
const MAX_BYTES: u64 = 1024 * 1024;
const SEALS: i32 = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
fn invalid() -> io::Error {
    io::Error::other("unsupported baseline shell entry")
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
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryReport {
    pub destination: &'static str,
    pub snapshot: String,
    pub bytes: u64,
    pub sha256: String,
    pub mode: u32,
}
struct Entry {
    file: File,
    report: EntryReport,
}
pub(crate) struct Shell {
    directory: directory::Guard,
    entries: Vec<Entry>,
    owner: u32,
}
impl Shell {
    #[cfg(test)]
    pub(crate) fn capture(root: &Path) -> io::Result<Self> {
        Self::capture_up_to(root, u64::MAX)
    }
    pub(crate) fn capture_up_to(root: &Path, maximum_bytes: u64) -> io::Result<Self> {
        let directory = directory::Guard::capture(root)?;
        let mut entries = Vec::new();
        let mut total_bytes = 0u64;
        for (destination, name) in SOURCES {
            let file = open(root, destination)?;
            let before = file.metadata()?;
            if !before.is_file()
                || before.nlink() != 1
                || before.uid() != unsafe { libc::geteuid() }
                || before.mode() & 0o7022 != 0
                || before.len() == 0
                || before.len() > MAX_BYTES
                || destination == "/etc/rc.common" && before.mode() & 0o100 == 0
            {
                return Err(invalid());
            }
            let cost = before
                .len()
                .checked_mul(directory::copy_count(destination))
                .ok_or_else(invalid)?;
            total_bytes = total_bytes
                .checked_add(cost)
                .filter(|n| *n <= maximum_bytes)
                .ok_or_else(invalid)?;
            let (sealed, hash) = seal_source(&file, before.len())?;
            if stamp(&before) != stamp(&file.metadata()?)
                || stamp(&before) != stamp(&open(root, destination)?.metadata()?)
            {
                return Err(invalid());
            }
            entries.push(Entry {
                file: sealed,
                report: EntryReport {
                    destination,
                    snapshot: format!("{}/{name}", crate::package_candidate_native::DESTINATION),
                    bytes: before.len(),
                    sha256: hash,
                    mode: if before.mode() & 0o111 == 0 {
                        0o400
                    } else {
                        0o500
                    },
                },
            });
        }
        let shell = Self {
            directory,
            entries,
            owner: std::process::id(),
        };
        shell.validate()?;
        Ok(shell)
    }
    pub(crate) fn report(&self) -> Vec<EntryReport> {
        self.entries.iter().map(|e| e.report.clone()).collect()
    }
    pub(crate) fn total_bytes(&self) -> u64 {
        self.entries.iter().map(|e| e.report.bytes).sum::<u64>() + directory::bytes(self)
    }
    pub(crate) fn directory_report(&self) -> DirectoryReport {
        directory::report(self)
    }
    pub(crate) fn validate(&self) -> io::Result<()> {
        self.directory.validate()?;
        if self.owner != std::process::id() || self.entries.len() != SOURCES.len() {
            return Err(invalid());
        }
        for entry in &self.entries {
            if entry.file.metadata()?.len() != entry.report.bytes
                || unsafe { libc::fcntl(entry.file.as_raw_fd(), libc::F_GET_SEALS) } != SEALS
            {
                return Err(invalid());
            }
        }
        Ok(())
    }
    pub(crate) fn apply(&self, profile: &mut Value, volume: &Path) -> io::Result<()> {
        self.validate()?;
        let mounts = profile["mounts"].as_array_mut().ok_or_else(invalid)?;
        if SOURCES
            .iter()
            .any(|(destination, _)| mounts.iter().any(|m| m["destination"] == *destination))
        {
            return Err(invalid());
        }
        for (destination, name) in SOURCES {
            mounts.push(json!({"destination":destination,"source":volume.join("native").join(name),"type":"bind","options":["bind","ro","nosuid","nodev"]}));
        }
        Ok(())
    }
    pub(crate) fn child(&self, volume: &Path) -> io::Result<Child> {
        self.validate()?;
        let mut entries = Vec::new();
        for (entry, (_, name)) in self.entries.iter().zip(SOURCES) {
            let target = CString::new(volume.join("native").join(name).as_os_str().as_bytes())
                .map_err(io::Error::other)?;
            entries.push((
                ChildMount::new(target.clone(), entry.file.as_raw_fd(), entry.report.bytes),
                target,
                entry.report.mode,
            ));
        }
        Ok(Child {
            entries,
            directory: self.directory.child(self, volume)?,
        })
    }
}
pub(crate) struct Child {
    directory: directory::Child,
    entries: Vec<(ChildMount, CString, u32)>,
}
pub(crate) fn verify_mounted() -> io::Result<()> {
    directory::verify_mounted()?;
    for (path, name) in SOURCES {
        let target = std::fs::symlink_metadata(path)?;
        let source = std::fs::symlink_metadata(
            Path::new(crate::package_candidate_native::DESTINATION).join(name),
        )?;
        if !target.is_file()
            || !source.is_file()
            || (target.dev(), target.ino()) != (source.dev(), source.ino())
        {
            return Err(invalid());
        }
    }
    Ok(())
}
impl Child {
    pub(crate) fn count_inodes(
        &self,
        count: &mut crate::package_candidate_runtime::Inodes,
    ) -> io::Result<()> {
        for (entry, _, _) in &self.entries {
            entry.count_runtime_file(count)?;
        }
        self.directory.count_inodes(count)
    }
    pub(crate) fn copy(&self) -> io::Result<()> {
        self.directory.copy()?;
        for (entry, target, mode) in &self.entries {
            entry.copy()?;
            if unsafe { libc::chmod(target.as_ptr(), *mode) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        sync::atomic::{AtomicUsize, Ordering},
    };
    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!(
                "elysium-shell-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            for (path, _) in SOURCES {
                let path = root.join(path.trim_start_matches('/'));
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(&path, b"# original baseline shell\n").unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
            }
            fs::set_permissions(
                root.join("lib/functions.sh"),
                fs::Permissions::from_mode(0o644),
            )
            .unwrap();
            Self(root)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn refuses_missing_aliases_writable_special_permissions_and_unbounded_files() {
        for case in 0..8 {
            let f = Fixture::new();
            let path = f.0.join("etc/rc.common");
            match case {
                0 => fs::remove_file(&path).unwrap(),
                1 => {
                    fs::rename(&path, f.0.join("original")).unwrap();
                    std::os::unix::fs::symlink("../original", path).unwrap();
                }
                2 => fs::hard_link(path, f.0.join("alias")).unwrap(),
                3 => fs::set_permissions(path, fs::Permissions::from_mode(0o777)).unwrap(),
                4 => fs::set_permissions(path, fs::Permissions::from_mode(0o4755)).unwrap(),
                5 => fs::write(path, b"").unwrap(),
                6 => fs::OpenOptions::new()
                    .write(true)
                    .open(path)
                    .unwrap()
                    .set_len(MAX_BYTES + 1)
                    .unwrap(),
                _ => fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap(),
            }
            assert!(Shell::capture(&f.0).is_err(), "case {case}");
        }
    }
    #[test]
    fn keeps_original_sealed_bytes_after_source_replacement_and_refuses_reuse() {
        let f = Fixture::new();
        let mut shell = Shell::capture(&f.0).unwrap();
        fs::write(f.0.join("lib/functions.sh"), b"modified source").unwrap();
        shell.validate().unwrap();
        for entry in &shell.entries {
            assert_eq!(
                unsafe { libc::fcntl(entry.file.as_raw_fd(), libc::F_GETFD) },
                libc::FD_CLOEXEC
            );
            assert!(entry.file.write_at(b"tamper", 0).is_err());
            assert!(entry.file.set_len(0).is_err());
        }
        let volume = f.0.join("volume");
        fs::create_dir_all(volume.join("native")).unwrap();
        let child = shell.child(&volume).unwrap();
        child.copy().unwrap();
        for entry in &shell.entries {
            let target = volume
                .join("native")
                .join(entry.report.snapshot.rsplit('/').next().unwrap());
            assert_eq!(
                format!("{:x}", Sha256::digest(fs::read(&target).unwrap())),
                entry.report.sha256
            );
            assert_eq!(
                fs::metadata(target).unwrap().mode() & 0o7777,
                entry.report.mode
            );
        }
        assert_eq!(
            shell.report().iter().map(|e| e.mode).collect::<Vec<_>>(),
            [vec![0o400], vec![0o500; SOURCES.len() - 1]].concat()
        );
        assert!(child.copy().is_err());
        shell.owner += 1;
        assert!(shell.validate().is_err());
    }
    #[test]
    fn refuses_replaced_include_parents_and_unsafe_include_files() {
        for (destination, _) in &SOURCES[2..] {
            for case in 0..5 {
                let f = Fixture::new();
                let path = f.0.join(destination.trim_start_matches('/'));
                match case {
                    0 => {
                        fs::remove_file(&path).unwrap();
                    }
                    1 => {
                        fs::hard_link(&path, f.0.join("alias")).unwrap();
                    }
                    2 => {
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
                    }
                    3 => {
                        fs::remove_file(&path).unwrap();
                        std::os::unix::fs::symlink("/dev/null", &path).unwrap();
                    }
                    _ => {
                        let parent = path.parent().unwrap();
                        fs::rename(parent, f.0.join("original-parent")).unwrap();
                        std::os::unix::fs::symlink(f.0.join("original-parent"), parent).unwrap();
                    }
                }
                assert!(Shell::capture(&f.0).is_err(), "{destination} case {case}");
            }
        }
    }
    #[test]
    fn function_directory_rejects_extra_names_aliases_and_replaced_subdirectories() {
        for case in 0..6 {
            let f = Fixture::new();
            let shell = Shell::capture(&f.0).unwrap();
            let directory = f.0.join("lib/functions");
            match case {
                0 => fs::write(directory.join("injected.sh"), b"untrusted source\n").unwrap(),
                1 => fs::write(directory.join("fsck/.hidden"), b"untrusted\n").unwrap(),
                2 => {
                    fs::rename(directory.join("fsck"), f.0.join("old-fsck")).unwrap();
                    fs::create_dir(directory.join("fsck")).unwrap();
                    fs::write(directory.join("fsck/e2fsck.sh"), b"replacement\n").unwrap();
                }
                3 => {
                    fs::rename(directory.join("fsck"), f.0.join("old-fsck")).unwrap();
                    std::os::unix::fs::symlink(f.0.join("old-fsck"), directory.join("fsck"))
                        .unwrap();
                }
                4 => fs::set_permissions(directory, fs::Permissions::from_mode(0o777)).unwrap(),
                _ => fs::remove_file(directory.join("network.sh")).unwrap(),
            }
            assert!(shell.validate().is_err(), "case {case}");
            assert!(shell.child(&f.0.join("volume")).is_err(), "case {case}");
            // A fresh, safe replacement may be captured only as a new object;
            // it cannot republish the already selected original directories.
            if case != 2 {
                assert!(Shell::capture(&f.0).is_err(), "case {case}");
            }
        }
    }
    #[test]
    fn function_directory_copies_sealed_original_bytes_and_accounts_duplicate_storage() {
        let f = Fixture::new();
        let shell = Shell::capture(&f.0).unwrap();
        let report = shell.directory_report();
        assert_eq!(report.files.len(), 11);
        assert_eq!(report.directory_count, 2);
        assert!(report.readonly && !report.can_execute);
        assert_eq!(
            report.copied_bytes,
            11 * b"# original baseline shell\n".len() as u64
        );
        assert_eq!(
            shell.total_bytes(),
            26 * b"# original baseline shell\n".len() as u64
        );
        fs::write(
            f.0.join("lib/functions/network.sh"),
            b"changed source after capture",
        )
        .unwrap();
        shell.validate().unwrap();
        let volume = f.0.join("volume");
        fs::create_dir_all(volume.join("native")).unwrap();
        let child = shell.child(&volume).unwrap();
        child.copy().unwrap();
        let copy = volume.join("native/shell-function-directory");
        for name in report.files {
            assert_eq!(
                fs::read(copy.join(name)).unwrap(),
                b"# original baseline shell\n"
            );
        }
        for directory in [&copy, &copy.join("fsck")] {
            assert_eq!(fs::metadata(directory).unwrap().mode() & 0o7777, 0o500);
        }
        assert!(child.copy().is_err());
    }
    #[test]
    fn publishes_only_fixed_readonly_targets_and_refuses_collisions() {
        let f = Fixture::new();
        let shell = Shell::capture(&f.0).unwrap();
        let mut profile = json!({"mounts":[]});
        shell.apply(&mut profile, Path::new("/volume")).unwrap();
        for (mount, (path, name)) in profile["mounts"].as_array().unwrap().iter().zip(SOURCES) {
            assert_eq!(mount["destination"], path);
            assert_eq!(
                mount["source"],
                json!(Path::new("/volume/native").join(name))
            );
            assert_eq!(mount["options"], json!(["bind", "ro", "nosuid", "nodev"]));
        }
        assert!(shell.apply(&mut profile, Path::new("/volume")).is_err());
    }

    #[test]
    fn streamed_source_capture_keeps_original_boundaries_and_snapshots() {
        use std::io::Write;
        use std::os::unix::fs::FileExt;
        for length in [1usize, 8191, 8192, 8193, 1024 * 1024] {
            let fixture = Fixture::new();

            let path = fixture.0.join("lib/functions.sh");
            let mut source = File::options().write(true).open(&path).unwrap();
            source.set_len(0).unwrap();
            let scratch = [b'Z'; 8192];
            let mut expected = Sha256::new();
            let mut left = length;
            while left > 0 {
                let count = left.min(scratch.len());
                source.write_all(&scratch[..count]).unwrap();
                expected.update(&scratch[..count]);
                left -= count;
            }
            drop(source);
            let handles = fs::read_dir("/proc/self/fd").unwrap().count();
            let captured = Shell::capture(&fixture.0).unwrap();
            let (sealed, hash) = (
                &captured.entries[0].file,
                captured.entries[0].report.sha256.clone(),
            );
            assert_eq!(sealed.metadata().unwrap().len(), length as u64);
            assert_eq!(hash, format!("{:x}", expected.finalize()));
            fs::write(&path, b"changed source after snapshot").unwrap();
            captured.validate().unwrap();
            let mut actual = Sha256::new();
            let mut bytes = [0u8; 8192];
            let mut offset = 0usize;
            while offset < length {
                let count = (length - offset).min(bytes.len());
                sealed
                    .read_exact_at(&mut bytes[..count], offset as u64)
                    .unwrap();
                actual.update(&bytes[..count]);
                offset += count;
            }
            assert_eq!(hash, format!("{:x}", actual.finalize()));
            assert!(sealed.set_len(length as u64 + 1).is_err());
            drop(captured);
            assert_eq!(fs::read_dir("/proc/self/fd").unwrap().count(), handles);
        }
    }

    #[test]
    fn native_remaining_budget_counts_function_directory_second_copies() {
        let fixture = Fixture::new();
        let shell = Shell::capture(&fixture.0).unwrap();
        let unique = shell.report().iter().map(|e| e.bytes).sum::<u64>();
        let total = shell.total_bytes();
        let report = serde_json::to_value(shell.report()).unwrap();
        assert!(total > unique);
        assert_eq!(shell.directory_report().files.len(), 11);
        drop(shell);
        let bounded = Shell::capture_up_to(&fixture.0, total).unwrap();
        assert_eq!(bounded.total_bytes(), total);
        assert_eq!(serde_json::to_value(bounded.report()).unwrap(), report);
        drop(bounded);
        let handles = std::fs::read_dir("/proc/self/fd").unwrap().count();
        assert!(Shell::capture_up_to(&fixture.0, total - 1).is_err());
        assert_eq!(std::fs::read_dir("/proc/self/fd").unwrap().count(), handles);
        assert!(Shell::capture_up_to(&fixture.0, unique).is_err());
    }
}
