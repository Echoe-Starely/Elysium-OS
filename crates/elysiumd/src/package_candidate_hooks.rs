//! Baseline-bound global APK commit-hook bytes and directory views.
//! Does not seal package scripts, their includes or ancestor path selectors.
use crate::package_candidate_inputs::{ChildMount, open, seal_source};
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
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
};

pub(crate) const DIRECTORIES: [(&str, &str); 2] = [
    ("/etc/apk/commit_hooks.d", "hooks-etc"),
    ("/lib/apk/commit_hooks.d", "hooks-lib"),
];
const MAX_FILES: usize = 32;
const MAX_BYTES: u64 = 4 * 1024 * 1024;
const SEALS: i32 = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
fn invalid() -> io::Error {
    io::Error::other("unsupported candidate commit-hook snapshot")
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub scope: &'static str,
    pub directories: Vec<String>,
    pub source_directories_present: Vec<bool>,
    pub files: Vec<crate::package_script_policy::CommitHook>,
    pub total_bytes: u64,
    pub can_execute: bool,
}
struct Entry {
    sealed: File,
    directory: usize,
    name: String,
    bytes: u64,
    mode: u32,
}
pub(crate) struct Hooks {
    entries: Vec<Entry>,
    owner: u32,
    report: Report,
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
impl Hooks {
    #[cfg(test)]
    pub(crate) fn capture(root: &Path) -> io::Result<Self> {
        Self::capture_up_to(root, MAX_BYTES)
    }
    pub(crate) fn capture_up_to(root: &Path, maximum_bytes: u64) -> io::Result<Self> {
        let maximum_bytes = maximum_bytes.min(MAX_BYTES);
        let root_fd = open(root, "/")?;
        let inventory =
            crate::package_script_policy::commit_hooks(&root_fd).map_err(io::Error::other)?;
        if inventory.len() > MAX_FILES {
            return Err(invalid());
        }
        let mut present = Vec::new();
        for (directory, _) in DIRECTORIES {
            match open(root, directory) {
                Ok(file) => {
                    let metadata = file.metadata()?;
                    if !metadata.is_dir()
                        || metadata.uid() != unsafe { libc::geteuid() }
                        || metadata.mode() & 0o7022 != 0
                    {
                        return Err(invalid());
                    }
                    present.push(true);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => present.push(false),
                Err(e) => return Err(e),
            }
        }
        let mut entries = Vec::new();
        let mut total = 0u64;
        for hook in &inventory {
            let path = format!("/{}", hook.path);
            let directory = DIRECTORIES
                .iter()
                .position(|(directory, _)| Path::new(&path).parent() == Some(Path::new(directory)))
                .ok_or_else(invalid)?;
            let name = Path::new(&path)
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(invalid)?
                .to_owned();
            let file = open(root, &path)?;
            let before = file.metadata()?;
            if !before.is_file()
                || before.nlink() != 1
                || before.uid() != unsafe { libc::geteuid() }
                || before.mode() & 0o7022 != 0
                || before.len() != hook.bytes as u64
                || before.mode() & 0o7777 != hook.mode
            {
                return Err(invalid());
            }
            total = total
                .checked_add(before.len())
                .filter(|n| *n <= maximum_bytes)
                .ok_or_else(invalid)?;
            let (sealed, hash) = seal_source(&file, before.len())?;
            if hash != hook.sha256
                || stamp(&before) != stamp(&file.metadata()?)
                || stamp(&before) != stamp(&open(root, &path)?.metadata()?)
            {
                return Err(invalid());
            }
            entries.push(Entry {
                sealed,
                directory,
                name,
                bytes: before.len(),
                mode: if hook.mode & 0o111 == 0 { 0o400 } else { 0o500 },
            });
        }
        if serde_json::to_value(
            crate::package_script_policy::commit_hooks(&root_fd).map_err(io::Error::other)?,
        )? != serde_json::to_value(&inventory)?
        {
            return Err(invalid());
        }
        let value = Self {
            entries,
            owner: std::process::id(),
            report: Report {
                scope: "sealedBaselineGlobalCommitHookDirectoriesOnly",
                directories: DIRECTORIES.iter().map(|(path, _)| (*path).into()).collect(),
                source_directories_present: present,
                files: inventory,
                total_bytes: total,
                can_execute: false,
            },
        };
        value.validate()?;
        Ok(value)
    }
    pub(crate) fn report(&self) -> &Report {
        &self.report
    }
    pub(crate) fn validate(&self) -> io::Result<()> {
        if self.owner != std::process::id() {
            return Err(invalid());
        }
        for entry in &self.entries {
            if entry.sealed.metadata()?.len() != entry.bytes
                || unsafe { libc::fcntl(entry.sealed.as_raw_fd(), libc::F_GET_SEALS) } != SEALS
            {
                return Err(invalid());
            }
        }
        Ok(())
    }
    pub(crate) fn apply(&self, profile: &mut Value, volume: &Path) -> io::Result<()> {
        self.validate()?;
        let mounts = profile["mounts"].as_array_mut().ok_or_else(invalid)?;
        if DIRECTORIES.iter().any(|(destination, _)| {
            mounts
                .iter()
                .any(|mount| mount["destination"] == *destination)
        }) {
            return Err(invalid());
        }
        for (destination, name) in DIRECTORIES {
            mounts.push(json!({"destination":destination,"source":volume.join("native").join(name),"type":"bind","options":["bind","ro","nosuid","nodev"]}));
        }
        Ok(())
    }
    pub(crate) fn child(&self, volume: &Path) -> io::Result<Child> {
        self.validate()?;
        use std::os::unix::ffi::OsStrExt;
        let directories = DIRECTORIES
            .iter()
            .map(|(_, name)| {
                CString::new(volume.join("native").join(name).as_os_str().as_bytes())
                    .map_err(io::Error::other)
            })
            .collect::<io::Result<Vec<_>>>()?;
        let mut entries = Vec::new();
        for entry in &self.entries {
            let target = CString::new(
                volume
                    .join("native")
                    .join(DIRECTORIES[entry.directory].1)
                    .join(&entry.name)
                    .as_os_str()
                    .as_bytes(),
            )
            .map_err(io::Error::other)?;
            entries.push((
                ChildMount::new(target.clone(), entry.sealed.as_raw_fd(), entry.bytes),
                target,
                entry.mode,
            ));
        }
        Ok(Child {
            directories,
            entries,
        })
    }
}
pub(crate) struct Child {
    directories: Vec<CString>,
    entries: Vec<(ChildMount, CString, u32)>,
}
impl Child {
    pub(crate) fn count_inodes(
        &self,
        count: &mut crate::package_candidate_runtime::Inodes,
    ) -> io::Result<()> {
        count.directories(self.directories.len())?;
        for (entry, _, _) in &self.entries {
            entry.count_runtime_file(count)?;
        }
        Ok(())
    }
    pub(crate) fn copy(&self) -> io::Result<()> {
        for directory in &self.directories {
            if unsafe { libc::mkdir(directory.as_ptr(), 0o700) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        for (copy, target, mode) in &self.entries {
            copy.copy()?;
            if unsafe { libc::chmod(target.as_ptr(), *mode) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        for directory in &self.directories {
            if unsafe { libc::chmod(directory.as_ptr(), 0o500) } != 0 {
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
            let path = std::env::temp_dir().join(format!(
                "elysium-hooks-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn hook(&self, directory: usize, name: &str, bytes: &[u8], mode: u32) {
            let path = self
                .0
                .join(DIRECTORIES[directory].0.trim_start_matches('/'))
                .join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn snapshots_both_directories_hidden_and_nonexecutable_entries_without_aliasing_source() {
        let f = Fixture::new();
        f.hook(0, "same", b"#!/bin/sh\nexit 41\n", 0o700);
        f.hook(1, "same", b"#!/bin/sh\nexit 42\n", 0o755);
        f.hook(0, ".hidden", b"hidden", 0o600);
        let hooks = Hooks::capture(&f.0).unwrap();
        assert_eq!(hooks.report.files.len(), 3);
        assert_eq!(hooks.report.source_directories_present, [true, true]);
        assert!(hooks.entries[0].sealed.set_len(0).is_err());
        let first = &hooks.entries[0];
        let mut original = vec![0; first.bytes as usize];
        first.sealed.read_exact_at(&mut original, 0).unwrap();
        f.hook(0, ".hidden", b"changed", 0o600);
        let mut unchanged = vec![0; first.bytes as usize];
        first.sealed.read_exact_at(&mut unchanged, 0).unwrap();
        assert_eq!(original, unchanged);
        let volume = f.0.join("volume");
        fs::create_dir_all(volume.join("native")).unwrap();
        hooks.child(&volume).unwrap().copy().unwrap();
        assert_eq!(
            fs::read(volume.join("native/hooks-lib/same")).unwrap(),
            b"#!/bin/sh\nexit 42\n"
        );
        assert_eq!(
            fs::metadata(volume.join("native/hooks-etc/.hidden"))
                .unwrap()
                .mode()
                & 0o777,
            0o400
        );
        let mut profile = json!({"mounts":[]});
        hooks.apply(&mut profile, &volume).unwrap();
        assert_eq!(profile["mounts"].as_array().unwrap().len(), 2);
        assert!(hooks.apply(&mut profile, &volume).is_err());
    }
    #[test]
    fn missing_directories_get_empty_readonly_views_and_wrong_ownership_context_is_refused() {
        let f = Fixture::new();
        let mut hooks = Hooks::capture(&f.0).unwrap();
        assert!(hooks.report.files.is_empty());
        assert_eq!(hooks.report.source_directories_present, [false, false]);
        let volume = f.0.join("volume");
        fs::create_dir_all(volume.join("native")).unwrap();
        hooks.child(&volume).unwrap().copy().unwrap();
        for (_, name) in DIRECTORIES {
            assert_eq!(
                fs::read_dir(volume.join("native").join(name))
                    .unwrap()
                    .count(),
                0
            );
        }
        hooks.owner += 1;
        assert!(hooks.validate().is_err());
    }
    #[test]
    fn refuses_links_special_entries_writable_hooks_and_excess_count() {
        for kind in 0..5 {
            let f = Fixture::new();
            f.hook(0, "hook", b"#!/bin/sh\n", 0o700);
            let path = f.0.join("etc/apk/commit_hooks.d/hook");
            match kind {
                0 => {
                    fs::remove_file(&path).unwrap();
                    std::os::unix::fs::symlink("/tmp/other", &path).unwrap();
                }
                1 => {
                    fs::hard_link(&path, path.with_file_name("alias")).unwrap();
                }
                2 => {
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o722)).unwrap();
                }
                3 => {
                    fs::remove_file(&path).unwrap();
                    let path = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
                    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
                }
                _ => {
                    for n in 0..MAX_FILES {
                        f.hook(0, &format!("hook{n}"), b"", 0o600);
                    }
                }
            }
            assert!(Hooks::capture(&f.0).is_err());
        }
    }
    #[test]
    fn refuses_directory_alias_and_aggregate_byte_overflow() {
        let f = Fixture::new();
        fs::create_dir_all(f.0.join("etc/apk")).unwrap();
        std::os::unix::fs::symlink("/tmp", f.0.join("etc/apk/commit_hooks.d")).unwrap();
        assert!(Hooks::capture(&f.0).is_err());
        let f = Fixture::new();
        for n in 0..5 {
            f.hook(0, &format!("hook{n}"), &vec![b'x'; 1024 * 1024], 0o600);
        }
        assert!(Hooks::capture(&f.0).is_err());
    }

    #[test]
    fn streamed_source_capture_keeps_original_boundaries_and_snapshots() {
        use std::io::Write;
        use std::os::unix::fs::FileExt;
        for length in [0usize, 1, 8191, 8192, 8193, 1024 * 1024] {
            let fixture = Fixture::new();
            fixture.hook(0, "large", b"x", 0o600);
            let path = fixture.0.join("etc/apk/commit_hooks.d/large");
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
            let captured = Hooks::capture(&fixture.0).unwrap();
            let (sealed, hash) = (
                &captured.entries[0].sealed,
                captured.report.files[0].sha256.clone(),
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
    fn native_remaining_budget_keeps_empty_hooks_and_original_four_mib_limit() {
        let fixture = Fixture::new();
        fixture.hook(0, "empty", b"", 0o600);
        let hooks = Hooks::capture_up_to(&fixture.0, 0).unwrap();
        assert_eq!(hooks.report.total_bytes, 0);
        assert_eq!(hooks.report.files.len(), 1);
        drop(hooks);
        fixture.hook(1, "positive", b"Z", 0o600);
        let handles = std::fs::read_dir("/proc/self/fd").unwrap().count();
        assert!(Hooks::capture_up_to(&fixture.0, 0).is_err());
        assert_eq!(std::fs::read_dir("/proc/self/fd").unwrap().count(), handles);
        assert_eq!(
            Hooks::capture_up_to(&fixture.0, 1)
                .unwrap()
                .report
                .total_bytes,
            1
        );
        let oversized = Fixture::new();
        let bytes = vec![b'Z'; 1024 * 1024];
        for i in 0..5 {
            oversized.hook(0, &format!("hook-{i}"), &bytes, 0o600);
        }
        assert!(Hooks::capture_up_to(&oversized.0, u64::MAX).is_err());
    }
}
