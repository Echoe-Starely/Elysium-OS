//! Empty private views for APK disk scripts and unsupported legacy OPKG includes.
//! This does not seal other script bodies or authorize an OPKG lifecycle.
use crate::package_candidate_inputs::open;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    ffi::CString,
    fs::File,
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
};

pub(crate) const DESTINATION: &str = "/lib/apk/exec";
pub(crate) const LEGACY_DESTINATION: &str = "/usr/lib/opkg";
#[derive(Clone, Copy)]
struct Entry {
    destination: &'static str,
    name: &'static str,
    snapshot: &'static str,
}
const APK: Entry = Entry {
    destination: DESTINATION,
    name: "script-exec",
    snapshot: "/candidate-apk-tools/script-exec",
};
const LEGACY: Entry = Entry {
    destination: LEGACY_DESTINATION,
    name: "legacy-opkg",
    snapshot: "/candidate-apk-tools/legacy-opkg",
};
fn invalid() -> io::Error {
    io::Error::other("unsupported candidate disk script fallback")
}
fn empty(file: &File) -> io::Result<()> {
    let m = file.metadata()?;
    if !m.is_dir()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o7022 != 0
        || std::fs::read_dir(format!("/proc/self/fd/{}", file.as_raw_fd()))?
            .next()
            .transpose()?
            .is_some()
    {
        return Err(invalid());
    }
    Ok(())
}
fn original(root: &Path, entry: Entry) -> io::Result<Option<File>> {
    match open(root, entry.destination) {
        Ok(file) => {
            empty(&file)?;
            Ok(Some(file))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub destination: &'static str,
    pub snapshot: &'static str,
    pub source_directory_present: bool,
    pub disk_fallback_blocked: bool,
    pub can_execute: bool,
}
pub(crate) struct Guard {
    entry: Entry,
    root: PathBuf,
    source: Option<File>,
    owner: u32,
}
impl Guard {
    pub(crate) fn capture(root: &Path) -> io::Result<Self> {
        Self::capture_entry(root, APK)
    }
    pub(crate) fn capture_legacy(root: &Path) -> io::Result<Self> {
        Self::capture_entry(root, LEGACY)
    }
    fn capture_entry(root: &Path, entry: Entry) -> io::Result<Self> {
        let value = Self {
            entry,
            root: root.into(),
            source: original(root, entry)?,
            owner: std::process::id(),
        };
        value.validate_source()?;
        Ok(value)
    }
    pub(crate) fn validate(&self) -> io::Result<()> {
        if self.owner != std::process::id() {
            return Err(invalid());
        }
        Ok(())
    }
    // Only before publication. ujail may create the previously absent empty
    // mountpoint in the candidate. Post-execution checks retain the original
    // policy, not the source pathname; execution admission also verifies the
    // original full candidate baseline before launching the payload.
    fn validate_source(&self) -> io::Result<()> {
        self.validate()?;
        match (&self.source, original(&self.root, self.entry)?) {
            (None, None) => Ok(()),
            (Some(a), Some(b)) => {
                let a = a.metadata()?;
                let b = b.metadata()?;
                if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
                    return Err(invalid());
                }
                Ok(())
            }
            _ => Err(invalid()),
        }
    }
    pub(crate) fn report(&self) -> Report {
        Report {
            destination: self.entry.destination,
            snapshot: self.entry.snapshot,
            source_directory_present: self.source.is_some(),
            disk_fallback_blocked: true,
            can_execute: false,
        }
    }
    pub(crate) fn apply(&self, profile: &mut Value, volume: &Path) -> io::Result<()> {
        self.validate_source()?;
        let mounts = profile["mounts"].as_array_mut().ok_or_else(invalid)?;
        if mounts
            .iter()
            .any(|m| m["destination"] == self.entry.destination)
        {
            return Err(invalid());
        }
        mounts.push(json!({"destination":self.entry.destination,"source":volume.join("native").join(self.entry.name),"type":"bind","options":["bind","ro","nosuid","nodev","noexec"]}));
        Ok(())
    }
    pub(crate) fn child(&self, volume: &Path) -> io::Result<Child> {
        self.validate_source()?;
        use std::os::unix::ffi::OsStrExt;
        Ok(Child {
            target: CString::new(
                volume
                    .join("native")
                    .join(self.entry.name)
                    .as_os_str()
                    .as_bytes(),
            )
            .map_err(io::Error::other)?,
        })
    }
}
pub(crate) struct Child {
    target: CString,
}
impl Child {
    pub(crate) fn count_inodes(
        &self,
        count: &mut crate::package_candidate_runtime::Inodes,
    ) -> io::Result<()> {
        count.directories(1)
    }
    pub(crate) fn copy(&self) -> io::Result<()> {
        if unsafe { libc::mkdir(self.target.as_ptr(), 0o500) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
pub(crate) fn verify_mounted() -> io::Result<()> {
    verify_entry(APK)?;
    verify_entry(LEGACY)
}
fn verify_entry(entry: Entry) -> io::Result<()> {
    let target = std::fs::symlink_metadata(entry.destination)?;
    let source = std::fs::symlink_metadata(entry.snapshot)?;
    if !target.is_dir()
        || !source.is_dir()
        || (target.dev(), target.ino()) != (source.dev(), source.ino())
        || std::fs::read_dir(entry.destination)?
            .next()
            .transpose()?
            .is_some()
    {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        sync::atomic::{AtomicUsize, Ordering},
    };
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!(
                "elysium-script-exec-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(root.join("lib/apk")).unwrap();
            Self(root)
        }
        fn path(&self) -> PathBuf {
            self.0.join("lib/apk/exec")
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn absent_or_empty_source_is_pinned_and_changes_are_refused() {
        let f = Fixture::new();
        let absent = Guard::capture(&f.0).unwrap();
        assert!(!absent.report().source_directory_present);
        fs::create_dir(f.path()).unwrap();
        assert!(absent.validate_source().is_err());
        // The launcher-created mountpoint is allowed after execution, while
        // republishing the original selection remains refused.
        absent.validate().unwrap();
        let guard = Guard::capture(&f.0).unwrap();
        assert!(guard.report().source_directory_present);
        assert_eq!(
            unsafe { libc::fcntl(guard.source.as_ref().unwrap().as_raw_fd(), libc::F_GETFD) },
            libc::FD_CLOEXEC
        );
        fs::write(f.path().join("unexpected"), b"script").unwrap();
        assert!(guard.validate_source().is_err());
        fs::remove_file(f.path().join("unexpected")).unwrap();
        guard.validate_source().unwrap();
        fs::rename(f.path(), f.0.join("old-exec")).unwrap();
        fs::create_dir(f.path()).unwrap();
        assert!(guard.validate_source().is_err());
    }
    #[test]
    fn refuses_aliases_files_nonempty_directories_and_unsafe_permissions() {
        for case in 0..5 {
            let f = Fixture::new();
            match case {
                0 => std::os::unix::fs::symlink("/tmp", f.path()).unwrap(),
                1 => {
                    fs::write(f.path(), b"not a directory").unwrap();
                }
                _ => {
                    fs::create_dir(f.path()).unwrap();
                    match case {
                        2 => fs::write(f.path().join(".hidden-script"), b"unexpected").unwrap(),
                        3 => fs::set_permissions(f.path(), fs::Permissions::from_mode(0o777))
                            .unwrap(),
                        _ => fs::set_permissions(f.path(), fs::Permissions::from_mode(0o4755))
                            .unwrap(),
                    }
                }
            }
            assert!(Guard::capture(&f.0).is_err(), "case {case}");
        }
    }
    #[test]
    fn publishes_fixed_readonly_noexec_view_and_rejects_collisions_or_owner_change() {
        let f = Fixture::new();
        let mut guard = Guard::capture(&f.0).unwrap();
        let mut profile = json!({"mounts":[]});
        guard.apply(&mut profile, Path::new("/volume")).unwrap();
        assert_eq!(
            profile["mounts"],
            json!([{"destination":DESTINATION,"source":"/volume/native/script-exec","type":"bind","options":["bind","ro","nosuid","nodev","noexec"]}])
        );
        assert!(guard.apply(&mut profile, Path::new("/volume")).is_err());
        guard.owner += 1;
        assert!(guard.child(Path::new("/volume")).is_err());
    }
    #[test]
    fn legacy_opkg_view_refuses_existing_scripts_aliases_and_replaced_sources() {
        for case in 0..7 {
            let f = Fixture::new();
            let destination = f.0.join("usr/lib/opkg");
            fs::create_dir_all(destination.parent().unwrap()).unwrap();
            let absent = Guard::capture_legacy(&f.0).unwrap();
            assert!(!absent.report().source_directory_present);
            assert_eq!(absent.report().destination, LEGACY_DESTINATION);
            if case == 0 {
                let volume = f.0.join("volume");
                fs::create_dir_all(volume.join("native")).unwrap();
                absent.child(&volume).unwrap().copy().unwrap();
                let mut profile = json!({"mounts":[]});
                absent.apply(&mut profile, &volume).unwrap();
                assert_eq!(profile["mounts"][0]["destination"], LEGACY_DESTINATION);
                assert_eq!(
                    profile["mounts"][0]["source"],
                    json!(volume.join("native/legacy-opkg"))
                );
                assert_eq!(
                    profile["mounts"][0]["options"],
                    json!(["bind", "ro", "nosuid", "nodev", "noexec"])
                );
                assert!(
                    fs::read_dir(volume.join("native/legacy-opkg"))
                        .unwrap()
                        .next()
                        .is_none()
                );
                fs::create_dir(&destination).unwrap();
                assert!(absent.apply(&mut json!({"mounts":[]}), &volume).is_err());
                let empty = Guard::capture_legacy(&f.0).unwrap();
                assert!(empty.report().source_directory_present);
                fs::rename(&destination, destination.with_extension("old")).unwrap();
                fs::create_dir(&destination).unwrap();
                assert!(empty.child(&volume).is_err());
                continue;
            }
            if case == 1 {
                std::os::unix::fs::symlink("/tmp", &destination).unwrap();
            } else if case == 2 {
                fs::write(&destination, b"not a directory").unwrap();
            } else {
                fs::create_dir(&destination).unwrap();
                match case {
                    3 => fs::create_dir(destination.join("info")).unwrap(),
                    4 => fs::write(destination.join(".hidden"), b"legacy").unwrap(),
                    5 => fs::set_permissions(&destination, fs::Permissions::from_mode(0o777))
                        .unwrap(),
                    _ => fs::set_permissions(&destination, fs::Permissions::from_mode(0o4755))
                        .unwrap(),
                }
            }
            assert!(Guard::capture_legacy(&f.0).is_err(), "case {case}");
        }
    }
    #[test]
    fn creates_only_empty_private_view_and_refuses_reuse() {
        let f = Fixture::new();
        let volume = f.0.join("volume");
        fs::create_dir_all(volume.join("native")).unwrap();
        let guard = Guard::capture(&f.0).unwrap();
        let child = guard.child(&volume).unwrap();
        child.copy().unwrap();
        let target = volume.join("native/script-exec");
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o7777, 0o500);
        assert!(fs::read_dir(target).unwrap().next().is_none());
        assert!(child.copy().is_err());
        assert!(!f.path().exists());
    }
}
