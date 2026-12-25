//! Exact frozen public-function tree, copied only from original Shell seals.
use super::Shell;
use crate::package_candidate_inputs::{ChildMount, open};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    ffi::CString,
    fs::{self, File},
    io,
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Path, PathBuf},
};

pub(crate) const DESTINATION: &str = "/lib/functions";
pub(crate) const NAME: &str = "shell-function-directory";
pub(crate) const SNAPSHOT: &str = "/candidate-apk-tools/shell-function-directory";
const DIRECTORIES: [&str; 2] = [DESTINATION, "/lib/functions/fsck"];
const ROOT_NAMES: [&str; 11] = [
    "caldata.sh",
    "fsck",
    "ipv4.sh",
    "leds.sh",
    "migrations.sh",
    "network.sh",
    "preinit.sh",
    "procd.sh",
    "service.sh",
    "system.sh",
    "uci-defaults.sh",
];
fn invalid() -> io::Error {
    io::Error::other("unsupported candidate function directory")
}
fn names(file: &File, expected: &[&str]) -> io::Result<()> {
    let m = file.metadata()?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o7022 != 0 {
        return Err(invalid());
    }
    let mut actual = BTreeSet::new();
    for entry in
        fs::read_dir(format!("/proc/self/fd/{}", file.as_raw_fd()))?.take(expected.len() + 1)
    {
        let name = entry?.file_name();
        let name = name.to_str().ok_or_else(invalid)?;
        if !expected.contains(&name) || !actual.insert(name.to_owned()) {
            return Err(invalid());
        }
    }
    if actual.len() != expected.len() {
        return Err(invalid());
    }
    Ok(())
}
fn originals(root: &Path) -> io::Result<[File; 2]> {
    let directories = [open(root, DIRECTORIES[0])?, open(root, DIRECTORIES[1])?];
    names(&directories[0], &ROOT_NAMES)?;
    names(&directories[1], &["e2fsck.sh"])?;
    Ok(directories)
}
pub(crate) struct Guard {
    root: PathBuf,
    directories: [File; 2],
    owner: u32,
}
impl Guard {
    pub(crate) fn capture(root: &Path) -> io::Result<Self> {
        let value = Self {
            root: root.into(),
            directories: originals(root)?,
            owner: std::process::id(),
        };
        value.validate()?;
        Ok(value)
    }
    pub(crate) fn validate(&self) -> io::Result<()> {
        if self.owner != std::process::id() {
            return Err(invalid());
        }
        for (held, named) in self.directories.iter().zip(originals(&self.root)?) {
            let a = held.metadata()?;
            let b = named.metadata()?;
            if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
                return Err(invalid());
            }
        }
        Ok(())
    }
    pub(crate) fn child(&self, shell: &Shell, volume: &Path) -> io::Result<Child> {
        self.validate()?;
        let root = volume.join("native").join(NAME);
        let directories = [cstring(&root)?, cstring(&root.join("fsck"))?];
        let mut entries = Vec::new();
        for entry in &shell.entries {
            if let Some(relative) = relative(entry.report.destination) {
                let target = cstring(&root.join(relative))?;
                entries.push((
                    ChildMount::new(target.clone(), entry.file.as_raw_fd(), entry.report.bytes),
                    target,
                    entry.report.mode,
                ));
            }
        }
        if entries.len() != 11 {
            return Err(invalid());
        }
        Ok(Child {
            directories,
            entries,
        })
    }
}
fn cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)
}
fn relative(destination: &str) -> Option<&str> {
    destination.strip_prefix("/lib/functions/")
}
pub(super) fn copy_count(destination: &str) -> u64 {
    1 + u64::from(relative(destination).is_some())
}
pub(crate) fn bytes(shell: &Shell) -> u64 {
    shell
        .entries
        .iter()
        .filter(|e| relative(e.report.destination).is_some())
        .map(|e| e.report.bytes)
        .sum()
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub scope: &'static str,
    pub destination: &'static str,
    pub snapshot: &'static str,
    pub files: Vec<String>,
    pub directory_count: usize,
    pub copied_bytes: u64,
    pub readonly: bool,
    pub can_execute: bool,
}
pub(crate) fn report(shell: &Shell) -> Report {
    Report {
        scope: "sealedBaselineFunctionDirectoryOnly",
        destination: DESTINATION,
        snapshot: SNAPSHOT,
        files: shell
            .entries
            .iter()
            .filter_map(|e| relative(e.report.destination).map(str::to_owned))
            .collect(),
        directory_count: 2,
        copied_bytes: bytes(shell),
        readonly: true,
        can_execute: false,
    }
}
pub(crate) struct Child {
    directories: [CString; 2],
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
        for (entry, target, mode) in &self.entries {
            entry.copy()?;
            if unsafe { libc::chmod(target.as_ptr(), *mode) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        for directory in self.directories.iter().rev() {
            if unsafe { libc::chmod(directory.as_ptr(), 0o500) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}
pub(crate) fn verify_mounted() -> io::Result<()> {
    for (destination, source, expected) in [
        (
            DESTINATION.to_owned(),
            SNAPSHOT.to_owned(),
            ROOT_NAMES.as_slice(),
        ),
        (
            format!("{DESTINATION}/fsck"),
            format!("{SNAPSHOT}/fsck"),
            ["e2fsck.sh"].as_slice(),
        ),
    ] {
        let target = open(Path::new("/"), &destination)?;
        let snapshot = open(Path::new("/"), &source)?;
        names(&target, expected)?;
        names(&snapshot, expected)?;
        let a = target.metadata()?;
        let b = snapshot.metadata()?;
        if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
            return Err(invalid());
        }
        let path = cstring(Path::new(&destination))?;
        let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
        let required = libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV;
        if unsafe { libc::statvfs(path.as_ptr(), &mut stats) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if stats.f_flag & required != required {
            return Err(invalid());
        }
    }
    Ok(())
}
