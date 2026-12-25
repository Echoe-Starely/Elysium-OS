//! Original-baseline APK closure and BusyBox execution images.
//! Commit hooks, two interpreter selectors and fifteen shell entries/includes and their fixed function directory are sealed; other scripts and
//! ujail remain outside this file-image protection.
//! No caller-selected paths, loader configuration, expected hashes or commands.
use crate::{
    package_candidate_hooks as hooks,
    package_candidate_inputs::{ChildMount, open, seal_source},
    package_candidate_selectors as selectors, package_candidate_shell as shell,
    package_workload_handoff::Context,
};
use serde::Serialize;
use serde_json::{Value, json};
#[cfg(test)]
use sha2::{Digest, Sha256};
#[cfg(test)]
use std::os::unix::fs::FileExt;
use std::{
    collections::BTreeSet,
    ffi::CString,
    fs::File,
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
};

pub const DESTINATION: &str = "/candidate-apk-tools";
pub const LOADER: &str = "/candidate-apk-tools/libc.so";
pub const APK: &str = "/candidate-apk-tools/apk";
const INTERPRETER: &str = "/lib/ld-musl-x86_64.so.1";
const MAX_BYTES: u64 = 8 * 1024 * 1024;
const SEALS: i32 = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
// Frozen platform paths. Resolve no symlinks from the mutable candidate.
const SOURCES: [(&str, &str); 6] = [
    ("apk", "/usr/bin/apk"),
    ("libc.so", "/lib/libc.so"),
    ("libmbedcrypto.so.16", "/usr/lib/libmbedcrypto.so.3.6.6"),
    ("libz.so.1", "/usr/lib/libz.so.1.3.1"),
    ("libgcc_s.so.1", "/lib/libgcc_s.so.1"),
    ("busybox", "/bin/busybox"),
];
const BINDINGS: [(&str, &str); 3] = [
    ("/bin/busybox", "busybox"),
    ("/lib/libc.so", "libc.so"),
    ("/lib/libgcc_s.so.1", "libgcc_s.so.1"),
];
// Mount ancestors before their protected descendants. These are RW directory
// views of the same candidate, not copies or readonly package destinations.
pub(crate) const ANCHORS: [&str; 11] = [
    "/bin",
    "/lib",
    "/etc",
    "/etc/apk",
    "/lib/apk",
    "/lib/functions",
    "/lib/config",
    "/usr",
    "/usr/lib",
    "/usr/share",
    "/usr/share/libubox",
];
// Frozen package destinations must not replace the launcher's private mounts,
// package state, or any execution image/include mounted readonly below. Shared
// directory ancestors remain valid package metadata, but a file/symlink at an
// ancestor would replace the protected subtree and must be refused.
pub(crate) fn validate_payload_path(path: &str, directory: bool) -> io::Result<()> {
    fn below(path: &str, prefix: &str) -> bool {
        path == prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|s| s.starts_with('/'))
    }
    let conflicts = |protected: &str| {
        let protected = protected.trim_start_matches('/');
        below(path, protected) || (!directory && below(protected, path))
    };
    if path
        .split('/')
        .next()
        .is_some_and(|p| p.starts_with("candidate-apk-"))
        || [
            "packages",
            "plan.json",
            "proc",
            "sys",
            "dev",
            "lib/apk/db",
            crate::package_candidate_script_exec::DESTINATION,
            crate::package_candidate_script_exec::LEGACY_DESTINATION,
            crate::package_candidate_script_policy::INIT_DESTINATION,
            shell::FUNCTION_DIRECTORY,
        ]
        .iter()
        .any(|p| conflicts(p))
        || BINDINGS.iter().any(|(path, _)| conflicts(path))
        || shell::SOURCES.iter().any(|(path, _)| conflicts(path))
        || hooks::DIRECTORIES.iter().any(|(path, _)| conflicts(path))
        || selectors::SELECTORS
            .iter()
            .any(|(parent, name, _, _)| conflicts(&format!("{parent}/{name}")))
    {
        return Err(io::Error::other(
            "target payload overlaps protected candidate destination",
        ));
    }
    Ok(())
}
fn invalid() -> io::Error {
    io::Error::other("unsupported candidate APK startup closure")
}
fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}
fn range(bytes: &[u8], at: u64, len: u64) -> io::Result<&[u8]> {
    let end = at
        .checked_add(len)
        .filter(|n| *n <= bytes.len() as u64)
        .ok_or_else(invalid)?;
    Ok(&bytes[at as usize..end as usize])
}
fn string(table: &[u8], at: u64) -> io::Result<String> {
    let tail = table
        .get(usize::try_from(at).map_err(|_| invalid())?..)
        .ok_or_else(invalid)?;
    let end = tail
        .iter()
        .position(|b| *b == 0)
        .filter(|n| *n > 0 && *n <= 256)
        .ok_or_else(invalid)?;
    let value = std::str::from_utf8(&tail[..end]).map_err(|_| invalid())?;
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
    {
        return Err(invalid());
    }
    Ok(value.into())
}
#[derive(Debug, PartialEq)]
pub(crate) struct Elf {
    pub(crate) interpreter: bool,
    pub(crate) needed: BTreeSet<String>,
}
// Bounded ELF64/x86-64 parser; never invokes ldd or a candidate executable.
pub(crate) fn elf(bytes: &[u8]) -> io::Result<Elf> {
    if bytes.len() < 64
        || &bytes[..7] != b"\x7fELF\x02\x01\x01"
        || ![2, 3].contains(&u16::from_le_bytes(bytes[16..18].try_into().unwrap()))
        || u16::from_le_bytes(bytes[18..20].try_into().unwrap()) != 62
        || u16::from_le_bytes(bytes[52..54].try_into().unwrap()) != 64
        || u16::from_le_bytes(bytes[54..56].try_into().unwrap()) != 56
    {
        return Err(invalid());
    }
    let at = u64_at(bytes, 32);
    let count = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as u64;
    if at < 64 || count == 0 || count > 64 {
        return Err(invalid());
    }
    let headers = range(bytes, at, count * 56)?;
    let mut loads = Vec::new();
    let mut dynamic = None;
    let mut dynamic_location = None;
    let mut interpreter = false;
    for header in headers.chunks_exact(56) {
        let kind = u32::from_le_bytes(header[..4].try_into().unwrap());
        let offset = u64_at(header, 8);
        let size = u64_at(header, 32);
        let data = range(bytes, offset, size)?;
        match kind {
            1 => {
                if size > u64_at(header, 40) {
                    return Err(invalid());
                }
                let address = u64_at(header, 16);
                address.checked_add(size).ok_or_else(invalid)?;
                loads.push((address, offset, size));
            }
            2 => {
                if dynamic.is_some() || size == 0 || !size.is_multiple_of(16) || size > 16384 {
                    return Err(invalid());
                }
                dynamic = Some(data);
                dynamic_location = Some((u64_at(header, 16), offset, size));
            }
            3 => {
                if interpreter || data != format!("{INTERPRETER}\0").as_bytes() {
                    return Err(invalid());
                }
                interpreter = true;
            }
            _ => {}
        }
    }
    if loads.is_empty() {
        return Err(invalid());
    }
    // PT_DYNAMIC is consumed by virtual address by the loader. Ensure the
    // parser inspects exactly the same file-backed tags, without ambiguity.
    let (address, offset, size) = dynamic_location.ok_or_else(invalid)?;
    let locations = loads
        .iter()
        .filter_map(|(start, file, len)| {
            let relative = address.checked_sub(*start)?;
            (relative.checked_add(size)? <= *len).then(|| file + relative)
        })
        .collect::<Vec<_>>();
    if locations != [offset] {
        return Err(invalid());
    }
    let mut strtab = None;
    let mut strsz = None;
    let mut indexes = Vec::new();
    let mut terminated = false;
    for entry in dynamic.ok_or_else(invalid)?.chunks_exact(16) {
        let tag = u64_at(entry, 0);
        let value = u64_at(entry, 8);
        match tag {
            0 => {
                terminated = true;
                break;
            }
            1 => {
                if indexes.len() >= 32 {
                    return Err(invalid());
                }
                indexes.push(value);
            }
            5 => {
                if strtab.replace(value).is_some() {
                    return Err(invalid());
                }
            }
            10 => {
                if strsz.replace(value).is_some() {
                    return Err(invalid());
                }
            }
            // No RPATH/RUNPATH, audit objects, filters, or auxiliary loading.
            15 | 29 | 0x6ffffefb | 0x6ffffefc | 0x7ffffffd | 0x7fffffff => return Err(invalid()),
            _ => {}
        }
    }
    if !terminated {
        return Err(invalid());
    }
    let address = strtab.ok_or_else(invalid)?;
    let size = strsz
        .filter(|n| *n > 0 && *n <= 1024 * 1024)
        .ok_or_else(invalid)?;
    let mut tables = loads.iter().filter_map(|(start, offset, len)| {
        let relative = address.checked_sub(*start)?;
        (relative.checked_add(size)? <= *len).then(|| range(bytes, offset + relative, size))
    });
    let table = tables.next().ok_or_else(invalid)??;
    if tables.next().is_some() {
        return Err(invalid());
    }
    let mut needed = BTreeSet::new();
    for index in indexes {
        if !needed.insert(string(table, index)?) {
            return Err(invalid());
        }
    }
    Ok(Elf {
        interpreter,
        needed,
    })
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryReport {
    pub destination: String,
    pub source: String,
    pub bytes: u64,
    pub sha256: String,
    pub needed: BTreeSet<String>,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub baseline_sha256: String,
    pub files: Vec<EntryReport>,
    pub total_bytes: u64,
    pub fixed_bindings: Vec<String>,
    pub commit_hooks: crate::package_candidate_hooks::Report,
    pub anchored_directories: Vec<String>,
    pub selector_bindings: Vec<crate::package_candidate_selectors::Binding>,
    pub shell_entries: Vec<crate::package_candidate_shell::EntryReport>,
    pub function_directory: crate::package_candidate_shell::DirectoryReport,
    pub script_fallback: crate::package_candidate_script_exec::Report,
    pub legacy_opkg: crate::package_candidate_script_exec::Report,
    pub can_execute: bool,
}
struct Entry {
    sealed: File,
    report: EntryReport,
}
pub(crate) struct Native {
    entries: Vec<Entry>,
    root: PathBuf,
    owner: u32,
    report: Report,
    hooks: crate::package_candidate_hooks::Hooks,
    anchors: Vec<File>,
    selectors: crate::package_candidate_selectors::Selectors,
    shell: crate::package_candidate_shell::Shell,
    script_fallback: crate::package_candidate_script_exec::Guard,
    legacy_opkg: crate::package_candidate_script_exec::Guard,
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
impl Native {
    pub(crate) fn capture(
        context: &Context,
        root: &Path,
        inputs: &crate::package_candidate_inputs::Inputs,
    ) -> io::Result<(Self, crate::package_candidate_script_policy::WorkerPolicy)> {
        context.verify_worker()?;
        context.admit_memory()?;
        let baseline = context.verify_candidate_baseline(root)?;
        let value = Self::snapshot(root, &context.plan().digest(), &baseline.manifest_sha256)?;
        let scripts = crate::package_candidate_script_policy::WorkerPolicy::snapshot(
            root,
            context.plan(),
            &baseline.manifest_sha256,
            inputs,
            value.report.commit_hooks.files.clone(),
        )?;
        if context.verify_candidate_baseline(root)? != baseline {
            return Err(invalid());
        }
        context.verify_worker()?;
        Ok((value, scripts))
    }
    fn snapshot(root: &Path, plan: &str, baseline: &str) -> io::Result<Self> {
        if !root.is_absolute()
            || root == Path::new("/")
            || !crate::package_transaction::fingerprint(plan)
            || !crate::package_transaction::fingerprint(baseline)
        {
            return Err(invalid());
        }
        let mut anchors = Vec::new();
        for path in ANCHORS {
            let directory = open(root, path)?;
            let metadata = directory.metadata()?;
            if !metadata.is_dir()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o7022 != 0
            {
                return Err(invalid());
            }
            anchors.push(directory);
        }
        let selectors = crate::package_candidate_selectors::Selectors::capture(root)?;
        let mut entries = Vec::new();
        let mut total_bytes = 0u64;
        for (name, source) in SOURCES {
            let file = open(root, source)?;
            let before = file.metadata()?;
            if !before.is_file()
                || before.nlink() != 1
                || before.uid() != unsafe { libc::geteuid() }
                || before.mode() & 0o7022 != 0
                || before.len() < 64
                || before.len() > MAX_BYTES
                || matches!(name, "apk" | "libc.so" | "busybox") && before.mode() & 0o100 == 0
            {
                return Err(invalid());
            }
            total_bytes = total_bytes
                .checked_add(before.len())
                .filter(|n| *n <= MAX_BYTES)
                .ok_or_else(invalid)?;
            let (sealed, sha256) = seal_source(&file, before.len())?;
            if stamp(&before) != stamp(&file.metadata()?)
                || stamp(&before) != stamp(&open(root, source)?.metadata()?)
            {
                return Err(invalid());
            }
            let info = {
                let view = crate::package_candidate_runtime::SealedView::open(
                    &sealed,
                    before.len() as usize,
                )?;
                elf(view.bytes())?
            };
            if info.interpreter != matches!(name, "apk" | "busybox")
                || info
                    .needed
                    .iter()
                    .any(|dependency| !SOURCES.iter().any(|(n, _)| n == dependency))
            {
                return Err(invalid());
            }
            entries.push(Entry {
                sealed,
                report: EntryReport {
                    destination: format!("{DESTINATION}/{name}"),
                    source: source.into(),
                    bytes: before.len(),
                    sha256,
                    needed: info.needed,
                },
            });
        }
        let hooks = crate::package_candidate_hooks::Hooks::capture_up_to(
            root,
            MAX_BYTES.checked_sub(total_bytes).ok_or_else(invalid)?,
        )?;
        total_bytes = total_bytes
            .checked_add(hooks.report().total_bytes)
            .filter(|n| *n <= MAX_BYTES)
            .ok_or_else(invalid)?;
        let shell = crate::package_candidate_shell::Shell::capture_up_to(
            root,
            MAX_BYTES.checked_sub(total_bytes).ok_or_else(invalid)?,
        )?;
        let script_fallback = crate::package_candidate_script_exec::Guard::capture(root)?;
        let legacy_opkg = crate::package_candidate_script_exec::Guard::capture_legacy(root)?;
        total_bytes = total_bytes
            .checked_add(shell.total_bytes())
            .filter(|n| *n <= MAX_BYTES)
            .ok_or_else(invalid)?;
        let report = Report {
            scope: "sealedBaselineNativeAndShellEntriesOnly",
            plan_sha256: plan.into(),
            baseline_sha256: baseline.into(),
            files: entries.iter().map(|e| e.report.clone()).collect(),
            total_bytes,
            fixed_bindings: BINDINGS.iter().map(|(path, _)| (*path).into()).collect(),
            commit_hooks: hooks.report().clone(),
            anchored_directories: ANCHORS.iter().map(|path| (*path).into()).collect(),
            selector_bindings: selectors.bindings(),
            shell_entries: shell.report(),
            function_directory: shell.directory_report(),
            script_fallback: script_fallback.report(),
            legacy_opkg: legacy_opkg.report(),
            can_execute: false,
        };
        let value = Self {
            entries,
            root: root.into(),
            owner: std::process::id(),
            report,
            hooks,
            anchors,
            selectors,
            shell,
            script_fallback,
            legacy_opkg,
        };
        value.validate(plan)?;
        Ok(value)
    }
    pub(crate) fn apply(&self, profile: &mut Value, volume: &Path) -> io::Result<()> {
        self.validate(&self.report.plan_sha256)?;
        let mounts = profile["mounts"].as_array_mut().ok_or_else(invalid)?;
        for destination in ANCHORS {
            if mounts
                .iter()
                .any(|mount| mount["destination"] == destination)
            {
                return Err(invalid());
            }
        }
        for destination in ANCHORS {
            // Preserve the symlink-node mounts installed before ujail. The
            // remaining ancestors have no pre-installed nested mounts.
            let view = crate::package_candidate_selectors::VIEWS
                .iter()
                .find(|(path, _)| *path == destination);
            let readonly = destination == crate::package_candidate_shell::FUNCTION_DIRECTORY;
            let (operation, source) = if readonly {
                ("bind", volume.join("native/shell-function-directory"))
            } else {
                match view {
                    Some((_, name)) => ("rbind", volume.join(name)),
                    None => ("bind", self.root.join(destination.trim_start_matches('/'))),
                }
            };
            let access = if readonly { "ro" } else { "rw" };
            mounts.push(json!({"destination":destination,"source":source,"type":"bind","options":[operation,access,"nosuid","nodev"]}));
        }
        for (destination, name) in BINDINGS {
            if mounts
                .iter()
                .any(|mount| mount["destination"] == destination)
            {
                return Err(invalid());
            }
            mounts.push(json!({"destination":destination,"source":volume.join("native").join(name),"type":"bind","options":["bind","ro","nosuid","nodev"]}));
        }
        self.hooks.apply(profile, volume)?;
        self.shell.apply(profile, volume)?;
        self.script_fallback.apply(profile, volume)?;
        self.legacy_opkg.apply(profile, volume)
    }
    pub(crate) fn report(&self) -> &Report {
        &self.report
    }
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }
    pub(crate) fn validate_root(&self, root: &Path) -> io::Result<()> {
        if self.root != root {
            return Err(invalid());
        }
        Ok(())
    }
    pub(crate) fn validate(&self, plan: &str) -> io::Result<()> {
        if self.owner != std::process::id() || self.report.plan_sha256 != plan {
            return Err(invalid());
        }
        for (directory, path) in self.anchors.iter().zip(ANCHORS) {
            let pinned = directory.metadata()?;
            let named = open(&self.root, path)?.metadata()?;
            if !pinned.is_dir()
                || !named.is_dir()
                || (pinned.dev(), pinned.ino()) != (named.dev(), named.ino())
            {
                return Err(invalid());
            }
        }
        for entry in &self.entries {
            if entry.sealed.metadata()?.len() != entry.report.bytes
                || unsafe { libc::fcntl(entry.sealed.as_raw_fd(), libc::F_GET_SEALS) } != SEALS
            {
                return Err(invalid());
            }
        }
        self.selectors.validate(&self.root)?;
        self.shell.validate()?;
        self.script_fallback.validate()?;
        self.legacy_opkg.validate()?;
        self.hooks.validate()
    }
    pub(crate) fn child(&self, volume: &Path) -> io::Result<Child> {
        self.validate(&self.report.plan_sha256)?;
        use std::os::unix::ffi::OsStrExt;
        let directory = volume.join("native");
        let root = CString::new(directory.as_os_str().as_bytes()).map_err(io::Error::other)?;
        let mut entries = Vec::new();
        for (entry, (name, _)) in self.entries.iter().zip(SOURCES) {
            let target = CString::new(directory.join(name).as_os_str().as_bytes())
                .map_err(io::Error::other)?;
            entries.push((
                ChildMount::new(target.clone(), entry.sealed.as_raw_fd(), entry.report.bytes),
                target,
            ));
        }
        Ok(Child {
            root,
            entries,
            hooks: self.hooks.child(volume)?,
            selectors: self.selectors.child(volume, &self.root)?,
            shell: self.shell.child(volume)?,
            script_fallback: self.script_fallback.child(volume)?,
            legacy_opkg: self.legacy_opkg.child(volume)?,
        })
    }
}
pub(crate) struct Child {
    root: CString,
    entries: Vec<(ChildMount, CString)>,
    hooks: crate::package_candidate_hooks::Child,
    selectors: crate::package_candidate_selectors::Child,
    shell: crate::package_candidate_shell::Child,
    script_fallback: crate::package_candidate_script_exec::Child,
    legacy_opkg: crate::package_candidate_script_exec::Child,
}
impl Child {
    pub(crate) fn count_inodes(
        &self,
        count: &mut crate::package_candidate_runtime::Inodes,
    ) -> io::Result<()> {
        count.directories(1)?;
        for (entry, _) in &self.entries {
            entry.count_runtime_file(count)?;
        }
        self.hooks.count_inodes(count)?;
        self.selectors.count_inodes(count)?;
        self.shell.count_inodes(count)?;
        self.script_fallback.count_inodes(count)?;
        self.legacy_opkg.count_inodes(count)
    }
    pub(crate) fn copy(&self) -> io::Result<()> {
        if unsafe { libc::mkdir(self.root.as_ptr(), 0o700) } != 0 {
            return Err(io::Error::last_os_error());
        }
        for (entry, target) in &self.entries {
            entry.copy()?;
            if unsafe { libc::chmod(target.as_ptr(), 0o500) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        self.hooks.copy()?;
        self.selectors.copy()?;
        self.shell.copy()?;
        self.script_fallback.copy()?;
        self.legacy_opkg.copy()?;
        if unsafe { libc::chmod(self.root.as_ptr(), 0o500) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    pub(crate) fn install_selectors(&self) -> io::Result<()> {
        self.selectors.install()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};
    pub(crate) fn image(interpreter: bool, needed: &[&str]) -> Vec<u8> {
        let mut b = vec![0; 4096];
        b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        b[16..18].copy_from_slice(&3u16.to_le_bytes());
        b[18..20].copy_from_slice(&62u16.to_le_bytes());
        b[32..40].copy_from_slice(&64u64.to_le_bytes());
        b[52..54].copy_from_slice(&64u16.to_le_bytes());
        b[54..56].copy_from_slice(&56u16.to_le_bytes());
        b[56..58].copy_from_slice(&(if interpreter { 3u16 } else { 2u16 }).to_le_bytes());
        b[64..68].copy_from_slice(&1u32.to_le_bytes());
        b[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
        b[96..104].copy_from_slice(&4096u64.to_le_bytes());
        b[104..112].copy_from_slice(&4096u64.to_le_bytes());
        b[120..124].copy_from_slice(&2u32.to_le_bytes());
        b[128..136].copy_from_slice(&512u64.to_le_bytes());
        b[136..144].copy_from_slice(&0x400200u64.to_le_bytes());
        b[152..160].copy_from_slice(&((needed.len() as u64 + 3) * 16).to_le_bytes());
        let mut strings = vec![0];
        let mut tags = Vec::new();
        for name in needed {
            tags.push((1u64, strings.len() as u64));
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
        }
        tags.extend([(5, 0x400400), (10, strings.len() as u64), (0, 0)]);
        for (i, (tag, value)) in tags.into_iter().enumerate() {
            b[512 + i * 16..520 + i * 16].copy_from_slice(&tag.to_le_bytes());
            b[520 + i * 16..528 + i * 16].copy_from_slice(&value.to_le_bytes());
        }
        b[1024..1024 + strings.len()].copy_from_slice(&strings);
        if interpreter {
            let value = format!("{INTERPRETER}\0");
            b[176..180].copy_from_slice(&3u32.to_le_bytes());
            b[184..192].copy_from_slice(&2048u64.to_le_bytes());
            b[208..216].copy_from_slice(&(value.len() as u64).to_le_bytes());
            b[2048..2048 + value.len()].copy_from_slice(value.as_bytes());
        }
        b
    }
    pub(crate) struct Fixture(pub(crate) PathBuf);
    impl Fixture {
        pub(crate) fn new() -> Self {
            Self::under(&std::env::temp_dir())
        }
        fn under(parent: &Path) -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = parent.join(format!(
                "elysium-native-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            let f = Self(root);
            for path in ANCHORS {
                fs::create_dir_all(f.0.join(path.trim_start_matches('/'))).unwrap();
            }
            for (name, source) in SOURCES {
                let needed = if name == "apk" {
                    vec!["libmbedcrypto.so.16", "libz.so.1", "libc.so"]
                } else if matches!(name, "libmbedcrypto.so.16" | "libz.so.1" | "busybox") {
                    vec!["libgcc_s.so.1", "libc.so"]
                } else if name != "libc.so" {
                    vec!["libc.so"]
                } else {
                    vec![]
                };
                f.write(source, &image(matches!(name, "apk" | "busybox"), &needed));
            }
            std::os::unix::fs::symlink("busybox", f.0.join("bin/sh")).unwrap();
            std::os::unix::fs::symlink("libc.so", f.0.join("lib/ld-musl-x86_64.so.1")).unwrap();
            for (path, _) in crate::package_candidate_shell::SOURCES {
                f.write(path, b"# fixture shell\n");
            }
            f
        }
        pub(crate) fn write(&self, source: &str, bytes: &[u8]) {
            let path = self.0.join(source.trim_start_matches('/'));
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        pub(crate) fn runtime_snapshot(&self, plan: &str, baseline: &str) -> io::Result<Native> {
            Native::snapshot(&self.0, plan, baseline)
        }
        fn capture(&self) -> io::Result<Native> {
            Native::snapshot(&self.0, &"a".repeat(64), &"b".repeat(64))
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn prepared_source_heap_refusal_returns_without_aborting() {
        const TEST: &str = "package_candidate_native::tests::prepared_source_heap_refusal_returns_without_aborting";
        crate::package_preparation_heap_tests::verify(
            TEST,
            "originalNativeSnapshotHeapOnly",
            |parent| {
                let f = Fixture::under(parent);
                let mut bytes = image(true, &["libmbedcrypto.so.16", "libz.so.1", "libc.so"]);
                bytes.resize(7 * 1024 * 1024, 0);
                f.write("/usr/bin/apk", &bytes);
                let root = f.0.clone();
                (f, root, "/usr/bin/apk")
            },
            |root| {
                let value = Native::snapshot(root, &"a".repeat(64), &"b".repeat(64))?;
                assert_eq!(value.report.files.len(), 6);
                assert!(value.report.total_bytes <= MAX_BYTES);
                let entry = value
                    .report
                    .files
                    .iter()
                    .find(|e| e.source == "/usr/bin/apk")
                    .unwrap();
                Ok((entry.bytes, entry.sha256.clone()))
            },
        );
    }
    #[test]
    fn streamed_source_capture_avoids_whole_heap_under_data_limit() {
        const TEST: &str = "package_candidate_native::tests::streamed_source_capture_avoids_whole_heap_under_data_limit";
        crate::package_preparation_heap_tests::verify_streamed_data(
            TEST,
            "nativeToolSourceCaptureDataOnly",
            true,
            |parent| {
                let f = Fixture::under(parent);
                let mut bytes = image(true, &["libmbedcrypto.so.16", "libz.so.1", "libc.so"]);
                bytes.resize(7 * 1024 * 1024, 0);
                f.write("/usr/bin/apk", &bytes);
                let root = f.0.clone();
                (f, root, "/usr/bin/apk")
            },
            |root| {
                let value = Native::snapshot(root, &"a".repeat(64), &"b".repeat(64))?;
                assert_eq!(value.report.files.len(), 6);
                assert!(value.report.total_bytes <= MAX_BYTES);
                let entry = value
                    .report
                    .files
                    .iter()
                    .find(|e| e.source == "/usr/bin/apk")
                    .unwrap();
                Ok((entry.bytes, entry.sha256.clone()))
            },
        );
    }
    #[test]
    #[ignore = "requires a disposable OpenWrt guest and its actual memory controller"]
    fn prepared_source_physical_pressure_refuses_and_readmits() {
        const TEST: &str = "package_candidate_native::tests::prepared_source_physical_pressure_refuses_and_readmits";
        crate::package_preparation_heap_tests::verify_physical(
            TEST,
            "streamedNativePreparationSourceMemoryOnly",
            |parent| {
                let f = Fixture::under(parent);
                let mut bytes = image(true, &["libmbedcrypto.so.16", "libz.so.1", "libc.so"]);
                bytes.resize(7 * 1024 * 1024, 0);
                f.write("/usr/bin/apk", &bytes);
                let root = f.0.clone();
                (f, root, "/usr/bin/apk")
            },
            |root| {
                let value = Native::snapshot(root, &"a".repeat(64), &"b".repeat(64))?;
                assert_eq!(value.report.files.len(), 6);
                assert!(value.report.total_bytes <= MAX_BYTES);
                let entry = value
                    .report
                    .files
                    .iter()
                    .find(|e| e.source == "/usr/bin/apk")
                    .unwrap();
                Ok((entry.bytes, entry.sha256.clone()))
            },
        );
    }
    #[test]
    fn runtime_inode_graph_matches_copied_tree_at_capacity_and_one_over() {
        fn walk(path: &Path, counts: &mut [u64; 3]) {
            let meta = fs::symlink_metadata(path).unwrap();
            if meta.is_symlink() {
                counts[2] += 1;
            } else if meta.is_dir() {
                counts[0] += 1;
                for entry in fs::read_dir(path).unwrap() {
                    walk(&entry.unwrap().path(), counts);
                }
            } else {
                assert!(meta.is_file());
                counts[1] += 1;
            }
        }
        fn data(path: &Path, page: u64, totals: &mut [u64; 3]) {
            let meta = fs::symlink_metadata(path).unwrap();
            if meta.is_symlink() {
                let bytes = fs::read_link(path)
                    .unwrap()
                    .as_os_str()
                    .as_encoded_bytes()
                    .len() as u64;
                totals[2] += (bytes + 1).div_ceil(page) * page;
            } else if meta.is_dir() {
                for entry in fs::read_dir(path).unwrap() {
                    data(&entry.unwrap().path(), page, totals);
                }
            } else {
                assert!(meta.is_file());
                totals[0] += meta.len();
                totals[1] += meta.len().div_ceil(page) * page;
            }
        }
        for hooks in [19, 20] {
            let f = Fixture::new();
            for i in 0..hooks {
                f.write(
                    &format!("/etc/apk/commit_hooks.d/test-{i:02}"),
                    b"#!/bin/sh\n",
                );
            }
            let native = f.capture().unwrap();
            let volume = f.0.join("volume");
            fs::create_dir(&volume).unwrap();
            fs::write(volume.join("runner"), b"fixture runner").unwrap();
            let child = native.child(&volume).unwrap();
            let mut planned = crate::package_candidate_runtime::Inodes::default();
            planned.directories(1).unwrap();
            planned.file(b"fixture runner".len() as u64).unwrap();
            child.count_inodes(&mut planned).unwrap();
            // Test-only copy to an ordinary directory independently measures
            // the graph. Production checks the budget before mounting/copying.
            child.copy().unwrap();
            let mut actual = [0; 3];
            walk(&volume, &mut actual);
            assert_eq!(actual, [10, 33 + hooks, 2]);
            assert_eq!(actual.iter().sum::<u64>(), 45 + hooks);
            if hooks == 19 {
                let report = planned.finish().unwrap();
                assert_eq!([report.directories, report.files, report.symlinks], actual);
                assert_eq!(report.required, 64);
                let mut actual_data = [0; 3];
                data(&volume, report.data.page_bytes, &mut actual_data);
                assert_eq!(
                    [
                        report.data.logical_file_bytes,
                        report.data.allocated_file_bytes,
                        report.data.conservative_symlink_bytes
                    ],
                    actual_data
                );
                assert_eq!(report.data.regular_files as u64, actual[1]);
                assert_eq!(report.data.symlinks as u64, actual[2]);
                assert_eq!(
                    report.data.required_data_bytes,
                    actual_data[1] + actual_data[2]
                );
            } else {
                assert!(planned.finish().is_err());
            }
        }
    }
    #[test]
    fn parses_virtual_string_table_and_musl_interpreter_without_execution() {
        let value = elf(&image(true, &["libz.so.1", "libc.so"])).unwrap();
        assert!(value.interpreter);
        assert_eq!(
            value.needed,
            BTreeSet::from(["libc.so".into(), "libz.so.1".into()])
        );
        assert_eq!(elf(&image(false, &[])).unwrap().needed.len(), 0);
    }
    #[test]
    fn rejects_malformed_headers_tables_interpreters_and_dependency_names() {
        let original = image(true, &["libc.so"]);
        for case in 0..14 {
            let mut b = original.clone();
            match case {
                0 => b.truncate(63),
                1 => b[4] = 1,
                2 => b[18] = 3,
                3 => b[32..40].copy_from_slice(&u64::MAX.to_le_bytes()),
                4 => b[96..104].copy_from_slice(&u64::MAX.to_le_bytes()),
                5 => b[104..112].copy_from_slice(&0u64.to_le_bytes()),
                6 => b[152..160].copy_from_slice(&17u64.to_le_bytes()),
                7 => b[2049] = b'x',
                8 => b[536..544].copy_from_slice(&u64::MAX.to_le_bytes()),
                9 => b[520..528].copy_from_slice(&u64::MAX.to_le_bytes()),
                10 => b[560..568].copy_from_slice(&7u64.to_le_bytes()),
                11 => b[1025] = b'/',
                12 => b = image(false, &["libc.so", "libc.so"]),
                _ => b[136..144].copy_from_slice(&0x400800u64.to_le_bytes()),
            }
            assert!(elf(&b).is_err(), "case {case}");
        }
        for size in 0..original.len() {
            assert!(std::panic::catch_unwind(|| elf(&original[..size])).is_ok());
        }
    }
    #[test]
    fn rejects_dynamic_search_auditors_filters_and_auxiliary_loaders() {
        for tag in [15u64, 29, 0x6ffffefb, 0x6ffffefc, 0x7ffffffd, 0x7fffffff] {
            let mut b = image(false, &["libc.so"]);
            b[512..520].copy_from_slice(&tag.to_le_bytes());
            assert!(elf(&b).is_err());
        }
    }
    #[test]
    fn rejects_missing_unknown_dependencies_symlink_paths_permissions_and_limits() {
        for case in 0..9 {
            let f = Fixture::new();
            let path = f.0.join("usr/bin/apk");
            match case {
                0 => fs::remove_file(f.0.join("lib/libc.so")).unwrap(),
                1 => f.write("/usr/bin/apk", &image(true, &["outside.so"])),
                2 => {
                    fs::rename(&path, path.with_extension("real")).unwrap();
                    std::os::unix::fs::symlink("apk.real", &path).unwrap();
                }
                3 => fs::set_permissions(&path, fs::Permissions::from_mode(0o777)).unwrap(),
                4 => fs::hard_link(&path, f.0.join("alias")).unwrap(),
                5 => fs::OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .unwrap()
                    .set_len(MAX_BYTES + 1)
                    .unwrap(),
                6 => f.write("/lib/libc.so", &image(true, &[])),
                7 => {
                    fs::rename(f.0.join("usr"), f.0.join("redirected")).unwrap();
                    std::os::unix::fs::symlink("redirected", f.0.join("usr")).unwrap();
                }
                _ => fs::remove_file(f.0.join("lib/libgcc_s.so.1")).unwrap(),
            }
            assert!(f.capture().is_err(), "case {case}");
        }
    }
    #[test]
    fn seals_original_baseline_bytes_and_binds_plan_process_and_root() {
        let f = Fixture::new();
        let mut native = f.capture().unwrap();
        assert_eq!(native.report.files.len(), 6);
        assert_eq!(
            native.report.total_bytes,
            24576
                + (crate::package_candidate_shell::SOURCES.len() as u64 + 11)
                    * b"# fixture shell\n".len() as u64
        );
        assert!(!native.report.can_execute);
        assert!(native.validate(&"c".repeat(64)).is_err());
        assert!(native.validate_root(&f.0.join("other")).is_err());
        f.write("/usr/bin/apk", b"replaced after capture");
        native.validate(&"a".repeat(64)).unwrap();
        for entry in &native.entries {
            assert_eq!(
                unsafe { libc::fcntl(entry.sealed.as_raw_fd(), libc::F_GETFD) },
                libc::FD_CLOEXEC
            );
            assert!(entry.sealed.write_at(b"tamper", 0).is_err());
            assert!(entry.sealed.set_len(0).is_err());
        }
        let volume = f.0.join("volume");
        fs::create_dir(&volume).unwrap();
        let child = native.child(&volume).unwrap();
        child.copy().unwrap();
        for entry in &native.entries {
            let path = volume
                .join("native")
                .join(entry.report.destination.rsplit('/').next().unwrap());
            let bytes = fs::read(&path).unwrap();
            assert_eq!(format!("{:x}", Sha256::digest(bytes)), entry.report.sha256);
            assert_eq!(fs::metadata(path).unwrap().mode() & 0o7777, 0o500);
        }
        assert!(child.copy().is_err());
        native.owner += 1;
        assert!(native.validate(&"a".repeat(64)).is_err());
    }
    #[test]
    fn fixed_busybox_mounts_reuse_sealed_images_without_mounting_mutable_symlinks() {
        let f = Fixture::new();
        let native = f.capture().unwrap();
        let volume = f.0.join("volume");
        let mut profile = json!({"mounts":[]});
        native.apply(&mut profile, &volume).unwrap();
        assert_eq!(profile["mounts"].as_array().unwrap().len(), 33);
        assert_eq!(native.report.anchored_directories, ANCHORS);
        for (mount, path) in profile["mounts"].as_array().unwrap().iter().zip(ANCHORS) {
            assert_eq!(mount["destination"], path);
            let source = match path {
                "/bin" => volume.join("selector-bin"),
                "/lib" => volume.join("selector-lib"),
                "/lib/functions" => volume.join("native/shell-function-directory"),
                _ => f.0.join(path.trim_start_matches('/')),
            };
            assert_eq!(mount["source"], json!(source));
            let operation = if matches!(path, "/bin" | "/lib") {
                "rbind"
            } else {
                "bind"
            };
            assert_eq!(
                mount["options"],
                json!([
                    operation,
                    if path == "/lib/functions" { "ro" } else { "rw" },
                    "nosuid",
                    "nodev"
                ])
            );
        }
        assert_eq!(
            native.report.fixed_bindings,
            ["/bin/busybox", "/lib/libc.so", "/lib/libgcc_s.so.1"]
        );
        for (mount, (destination, name)) in profile["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .skip(ANCHORS.len())
            .zip(BINDINGS)
        {
            assert_eq!(mount["destination"], destination);
            assert_eq!(mount["source"], json!(volume.join("native").join(name)));
            assert_eq!(mount["options"], json!(["bind", "ro", "nosuid", "nodev"]));
        }
        assert!(native.apply(&mut profile, &volume).is_err());
    }
    #[test]
    fn legacy_opkg_is_empty_and_pinned_without_blocking_apk_metadata_writes() {
        let f = Fixture::new();
        let native = f.capture().unwrap();
        assert_eq!(native.report.legacy_opkg.destination, "/usr/lib/opkg");
        assert!(!native.report.legacy_opkg.source_directory_present);
        f.write("/lib/apk/packages/rpcd.list", b"/etc/init.d/rpcd\n");
        native.validate(&"a".repeat(64)).unwrap();
        let volume = f.0.join("volume");
        native.apply(&mut json!({"mounts":[]}), &volume).unwrap();
        f.write(
            "/usr/lib/opkg/info/rpcd.postinst-pkg",
            b"untrusted include\n",
        );
        assert!(f.capture().is_err());
        assert!(native.apply(&mut json!({"mounts":[]}), &volume).is_err());
        assert!(native.child(&volume).is_err());
    }
    #[test]
    fn refuses_changed_shell_or_loader_selectors_before_capture() {
        for (directory, name, _, _) in crate::package_candidate_selectors::SELECTORS {
            for target in ["/tmp/alternate", "../libc.so", "./busybox", "libgcc_s.so.1"] {
                let f = Fixture::new();
                let path = f.0.join(directory.trim_start_matches('/')).join(name);
                fs::remove_file(&path).unwrap();
                std::os::unix::fs::symlink(target, &path).unwrap();
                assert!(f.capture().is_err());
            }
        }
        let f = Fixture::new();
        f.write("/bin/busybox", &image(false, &["libc.so"]));
        assert!(f.capture().is_err());
    }
    #[test]
    fn refuses_ancestor_aliases_writable_permissions_and_missing_directories() {
        for case in 0..3 {
            let f = Fixture::new();
            let path = f.0.join("etc/apk");
            match case {
                0 => {
                    fs::remove_dir(&path).unwrap();
                    std::os::unix::fs::symlink("/tmp", &path).unwrap();
                }
                1 => fs::set_permissions(&path, fs::Permissions::from_mode(0o777)).unwrap(),
                _ => fs::remove_dir(&path).unwrap(),
            }
            assert!(f.capture().is_err());
        }
    }
    #[test]
    fn refuses_replaced_ancestor_identity_but_allows_contents_to_change() {
        let f = Fixture::new();
        let native = f.capture().unwrap();
        f.write("/etc/ordinary-package-file", b"ordinary package write");
        native.validate(&"a".repeat(64)).unwrap();
        for directory in &native.anchors {
            assert_eq!(
                unsafe { libc::fcntl(directory.as_raw_fd(), libc::F_GETFD) },
                libc::FD_CLOEXEC
            );
        }
        fs::rename(f.0.join("etc/apk"), f.0.join("etc/original-apk")).unwrap();
        fs::create_dir(f.0.join("etc/apk")).unwrap();
        assert!(native.validate(&"a".repeat(64)).is_err());
        assert!(
            native
                .apply(&mut json!({"mounts":[]}), &f.0.join("volume"))
                .is_err()
        );
    }

    #[test]
    fn native_total_capacity_accepts_exact_boundary_and_refuses_one_more_byte() {
        let fixture = Fixture::new();
        let baseline = fixture.capture().unwrap();
        let baseline_bytes = baseline.report.total_bytes;
        assert_eq!(baseline.report.function_directory.files.len(), 11);
        assert_eq!(baseline.report.shell_entries.len(), 15);
        assert!(baseline_bytes < MAX_BYTES);
        drop(baseline);
        for extra in [MAX_BYTES - baseline_bytes, MAX_BYTES - baseline_bytes + 1] {
            let mut bytes = image(true, &["libmbedcrypto.so.16", "libz.so.1", "libc.so"]);
            bytes.resize((4096 + extra) as usize, 0);
            assert!(bytes.len() as u64 <= MAX_BYTES);
            fixture.write("/usr/bin/apk", &bytes);
            drop(bytes);
            let handles = fs::read_dir("/proc/self/fd").unwrap().count();
            let result = fixture.capture();
            if extra == MAX_BYTES - baseline_bytes {
                let native = result.unwrap();
                assert_eq!(native.report.total_bytes, MAX_BYTES);
                assert_eq!(native.report.function_directory.files.len(), 11);
                assert_eq!(native.report.shell_entries.len(), 15);
                assert!(!native.report.can_execute);
                native.validate(&"a".repeat(64)).unwrap();
                drop(native);
            } else {
                assert!(result.is_err());
            }
            assert_eq!(fs::read_dir("/proc/self/fd").unwrap().count(), handles);
        }
    }

    #[test]
    #[ignore = "requires a disposable guest and an ext4 source fixture"]
    fn aggregate_capacity_refuses_before_touching_late_shell_source() {
        use std::io::{Seek, SeekFrom, Write};
        const BYTES: usize = 1024 * 1024;
        assert_eq!(
            std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref(),
            Ok("disposable-qemu")
        );
        let parent = std::path::PathBuf::from(
            std::env::var_os("ELYSIUM_NATIVE_CAPACITY_TEST_ROOT")
                .expect("explicit ext4 fixture root required"),
        );
        let fixture = Fixture::under(&parent);
        assert!(fixture.capture().is_ok());
        for (source, _) in crate::package_candidate_shell::SOURCES {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(fixture.0.join(source.trim_start_matches('/')))
                .unwrap();
            for _ in 0..128 {
                file.write_all(&[b'Z'; 8192]).unwrap();
            }
            file.sync_all().unwrap();
        }
        let shell = crate::package_candidate_shell::Shell::capture(&fixture.0).unwrap();
        assert_eq!(shell.total_bytes(), 26 * BYTES as u64);
        drop(shell);
        for (source, _) in crate::package_candidate_shell::SOURCES {
            let file = File::open(fixture.0.join(source.trim_start_matches('/'))).unwrap();
            file.sync_all().unwrap();
            assert_eq!(
                unsafe {
                    libc::posix_fadvise(
                        file.as_raw_fd(),
                        0,
                        BYTES as i64,
                        libc::POSIX_FADV_DONTNEED,
                    )
                },
                0
            );
        }
        let last = crate::package_candidate_shell::SOURCES.last().unwrap().0;
        let path = fixture.0.join(last.trim_start_matches('/'));
        let mut file = File::open(&path).unwrap();
        let metadata = stamp(&file.metadata().unwrap());
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let resident = |file: &File| {
            let mut kind = std::mem::MaybeUninit::<libc::statfs>::uninit();
            assert_eq!(
                unsafe { libc::fstatfs(file.as_raw_fd(), kind.as_mut_ptr()) },
                0
            );
            assert_eq!(unsafe { kind.assume_init() }.f_type, 0xef53);
            let mapping = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    BYTES,
                    libc::PROT_READ,
                    libc::MAP_PRIVATE,
                    file.as_raw_fd(),
                    0,
                )
            };
            assert_ne!(mapping, libc::MAP_FAILED);
            let mut pages = vec![0u8; BYTES.div_ceil(page)];
            assert_eq!(
                unsafe { libc::mincore(mapping, BYTES, pages.as_mut_ptr()) },
                0
            );
            assert_eq!(unsafe { libc::munmap(mapping, BYTES) }, 0);
            pages.into_iter().filter(|value| value & 1 != 0).count()
        };
        assert_eq!(resident(&file), 0);
        file.seek(SeekFrom::Start(7)).unwrap();
        let handles = fs::read_dir("/proc/self/fd").unwrap().count();
        let error = match fixture.capture() {
            Ok(_) => panic!("Aggregate-invalid fixture unexpectedly accepted"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::Other);
        let after = resident(&file);
        assert_eq!(after, 0);
        assert_eq!(file.stream_position().unwrap(), 7);
        assert_eq!(fs::read_dir("/proc/self/fd").unwrap().count(), handles);
        assert_eq!(stamp(&file.metadata().unwrap()), metadata);
        assert_eq!(stamp(&fs::metadata(&path).unwrap()), metadata);
        let mut hash = Sha256::new();
        let mut buffer = [0u8; 8192];
        for offset in (0..BYTES).step_by(buffer.len()) {
            file.read_exact_at(&mut buffer, offset as u64).unwrap();
            hash.update(buffer);
        }
        println!(
            "native_capacity_observation={}",
            json!({
                "status":"PASS","variant":"product","scope":"actualPrivateNativeSnapshotAggregateRefusalOnly",
                "perSourceShellAccepted":true,"shellLogicalBytes":26*BYTES,"nativeMaximumBytes":MAX_BYTES,
                "lastSource":last,"lastSourceBytes":BYTES,"lastSourceSha256":format!("{:x}",hash.finalize()),
                "lastSourceInitiallyResidentPages":0,"lastSourceAfterRefusalResidentPages":after,
                "pageBytes":page,"aggregateRejected":true,"handlesUnchanged":true,"observerOffsetUnchanged":true,
                "sourceMetadataUnchanged":true,"sourceFilesystem":"ext4","physicalMemoryPeakMeasured":false,
                "wholeProductReleaseConfiguration":false,"originalOomOrAllocationAbortClaimed":false,
                "validTransactionPerformanceClaimed":false,"canExecute":false,"fullTransactionMemoryBudget":false
            })
        );
    }
}
