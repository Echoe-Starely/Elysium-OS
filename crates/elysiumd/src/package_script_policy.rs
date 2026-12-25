//! Bounded APK hook inventory and a fail-closed recovery requirement.
//! Hook identities describe possible execution, never a predicted write set.
use crate::{package_inventory::apk_identities, package_transaction::Plan};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(any(target_os = "linux", test))]
use std::io::Read;

#[cfg(target_os = "linux")]
#[path = "package_script_memfd.rs"]
mod memfd;
#[cfg(target_os = "linux")]
pub use memfd::VerifiedScriptFile;
#[cfg(target_os = "linux")]
#[path = "package_script_catalog.rs"]
mod catalog;
#[cfg(target_os = "linux")]
pub(crate) use catalog::{FROZEN_CATALOG, frozen_targets};

#[path = "package_script_archive_stream.rs"]
mod archive_stream;
const MAX_ARCHIVE: usize = 32 * 1024 * 1024;
const MAX_SCRIPT: usize = 1024 * 1024;
const MAX_HOOKS: usize = 8192;
pub(crate) const HOOKS: [&str; 7] = [
    "pre-install",
    "post-install",
    "pre-deinstall",
    "post-deinstall",
    "pre-upgrade",
    "post-upgrade",
    "trigger",
];

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitHook {
    pub path: String,
    pub mode: u32,
    pub bytes: usize,
    pub sha256: String,
}

#[cfg(target_os = "linux")]
fn optional_directory(
    root: &std::fs::File,
    path: &str,
) -> Result<Option<std::fs::File>, &'static str> {
    use std::{
        ffi::CString,
        os::fd::{AsRawFd, FromRawFd},
    };
    let mut directory = root.try_clone().map_err(|_| "invalidCommitHooks")?;
    for part in path.split('/') {
        let name = CString::new(part).map_err(|_| "invalidCommitHooks")?;
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
                return Ok(None);
            }
            return Err("unsupportedCommitHooks");
        }
        directory = unsafe { std::fs::File::from_raw_fd(fd) };
    }
    Ok(Some(directory))
}

#[cfg(target_os = "linux")]
pub(crate) fn supported_layout(root: &std::fs::File) -> Result<(), &'static str> {
    use std::{ffi::CString, os::fd::AsRawFd};
    let directory =
        optional_directory(root, "lib/apk/db")?.ok_or("unsupportedScriptDatabaseLayout")?;
    let name = CString::new("scripts.tar").expect("literal");
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
        || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT)
    {
        return Err("unsupportedScriptDatabaseLayout");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn commit_hook_digest(file: &mut std::fs::File) -> Result<(usize, String), &'static str> {
    let mut reader = file.take((MAX_SCRIPT + 1) as u64);
    let mut scratch = [0u8; 8192];
    let mut length = 0usize;
    let mut digest = Sha256::new();
    loop {
        let count = match reader.read(&mut scratch) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("invalidCommitHooks"),
        };
        length += count;
        digest.update(&scratch[..count]);
    }
    Ok((length, format!("{:x}", digest.finalize())))
}

#[cfg(target_os = "linux")]
pub(crate) fn commit_hooks(root: &std::fs::File) -> Result<Vec<CommitHook>, &'static str> {
    use std::{
        ffi::CString,
        fs::File,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::fs::MetadataExt,
        },
    };
    let mut hooks = vec![];
    let mut total = 0usize;
    for path in ["etc/apk/commit_hooks.d", "lib/apk/commit_hooks.d"] {
        let Some(directory) = optional_directory(root, path)? else {
            continue;
        };
        let entries = std::fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))
            .map_err(|_| "invalidCommitHooks")?;
        for entry in entries {
            let entry = entry.map_err(|_| "invalidCommitHooks")?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| "unsupportedCommitHooks")?;
            if name.is_empty()
                || name.len() > 255
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
            {
                return Err("unsupportedCommitHooks");
            }
            if hooks.len() >= 256 {
                return Err("commitHooksTooLarge");
            }
            let c_name = CString::new(name.as_str()).map_err(|_| "unsupportedCommitHooks")?;
            let fd = unsafe {
                libc::openat(
                    directory.as_raw_fd(),
                    c_name.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err("unsupportedCommitHooks");
            }
            let pinned = unsafe { File::from_raw_fd(fd) };
            let before = pinned.metadata().map_err(|_| "invalidCommitHooks")?;
            if !before.is_file() || before.nlink() != 1 || before.len() > MAX_SCRIPT as u64 {
                return Err("unsupportedCommitHooks");
            }
            // Reopen the already pinned regular inode, never a replaced directory entry.
            let proc_path = CString::new(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
                .expect("descriptor path");
            let fd = unsafe {
                libc::open(
                    proc_path.as_ptr(),
                    libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err("invalidCommitHooks");
            }
            let mut file = unsafe { File::from_raw_fd(fd) };
            let (length, digest) = commit_hook_digest(&mut file)?;
            let after = file.metadata().map_err(|_| "invalidCommitHooks")?;
            if length as u64 != before.len()
                || before.len() != after.len()
                || before.mode() != after.mode()
                || before.ctime() != after.ctime()
                || before.ctime_nsec() != after.ctime_nsec()
            {
                return Err("stateChanged");
            }
            total += length;
            if total > 8 * 1024 * 1024 {
                return Err("commitHooksTooLarge");
            }
            // Include hidden and non-executable entries conservatively as well.
            hooks.push(CommitHook {
                path: format!("{path}/{name}"),
                mode: before.mode() & 0o7777,
                bytes: length,
                sha256: digest,
            });
        }
    }
    hooks.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(hooks)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Hook {
    pub package: String,
    pub version: String,
    pub origin: &'static str,
    pub hook: String,
    pub bytes: usize,
    pub sha256: String,
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Trigger {
    pub package: String,
    pub version: String,
    pub patterns: Vec<String>,
    pub outside_plan: bool,
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledInventory {
    pub installed_packages: usize,
    pub archive_entries: usize,
    pub unique_hooks: usize,
    pub identical_duplicate_entries: usize,
    pub affected_hooks: Vec<Hook>,
    // All registered packages are candidates. No glob approximation drops one.
    pub trigger_candidates: Vec<Trigger>,
    /// Bodies for every registered trigger, including owners outside the plan.
    /// Candidate registration is conservative; it does not predict execution.
    pub trigger_hooks: Vec<Hook>,
    pub database_sha256: String,
    pub archive_sha256: String,
    pub triggers_sha256: String,
}

fn digest(value: &str) -> Result<String, &'static str> {
    if let Some(hex) = value.strip_prefix("X1") {
        if hex.len() != 40 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("unsupportedInstalledDigest");
        }
        return Ok(hex.to_ascii_lowercase());
    }
    let encoded = value
        .strip_prefix("Q1")
        .ok_or("unsupportedInstalledDigest")?;
    // Canonical STANDARD encoding of the original 20-byte identity is 28 bytes.
    if encoded.len() != 28 {
        return Err("unsupportedInstalledDigest");
    }
    // The decoder's conservative bound for 28 encoded bytes is 21, including
    // inputs which decode to another length and retain the original rejection.
    let mut decoded = [0u8; 21];
    let bytes = STANDARD
        .decode_slice(encoded, &mut decoded)
        .map_err(|_| "unsupportedInstalledDigest")?;
    if bytes != 20 {
        return Err("unsupportedInstalledDigest");
    }
    Ok(decoded[..bytes]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

const MAX_TRIGGER_PATTERNS: usize = 1024;
pub(crate) fn validate_patterns(patterns: &[String]) -> Result<(), &'static str> {
    if patterns.len() > MAX_TRIGGER_PATTERNS {
        return Err("tooManyTriggers");
    }
    validate_pattern_values(patterns.iter().map(String::as_str))
}
fn validate_pattern_values<'a>(
    patterns: impl IntoIterator<Item = &'a str>,
) -> Result<(), &'static str> {
    let mut seen = BTreeSet::new();
    for pattern in patterns {
        let path = pattern.strip_prefix('+').unwrap_or(pattern);
        if !path.starts_with('/')
            || path.len() > 4096
            || pattern
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
            || path.split('/').any(|p| p == "." || p == "..")
            || !seen.insert(pattern)
        {
            return Err("unsupportedTriggerPattern");
        }
    }
    Ok(())
}
fn trigger_patterns(value: &str) -> Result<Vec<String>, &'static str> {
    let parts: Vec<_> = value.split(' ').take(MAX_TRIGGER_PATTERNS + 1).collect();
    if parts.len() > MAX_TRIGGER_PATTERNS {
        return Err("tooManyTriggers");
    }
    validate_pattern_values(parts.iter().copied())?;
    Ok(parts.into_iter().map(str::to_owned).collect())
}

pub(crate) fn metadata_hook(
    package: &str,
    version: &str,
    hook: &str,
    text: &str,
) -> Result<Hook, &'static str> {
    if !HOOKS.contains(&hook) || text.len() > MAX_SCRIPT || text.contains('\0') {
        return Err("unsupportedPackageScript");
    }
    // APK schema_scripts uses scalar_mstring, not scalar_hexblob.
    let bytes = text.as_bytes();
    Ok(Hook {
        package: package.into(),
        version: version.into(),
        origin: "authenticatedTarget",
        hook: hook.into(),
        bytes: bytes.len(),
        sha256: hash(bytes),
    })
}

/// Metadata-only parsing: does not extract files, launch a shell, or grant execution.
pub fn inspect_installed(
    plan: &Plan,
    database: &str,
    compressed: &[u8],
    triggers: &str,
) -> Result<InstalledInventory, &'static str> {
    if compressed.len() > 16 * 1024 * 1024 {
        return Err("scriptInventoryTooLarge");
    }
    inspect_installed_source(plan, database, compressed, triggers, |_| {
        Ok(hash(compressed))
    })
}
// The original worker supplies a bounded, pinned source and verifies its complete
// compressed digest and metadata after the same parser reaches the gzip EOF.
pub(crate) fn inspect_installed_source<R: std::io::BufRead>(
    plan: &Plan,
    database: &str,
    compressed: R,
    triggers: &str,
    finish_source: impl FnOnce(R) -> Result<String, &'static str>,
) -> Result<InstalledInventory, &'static str> {
    if database.len() > 32 * 1024 * 1024 || triggers.len() > 1024 * 1024 {
        return Err("scriptInventoryTooLarge");
    }
    crate::package_installed_scope::validate_scope(plan, database)?;
    let packages = apk_identities(database).map_err(|_| "invalidInstalledDatabase")?;
    let mut by_digest = BTreeMap::new();
    for record in crate::package_installed_scope::records(database, str::is_empty) {
        let mut fields = BTreeMap::new();
        for line in record.lines() {
            if let Some((key, value)) = line.split_once(':')
                && ["P", "V", "C"].contains(&key)
                && fields.insert(key, value).is_some()
            {
                return Err("duplicateScriptIdentityField");
            }
        }
        let name = *fields.get("P").ok_or("invalidInstalledDatabase")?;
        let version = *fields.get("V").ok_or("invalidInstalledDatabase")?;
        let checksum = digest(fields.get("C").ok_or("missingInstalledDigest")?)?;
        // Scope rejected repeated names across architectures above; the original
        // (name, architecture) order is therefore also a unique name order.
        if !packages
            .binary_search_by(|package| package.name.cmp(name))
            .is_ok_and(|index| packages[index].version == version)
            || by_digest.insert(checksum, (name, version)).is_some()
        {
            return Err("ambiguousInstalledDigest");
        }
    }
    if by_digest.len() != packages.len() {
        return Err("ambiguousScriptIdentity");
    }
    let selected: BTreeSet<_> = plan.changes.iter().map(|c| c.package.as_str()).collect();
    let mut archive = tar::Archive::new(archive_stream::Stream::new(compressed));
    // Sparse files are unsupported; reject before the library expands metadata.
    archive.set_allow_sparse(false);
    let mut affected_hooks = vec![];
    let mut trigger_bodies = BTreeMap::new();
    let mut seen = BTreeMap::new();
    let mut archive_entries = 0;
    for entry in archive.entries().map_err(|_| "invalidScriptArchive")? {
        let mut entry = entry.map_err(|error| {
            if error
                .get_ref()
                .is_some_and(|inner| inner.is::<tar::SparseEntriesDisabled>())
            {
                "unsupportedScriptArchiveEntry"
            } else {
                "invalidScriptArchive"
            }
        })?;
        archive_entries += 1;
        if archive_entries > MAX_HOOKS {
            return Err("scriptInventoryTooLarge");
        }
        if !entry.header().entry_type().is_file()
            || entry.link_name_bytes().is_some()
            || entry.size() > MAX_SCRIPT as u64
        {
            return Err("unsupportedScriptArchiveEntry");
        }
        let (package, version, checksum, hook) = {
            let name = entry.path_bytes();
            let name = std::str::from_utf8(&name).map_err(|_| "invalidScriptIdentity")?;
            if name.len() > 512
                || name.contains('/')
                || name.contains('\\')
                || name.chars().any(char::is_control)
            {
                return Err("invalidScriptIdentity");
            }
            let (prefix, hook) = name.rsplit_once('.').ok_or("invalidScriptIdentity")?;
            let (identity, checksum) = prefix.rsplit_once('.').ok_or("invalidScriptIdentity")?;
            let hook = HOOKS
                .iter()
                .copied()
                .find(|known| *known == hook)
                .ok_or("unknownInstalledHook")?;
            let checksum = digest(checksum)?;
            let &(package, version) = by_digest.get(&checksum).ok_or("orphanInstalledScript")?;
            if identity != format!("{package}-{version}") {
                return Err("installedScriptNameMismatch");
            }
            (package, version, checksum, hook)
        };
        let expected = entry.size();
        let (bytes, sha256) = archive_stream::body(&mut entry, expected)?;
        let key = (checksum, hook.to_owned());
        if let Some(previous) = seen.get(&key) {
            // APK replaces earlier entries of the same hook. Identical copies
            // have the same effective script; conflicting copies fail closed.
            if previous != &(bytes, sha256) {
                return Err("conflictingInstalledHook");
            }
            continue;
        }
        seen.insert(key, (bytes, sha256.clone()));
        let body = Hook {
            package: package.into(),
            version: version.into(),
            origin: "installed",
            hook: hook.into(),
            bytes,
            sha256,
        };
        if hook == "trigger" {
            trigger_bodies.insert(package.to_owned(), body.clone());
        }
        if selected.contains(package) {
            affected_hooks.push(body);
        }
    }
    let source = archive.into_inner().finish()?;
    let archive_sha256 = finish_source(source)?;
    affected_hooks.sort_by(|a, b| (&a.package, &a.hook).cmp(&(&b.package, &b.hook)));
    let mut trigger_candidates = vec![];
    let mut trigger_owners = BTreeSet::new();
    for line in triggers.lines() {
        if line.is_empty() {
            return Err("invalidTriggerRegistry");
        }
        let (checksum, patterns) = line.split_once(' ').ok_or("invalidTriggerRegistry")?;
        let checksum = digest(checksum)?;
        let &(package, version) = by_digest.get(&checksum).ok_or("orphanInstalledTrigger")?;
        if !trigger_owners.insert(checksum.clone())
            || !seen.contains_key(&(checksum, "trigger".into()))
        {
            return Err("invalidTriggerRegistry");
        }
        let patterns = trigger_patterns(patterns)?;
        trigger_candidates.push(Trigger {
            package: package.into(),
            version: version.into(),
            patterns,
            outside_plan: !selected.contains(package),
        });
        if trigger_candidates.len() > MAX_HOOKS {
            return Err("scriptInventoryTooLarge");
        }
    }
    trigger_candidates.sort_by(|a, b| a.package.cmp(&b.package));
    let trigger_hooks = trigger_candidates
        .iter()
        .map(|t| {
            trigger_bodies
                .remove(&t.package)
                .ok_or("missingTriggerBody")
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(InstalledInventory {
        installed_packages: packages.len(),
        archive_entries,
        unique_hooks: seen.len(),
        identical_duplicate_entries: archive_entries - seen.len(),
        affected_hooks,
        trigger_candidates,
        trigger_hooks,
        database_sha256: hash(database.as_bytes()),
        archive_sha256,
        triggers_sha256: hash(triggers.as_bytes()),
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub plan_sha256: String,
    pub installed: InstalledInventory,
    pub target_hooks: Vec<Hook>,
    pub target_triggers: Vec<Trigger>,
    pub commit_hooks: Vec<CommitHook>,
    pub trigger_selection: &'static str,
    pub required_recovery: &'static str,
    pub blockers: Vec<&'static str>,
    pub can_execute: bool,
}
/// Only service-controlled fresh inspections can construct this object.
#[derive(Debug)]
pub struct Policy {
    report: Report,
    unbounded: bool,
}
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct TargetScripts {
    pub package: String,
    pub version: String,
    pub hooks: Vec<Hook>,
    pub patterns: Vec<String>,
}
impl Policy {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn new(
        plan: &Plan,
        installed: InstalledInventory,
        targets: &[crate::package_footprint::PackageImpact],
        commit_hooks: Vec<CommitHook>,
    ) -> Result<Self, &'static str> {
        Self::from_targets(
            plan,
            installed,
            targets
                .iter()
                .map(|p| TargetScripts {
                    package: p.name.clone(),
                    version: p.version.clone(),
                    hooks: p.script_digests.clone(),
                    patterns: p.trigger_patterns.clone(),
                })
                .collect(),
            commit_hooks,
        )
    }
    pub(crate) fn from_targets(
        plan: &Plan,
        installed: InstalledInventory,
        targets: Vec<TargetScripts>,
        commit_hooks: Vec<CommitHook>,
    ) -> Result<Self, &'static str> {
        plan.validate()?;
        let expected: BTreeSet<_> = plan
            .changes
            .iter()
            .filter_map(|c| {
                c.to_version
                    .as_ref()
                    .map(|v| (c.package.as_str(), v.as_str()))
            })
            .collect();
        let observed: BTreeSet<_> = targets
            .iter()
            .map(|p| (p.package.as_str(), p.version.as_str()))
            .collect();
        if expected != observed || observed.len() != targets.len() {
            return Err("incompleteTargetScriptInventory");
        }
        for target in &targets {
            validate_patterns(&target.patterns)?;
            let mut kinds = BTreeSet::new();
            for hook in &target.hooks {
                if hook.package != target.package
                    || hook.version != target.version
                    || hook.origin != "authenticatedTarget"
                    || !HOOKS.contains(&hook.hook.as_str())
                    || !kinds.insert(hook.hook.as_str())
                    || hook.bytes > MAX_SCRIPT
                    || !crate::package_transaction::fingerprint(&hook.sha256)
                {
                    return Err("invalidTargetScriptInventory");
                }
            }
        }
        let target_hooks: Vec<_> = targets
            .iter()
            .flat_map(|p| p.hooks.iter().cloned())
            .collect();
        let target_triggers: Vec<_> = targets
            .iter()
            .filter(|p| !p.patterns.is_empty())
            .map(|p| Trigger {
                package: p.package.clone(),
                version: p.version.clone(),
                patterns: p.patterns.clone(),
                outside_plan: false,
            })
            .collect();
        let unbounded = !installed.affected_hooks.is_empty()
            || !installed.trigger_candidates.is_empty()
            || !target_hooks.is_empty()
            || !target_triggers.is_empty()
            || !commit_hooks.is_empty();
        let mut blockers = vec![
            "liveRecoveryUnavailable",
            "serviceRecoveryUnavailable",
            "fullTransactionBudgetIncomplete",
        ];
        if unbounded {
            blockers.push("scriptIsolationRequired");
        }
        Ok(Self {
            unbounded,
            report: Report {
                plan_sha256: plan.digest(),
                installed,
                target_hooks,
                target_triggers,
                commit_hooks,
                trigger_selection: "allRegisteredConservative",
                required_recovery: if unbounded {
                    "isolatedSystemAndServiceRecovery"
                } else {
                    "liveFilesAndServiceRecovery"
                },
                blockers,
                can_execute: false,
            },
        })
    }
    pub fn report(&self) -> &Report {
        &self.report
    }
    #[cfg(target_os = "linux")]
    pub fn check_candidate_recovery(
        &self,
        backup: &crate::package_backup::Backup,
    ) -> Result<(), &'static str> {
        let receipt = backup.verified_receipt()?;
        if receipt.plan_sha256 != self.report.plan_sha256 {
            return Err("backupPlanMismatch");
        }
        Err(self.refusal())
    }
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    fn refusal(&self) -> &'static str {
        if self.unbounded {
            "scriptIsolationRequired"
        } else {
            "liveRecoveryUnavailable"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        package_preflight::Action,
        package_transaction::{ChangeAction, PlannedChange},
    };
    use std::io::Write;
    #[cfg(target_os = "linux")]
    #[test]
    fn commit_hook_scan_is_read_only_and_rejects_links_fifo_and_shadow_layout() {
        use std::{
            ffi::CString,
            fs,
            os::unix::{
                ffi::OsStrExt,
                fs::{PermissionsExt, symlink},
            },
        };
        let root_path =
            std::env::temp_dir().join(format!("elysium-script-policy-{}", std::process::id()));
        fs::create_dir(&root_path).unwrap();
        fs::create_dir_all(root_path.join("lib/apk/db")).unwrap();
        fs::create_dir_all(root_path.join("etc/apk/commit_hooks.d")).unwrap();
        let root = fs::File::open(&root_path).unwrap();
        assert!(supported_layout(&root).is_ok());
        let shadow = root_path.join("lib/apk/db/scripts.tar");
        symlink("does-not-exist", &shadow).unwrap();
        assert_eq!(
            supported_layout(&root),
            Err("unsupportedScriptDatabaseLayout")
        );
        fs::remove_file(&shadow).unwrap();
        let hook = root_path.join("etc/apk/commit_hooks.d/test");
        let content = b"#!/bin/sh\ntouch must-not-run\n";
        fs::write(&hook, content).unwrap();
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
        let hooks = commit_hooks(&root).unwrap();
        assert_eq!(hooks.len(), 1);
        assert_eq!(hooks[0].sha256, hash(content));
        assert_eq!(fs::read(&hook).unwrap(), content);
        assert!(!root_path.join("must-not-run").exists());
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o644)).unwrap();
        assert_ne!(
            serde_json::to_vec(&hooks).unwrap(),
            serde_json::to_vec(&commit_hooks(&root).unwrap()).unwrap()
        );
        fs::remove_file(&hook).unwrap();
        symlink("/etc/passwd", &hook).unwrap();
        assert_eq!(commit_hooks(&root).unwrap_err(), "unsupportedCommitHooks");
        fs::remove_file(&hook).unwrap();
        let fifo = CString::new(hook.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(commit_hooks(&root).unwrap_err(), "unsupportedCommitHooks");
        fs::remove_file(&hook).unwrap();
        fs::remove_dir(root_path.join("etc/apk/commit_hooks.d")).unwrap();
        symlink("/etc", root_path.join("etc/apk/commit_hooks.d")).unwrap();
        assert_eq!(commit_hooks(&root).unwrap_err(), "unsupportedCommitHooks");
        drop(root);
        fs::remove_dir_all(root_path).unwrap();
    }
    #[test]
    fn installed_digest_stack_decode_preserves_original_values_and_errors() {
        fn reference(value: &str) -> Result<String, &'static str> {
            assert!(value.len() <= 512);
            let bytes = if let Some(hex) = value.strip_prefix("X1") {
                if hex.len() != 40 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("unsupportedInstalledDigest");
                }
                return Ok(hex.to_ascii_lowercase());
            } else if let Some(encoded) = value.strip_prefix("Q1") {
                STANDARD
                    .decode(encoded)
                    .map_err(|_| "unsupportedInstalledDigest")?
            } else {
                return Err("unsupportedInstalledDigest");
            };
            if bytes.len() != 20 {
                return Err("unsupportedInstalledDigest");
            }
            Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
        }
        let mut seed = 1u64;
        let mut cases = 0usize;
        let mut check = |value: &str| {
            assert_eq!(digest(value), reference(value));
            cases += 1;
        };
        for _ in 0..1024 {
            let mut bytes = [0u8; 20];
            for byte in &mut bytes {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                *byte = (seed >> 32) as u8;
            }
            check(&("Q1".to_owned() + &STANDARD.encode(bytes)));
            check(
                &("X1".to_owned() + &bytes.iter().map(|b| format!("{b:02X}")).collect::<String>()),
            );
        }
        for size in 0..=256 {
            check(&("Q1".to_owned() + &STANDARD.encode(vec![7; size])));
        }
        let base = STANDARD.encode([1u8; 20]);
        for index in 0..28 {
            for byte in 0..=127u8 {
                let mut bytes = base.as_bytes().to_vec();
                bytes[index] = byte;
                check(&("Q1".to_owned() + std::str::from_utf8(&bytes).unwrap()));
            }
        }
        for size in 0..=128 {
            for suffix in ["", "=", "==", "===", " ", "\n", "!"] {
                check(&("Q1".to_owned() + &"A".repeat(size) + suffix));
            }
        }
        for value in [
            "",
            "X1",
            "Q1",
            "Q1世界",
            "x1dead",
            "X1世界",
            "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            check(value);
        }
        assert_eq!(cases, 6800);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn installed_digest_rejects_large_encoding_under_data_limit() {
        const TEST: &str = "package_script_policy::tests::installed_digest_rejects_large_encoding_under_data_limit";
        const MODE: &str = "ELYSIUM_TEST_Q1_DIGEST_CHILD";
        if std::env::var(MODE).as_deref() != Ok("1") {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
                .env(MODE, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains("test result: ok. 1 passed; 0 failed;"));
            assert_eq!(text.matches("q1_digest_data_proof=").count(), 1);
            print!("{text}");
            return;
        }
        let input = "Q1".to_owned() + &"A".repeat(8 * 1024 * 1024);
        let before = hash(input.as_bytes());
        let handles = std::fs::read_dir("/proc/self/fd").unwrap().count();
        let core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
        let mut old = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let mut old_as = old;
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_DATA, &mut old) }, 0);
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut old_as) }, 0);
        let data = std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|s| s.strip_prefix("VmData:"))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            * 1024;
        let maximum = (data + 4 * 1024 * 1024).min(old.rlim_cur);
        let limit = libc::rlimit {
            rlim_cur: maximum,
            rlim_max: old.rlim_max,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_DATA, &limit) }, 0);
        let mut impossible = Vec::<u8>::new();
        assert!(impossible.try_reserve_exact(8 * 1024 * 1024).is_err());
        assert_eq!(digest(&input), Err("unsupportedInstalledDigest"));
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_DATA, &old) }, 0);
        let mut end_as = old_as;
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut end_as) }, 0);
        assert_eq!(old_as.rlim_cur, end_as.rlim_cur);
        assert_eq!(old_as.rlim_max, end_as.rlim_max);
        assert_eq!(before, hash(input.as_bytes()));
        assert_eq!(handles, std::fs::read_dir("/proc/self/fd").unwrap().count());
        println!(
            "q1_digest_data_proof={}",
            serde_json::json!({"status":"PASS","scope":"boundedInstalledDigestDataOnly","inputBytes":input.len(),"inputSha256":before,"extraDataBytes":4194304,"dataLimit":maximum,"largeAllocationRefused":true,"originalError":"unsupportedInstalledDigest","sourceHashAndLengthUnchanged":true,"handlesUnchanged":true,"coreDisabled":true,"dataLimitRestored":true,"addressSpaceLimitUnchanged":true,"fixtureExecuted":false,"physicalMemoryMeasured":false,"fullTransactionMemoryBudget":false,"canExecute":false})
        );
    }

    fn plan() -> Plan {
        Plan {
            action: Action::Remove,
            package: "demo".into(),
            before_fingerprint: "a".repeat(64),
            changes: vec![PlannedChange {
                action: ChangeAction::Remove,
                package: "demo".into(),
                from_version: Some("1-r1".into()),
                to_version: None,
            }],
        }
    }
    fn database() -> String {
        format!(
            "P:demo\nV:1-r1\nA:all\nC:Q1{}\nF:etc\nR:demo\n\nP:observer\nV:2-r1\nA:all\nC:X1{}\nF:usr\nR:observer\n",
            STANDARD.encode([1; 20]),
            "02".repeat(20)
        )
    }
    fn name(package: &str, hook: &str) -> String {
        if package == "demo" {
            format!("demo-1-r1.X1{}.{}", "01".repeat(20), hook)
        } else {
            format!("observer-2-r1.X1{}.{}", "02".repeat(20), hook)
        }
    }
    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(vec![], flate2::Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }
    fn archive(entries: &[(&str, &[u8], tar::EntryType)]) -> Vec<u8> {
        let mut builder = tar::Builder::new(vec![]);
        for (name, bytes, kind) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o755);
            header.set_entry_type(*kind);
            builder.append_data(&mut header, name, *bytes).unwrap();
        }
        gzip(&builder.into_inner().unwrap())
    }
    fn inspect(
        entries: &[(&str, &[u8], tar::EntryType)],
        triggers: &str,
    ) -> Result<InstalledInventory, &'static str> {
        inspect_installed(&plan(), &database(), &archive(entries), triggers)
    }
    #[test]
    fn sparse_type_refuses_before_missing_extended_metadata() {
        let mut header = tar::Header::new_gnu();
        header.set_path(name("demo", "pre-deinstall")).unwrap();
        header.set_entry_type(tar::EntryType::new(b'S'));
        header.set_size(0);
        header.set_mode(0o755);
        header.as_gnu_mut().unwrap().set_is_extended(true);
        header.as_gnu_mut().unwrap().set_real_size(0);
        header.set_cksum();
        // No extension block: normal upstream iteration attempts to read it.
        assert_eq!(
            inspect_installed(&plan(), &database(), &gzip(header.as_bytes()), "").unwrap_err(),
            "unsupportedScriptArchiveEntry"
        );
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn full_size_archive_verifies_without_a_full_decompressed_heap_copy() {
        use std::fs;
        const TEST: &str = "package_script_policy::tests::full_size_archive_verifies_without_a_full_decompressed_heap_copy";
        const MODE: &str = "ELYSIUM_TEST_SCRIPT_ARCHIVE_MEMORY";
        if std::env::var(MODE).as_deref() != Ok("child") {
            use std::os::unix::fs::PermissionsExt;
            let root = std::env::temp_dir().join(format!(
                "elysium-script-archive-memory-{}",
                std::process::id()
            ));
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            let mut builder = tar::Builder::new(vec![]);
            let body = b"#!/bin/sh\nexit 0\n";
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o755);
            header.set_entry_type(tar::EntryType::Regular);
            builder
                .append_data(&mut header, name("demo", "pre-deinstall"), body.as_slice())
                .unwrap();
            let mut bytes = builder.into_inner().unwrap();
            bytes.resize(MAX_ARCHIVE, 0);
            let compressed = gzip(&bytes);
            let expected = hash(&compressed);
            drop(bytes);
            let source = root.join("scripts.tar.gz");
            fs::write(&source, &compressed).unwrap();
            let original = inspect_installed(&plan(), &database(), &compressed, "").unwrap();
            assert_eq!(original.archive_entries, 1);
            assert_eq!(original.archive_sha256, expected);
            drop(original);
            drop(compressed);
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
                .env(MODE, "child")
                .env("ELYSIUM_TEST_SCRIPT_ARCHIVE_SOURCE", &source)
                .env("ELYSIUM_TEST_SCRIPT_ARCHIVE_HASH", &expected)
                .output()
                .unwrap();
            fs::remove_file(source).unwrap();
            fs::remove_dir(root).unwrap();
            assert!(
                output.status.success(),
                "status={} stdout={} stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains("test result: ok. 1 passed; 0 failed;"));
            assert!(text.contains("script_archive_memory_proof="));
            print!("{text}");
            return;
        }
        let compressed =
            fs::read(std::env::var_os("ELYSIUM_TEST_SCRIPT_ARCHIVE_SOURCE").unwrap()).unwrap();
        let expected = std::env::var("ELYSIUM_TEST_SCRIPT_ARCHIVE_HASH").unwrap();
        assert_eq!(hash(&compressed), expected);
        let original_plan = plan();
        let installed = database();
        let expected_body = hash(b"#!/bin/sh\nexit 0\n");
        let core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
        let stat = fs::read_to_string("/proc/self/statm").unwrap();
        let pages: u64 = stat.split_whitespace().next().unwrap().parse().unwrap();
        let maximum = pages * unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64 + 4 * 1024 * 1024;
        drop(stat);
        let limit = libc::rlimit {
            rlim_cur: maximum,
            rlim_max: maximum,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
        let mut impossible = Vec::<u8>::new();
        assert!(impossible.try_reserve_exact(MAX_ARCHIVE).is_err());
        let inventory = inspect_installed(&original_plan, &installed, &compressed, "").unwrap();
        assert_eq!(inventory.archive_entries, 1);
        assert_eq!(inventory.affected_hooks.len(), 1);
        assert_eq!(inventory.affected_hooks[0].sha256, expected_body);
        assert_eq!(inventory.archive_sha256, expected);
        println!(
            "script_archive_memory_proof={}",
            serde_json::json!({"status":"PASS","scope":"installedScriptArchiveOnly","decompressedBytes":MAX_ARCHIVE,"extraAddressSpace":4194304u64,"addressSpaceLimit":maximum,"wholeArchiveAllocationRefused":true,"archiveSha256":expected,"bodySha256":expected_body,"originalInspectInstalled":true,"archiveEntries":1,"processSurvived":true,"coreDisabled":true,"fullTransactionMemoryBudget":false})
        );
    }
    #[test]
    fn binds_hash_identity_and_includes_trigger_owner_outside_plan() {
        let script = b"#!/bin/sh\ntouch /outside/package/list\n";
        let inventory = inspect(
            &[
                (
                    &name("demo", "pre-deinstall"),
                    script,
                    tar::EntryType::Regular,
                ),
                (
                    &name("observer", "trigger"),
                    script,
                    tar::EntryType::Regular,
                ),
            ],
            &format!("X1{} +/etc/* /usr/lib\n", "02".repeat(20)),
        )
        .unwrap();
        assert_eq!(inventory.archive_entries, 2);
        assert_eq!(inventory.affected_hooks.len(), 1);
        assert_eq!(inventory.affected_hooks[0].sha256, hash(script));
        assert!(inventory.trigger_candidates[0].outside_plan);
        assert_eq!(inventory.trigger_hooks.len(), 1);
        assert_eq!(inventory.trigger_hooks[0].package, "observer");
        assert_eq!(inventory.trigger_hooks[0].sha256, hash(script));
        let policy = Policy::new(&plan(), inventory, &[], vec![]).unwrap();
        assert_eq!(policy.refusal(), "scriptIsolationRequired");
        assert_eq!(
            policy.report.required_recovery,
            "isolatedSystemAndServiceRecovery"
        );
        assert!(
            !serde_json::to_string(policy.report())
                .unwrap()
                .contains("touch")
        );
        // Rendering a modified report does not modify sealed requirements.
        let mut display = policy.report().clone();
        display.blockers.clear();
        display.can_execute = true;
        assert_eq!(policy.refusal(), "scriptIsolationRequired");
    }
    #[test]
    fn identical_archive_duplicates_have_one_effective_hook_and_bounded_physical_count() {
        let entry = name("demo", "pre-deinstall");
        // Digest encodings may differ while referring to the same installed hook.
        let alias = entry.replace(
            &format!("X1{}", "01".repeat(20)),
            &format!("Q1{}", STANDARD.encode([1; 20])),
        );
        let observer = name("observer", "trigger");
        let records = [
            (entry.as_str(), b"same".as_slice(), tar::EntryType::Regular),
            (alias.as_str(), b"same".as_slice(), tar::EntryType::Regular),
            (
                observer.as_str(),
                b"exit 0".as_slice(),
                tar::EntryType::Regular,
            ),
            (
                observer.as_str(),
                b"exit 0".as_slice(),
                tar::EntryType::Regular,
            ),
        ];
        let inventory = inspect(&records, &format!("X1{} /etc/*\n", "02".repeat(20))).unwrap();
        assert_eq!(inventory.archive_entries, 4);
        assert_eq!(inventory.unique_hooks, 2);
        assert_eq!(inventory.identical_duplicate_entries, 2);
        assert_eq!(inventory.affected_hooks.len(), 1);
        assert_eq!(inventory.affected_hooks[0].sha256, hash(b"same"));
        assert_eq!(inventory.trigger_candidates.len(), 1);
        assert_eq!(
            Policy::new(&plan(), inventory, &[], vec![])
                .unwrap()
                .refusal(),
            "scriptIsolationRequired"
        );
        assert_eq!(
            inspect(
                &[
                    (entry.as_str(), b"same", tar::EntryType::Regular),
                    (alias.as_str(), b"different", tar::EntryType::Regular),
                ],
                ""
            )
            .unwrap_err(),
            "conflictingInstalledHook"
        );
        let too_many =
            vec![(entry.as_str(), b"same".as_slice(), tar::EntryType::Regular); MAX_HOOKS + 1];
        assert_eq!(
            inspect(&too_many, "").unwrap_err(),
            "scriptInventoryTooLarge"
        );
    }
    #[test]
    fn empty_inventory_keeps_live_and_service_recovery_blocked() {
        let inventory = inspect(&[], "").unwrap();
        let policy = Policy::new(&plan(), inventory.clone(), &[], vec![]).unwrap();
        assert_eq!(policy.refusal(), "liveRecoveryUnavailable");
        assert!(!policy.report().can_execute);
        let hook = CommitHook {
            path: "etc/apk/commit_hooks.d/test".into(),
            mode: 0o755,
            bytes: 1,
            sha256: hash(b"x"),
        };
        assert_eq!(
            Policy::new(&plan(), inventory, &[], vec![hook])
                .unwrap()
                .refusal(),
            "scriptIsolationRequired"
        );
    }
    #[test]
    fn rejects_stale_or_ambiguous_script_and_database_identities() {
        let original = name("demo", "post-deinstall");
        for bad in [
            original.replace("1-r1", "3-r1"),
            original.replace("01", "ff"),
            original.replace("post-deinstall", "unknown"),
        ] {
            assert!(inspect(&[(&bad, b"x", tar::EntryType::Regular)], "").is_err());
        }
        assert!(
            inspect(
                &[
                    (&original, b"x", tar::EntryType::Regular),
                    (&original, b"y", tar::EntryType::Regular)
                ],
                ""
            )
            .is_err()
        );
        for bad in [
            database().replace("C:X1", "C:X2"),
            database().replace("02", "01"),
            database().replace("A:all", "C:X1aa\nA:all"),
        ] {
            assert!(inspect_installed(&plan(), &bad, &archive(&[]), "").is_err());
        }
        assert!(
            inspect_installed(
                &plan(),
                &database().replace('\n', "\r\n"),
                &archive(&[]),
                ""
            )
            .is_ok()
        );
    }
    #[test]
    fn rejects_unmapped_duplicate_missing_script_and_unsafe_triggers() {
        let entry = name("observer", "trigger");
        let id = format!("X1{}", "02".repeat(20));
        for bad in [
            format!("{id} relative\n"),
            format!("{id} /a\n{id} /b\n"),
            format!("{id} /a/../b\n"),
            format!("{id}  /a\n"),
            format!("X1{} /a\n", "ff".repeat(20)),
        ] {
            assert!(inspect(&[(&entry, b"x", tar::EntryType::Regular)], &bad).is_err());
        }
        assert!(inspect(&[], &format!("{id} /a\n")).is_err());
    }
    #[test]
    fn rejects_archive_links_truncation_crc_hidden_tail_and_size_bombs() {
        let entry = name("demo", "pre-deinstall");
        assert!(inspect(&[(&entry, b"", tar::EntryType::Symlink)], "").is_err());
        let valid = archive(&[(&entry, b"x", tar::EntryType::Regular)]);
        let mut damaged = valid.clone();
        let n = damaged.len();
        damaged[n - 8] ^= 1;
        assert!(inspect_installed(&plan(), &database(), &damaged, "").is_err());
        assert!(inspect_installed(&plan(), &database(), &valid[..valid.len() - 3], "").is_err());
        let mut joined = valid.clone();
        joined.extend(&valid);
        assert!(inspect_installed(&plan(), &database(), &joined, "").is_err());
        let mut raw = vec![];
        flate2::read::GzDecoder::new(valid.as_slice())
            .read_to_end(&mut raw)
            .unwrap();
        raw.extend([1; 512]);
        assert!(inspect_installed(&plan(), &database(), &gzip(&raw), "").is_err());
        assert!(
            inspect(
                &[(&entry, &vec![0; MAX_SCRIPT + 1], tar::EntryType::Regular)],
                ""
            )
            .is_err()
        );
        assert_eq!(
            inspect_installed(&plan(), &database(), &gzip(&vec![0; MAX_ARCHIVE + 1]), "")
                .unwrap_err(),
            "scriptInventoryTooLarge"
        );
    }
    #[test]
    fn authenticated_target_scripts_are_required_and_never_guessed_from_text() {
        let mut plan = plan();
        plan.action = Action::Install;
        plan.changes[0].action = ChangeAction::Install;
        plan.changes[0].from_version = None;
        plan.changes[0].to_version = Some("2-r1".into());
        let inventory = inspect_installed(
            &plan,
            database().split("\n\n").nth(1).unwrap(),
            &archive(&[]),
            "",
        )
        .unwrap();
        assert!(Policy::new(&plan, inventory.clone(), &[], vec![]).is_err());
        let mut footprint = crate::package_footprint::Footprint::new();
        let artifact = crate::package_artifacts::Artifact {
            name: "demo".into(),
            version: "2-r1".into(),
            filename: "demo.apk".into(),
            bytes: 1,
            sha256: "a".repeat(64),
        };
        footprint.add(&artifact, r#"{"info":{"name":"demo","version":"2-r1","installed-size":0},"paths":[],"scripts":{"post-install":"exit 0"},"triggers":["+/etc/*"]}"#).unwrap();
        let policy = Policy::new(&plan, inventory, &footprint.packages, vec![]).unwrap();
        assert_eq!(policy.report.target_hooks[0].sha256, hash(b"exit 0"));
        assert_eq!(policy.refusal(), "scriptIsolationRequired");
        for (hook, text) in [("unknown", "exit 0"), ("post-install", "bad\0script")] {
            assert!(metadata_hook("a", "1", hook, text).is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn commit_hook_stream_keeps_original_length_and_inventory_boundaries() {
        use std::{fs, io::Write};
        let root_path = std::env::temp_dir().join(format!(
            "elysium-hook-stream-boundaries-{}",
            std::process::id()
        ));
        assert!(!root_path.exists());
        fs::create_dir_all(root_path.join("etc/apk/commit_hooks.d")).unwrap();
        let root = fs::File::open(&root_path).unwrap();
        let path = root_path.join("etc/apk/commit_hooks.d/.kept");
        let chunk = [b'Q'; 8192];
        for length in [0usize, 1, 8191, 8192, 8193, MAX_SCRIPT] {
            let mut file = fs::File::create(&path).unwrap();
            let mut expected = Sha256::new();
            let mut left = length;
            while left > 0 {
                let count = left.min(chunk.len());
                file.write_all(&chunk[..count]).unwrap();
                expected.update(&chunk[..count]);
                left -= count;
            }
            drop(file);
            let hooks = commit_hooks(&root).unwrap();
            assert_eq!(hooks.len(), 1);
            assert_eq!(hooks[0].bytes, length);
            assert_eq!(hooks[0].sha256, format!("{:x}", expected.finalize()));
        }
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(MAX_SCRIPT as u64 + 1)
            .unwrap();
        assert_eq!(commit_hooks(&root).unwrap_err(), "unsupportedCommitHooks");
        fs::remove_file(&path).unwrap();
        for i in 0..256 {
            fs::File::create(root_path.join(format!("etc/apk/commit_hooks.d/{i:03}"))).unwrap();
        }
        assert_eq!(commit_hooks(&root).unwrap().len(), 256);
        fs::File::create(root_path.join("etc/apk/commit_hooks.d/overflow")).unwrap();
        assert_eq!(commit_hooks(&root).unwrap_err(), "commitHooksTooLarge");
        drop(root);
        fs::remove_dir_all(root_path).unwrap();
    }
    #[test]
    fn trigger_patterns_keep_original_bounds_precedence_and_validation() {
        let valid = (0..1024)
            .map(|i| format!("/observed/{i}"))
            .collect::<Vec<_>>();
        assert_eq!(trigger_patterns(&valid.join(" ")).unwrap(), valid);
        for text in [
            "", " ", "/a /a", "/a  /b", "+/a /b", "/a/../b", "/a\\b", "/a\n/b", "/a /a.",
        ] {
            let old = text.split(' ').map(str::to_owned).collect::<Vec<_>>();
            let expected = validate_patterns(&old).map(|()| old);
            assert_eq!(trigger_patterns(text), expected);
        }
        let over = format!(" {}", ["/a"; 1024].join(" "));
        assert_eq!(trigger_patterns(&over).unwrap_err(), "tooManyTriggers");
        assert_eq!(
            trigger_patterns(&format!("/{}", "a".repeat(4096))).unwrap_err(),
            "unsupportedTriggerPattern"
        );
    }
}
