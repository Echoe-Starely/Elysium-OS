//! Read-only payload and backup-candidate accounting. Never a recovery point.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
use crate::package_artifacts::Artifact;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_ENTRIES: usize = 16384;

#[derive(Deserialize)]
struct Metadata {
    info: Info,
    paths: Vec<Directory>,
    #[serde(default)]
    scripts: BTreeMap<String, String>,
    #[serde(default)]
    triggers: Vec<String>,
}

#[cfg(target_os = "linux")]
pub use linux::Assessment;
#[derive(Deserialize)]
struct Info {
    name: String,
    version: String,
    #[serde(rename = "installed-size")]
    installed_size: u64,
}
#[derive(Deserialize)]
struct Directory {
    #[serde(default)]
    name: String,
    #[serde(default)]
    files: Vec<Entry>,
}
#[derive(Deserialize)]
struct Entry {
    name: String,
    #[serde(default)]
    size: u64,
    target: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageImpact {
    pub name: String,
    pub version: String,
    pub declared_installed_bytes: u64,
    pub regular_file_bytes: u64,
    pub files: usize,
    pub symlinks: usize,
    pub script_hooks: Vec<String>,
    pub script_digests: Vec<crate::package_script_policy::Hook>,
    pub triggers: usize,
    pub trigger_patterns: Vec<String>,
    pub service_paths: Vec<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct Footprint {
    pub packages: Vec<PackageImpact>,
    pub files: BTreeMap<String, u64>,
    pub directories: BTreeSet<String>,
}

fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && path
            .split('/')
            .all(|p| !p.is_empty() && p != "." && p != ".." && p.len() <= 255)
        && !path.chars().any(|c| c.is_control() || c == '\\')
}

pub(crate) fn rounded(bytes: u64, block: u64) -> Result<u64, &'static str> {
    if block == 0 || !block.is_power_of_two() || block > 1024 * 1024 {
        return Err("unsupportedBlockSize");
    }
    bytes
        .checked_add(block - 1)
        .map(|n| n / block * block)
        .ok_or("spaceOverflow")
}

impl Footprint {
    pub(crate) fn new() -> Self {
        Self {
            packages: vec![],
            files: BTreeMap::new(),
            directories: BTreeSet::new(),
        }
    }

    pub(crate) fn add(&mut self, artifact: &Artifact, json: &str) -> Result<(), &'static str> {
        if json.len() > 256 * 1024 {
            return Err("metadataTooLarge");
        }
        let metadata: Metadata =
            serde_json::from_str(json).map_err(|_| "invalidPackageMetadata")?;
        if metadata.info.name != artifact.name || metadata.info.version != artifact.version {
            return Err("metadataIdentityMismatch");
        }
        crate::package_script_policy::validate_patterns(&metadata.triggers)?;
        let script_digests = metadata
            .scripts
            .iter()
            .map(|(hook, text)| {
                crate::package_script_policy::metadata_hook(
                    &artifact.name,
                    &artifact.version,
                    hook,
                    text,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut impact = PackageImpact {
            name: artifact.name.clone(),
            version: artifact.version.clone(),
            declared_installed_bytes: metadata.info.installed_size,
            regular_file_bytes: 0,
            files: 0,
            symlinks: 0,
            script_hooks: metadata.scripts.keys().cloned().collect(),
            script_digests,
            triggers: metadata.triggers.len(),
            trigger_patterns: metadata.triggers,
            service_paths: vec![],
        };
        let mut seen = BTreeSet::new();
        for directory in metadata.paths {
            if !directory.name.is_empty() {
                if !valid_path(&directory.name) || !seen.insert(directory.name.clone()) {
                    return Err("unsafePackagePath");
                }
                self.directories.insert(directory.name.clone());
            }
            for file in directory.files {
                if !valid_path(&file.name) || file.name.contains('/') {
                    return Err("unsafePackagePath");
                }
                let path = if directory.name.is_empty() {
                    file.name
                } else {
                    format!("{}/{}", directory.name, file.name)
                };
                let bytes = if let Some(target) = file.target {
                    // APK encodes a little-endian u16 type followed by link bytes.
                    // Only symlinks are budgeted; hard links and devices need a policy.
                    if target.len() < 6
                        || target.len() > 8196
                        || target.len() % 2 != 0
                        || !target.bytes().all(|b| b.is_ascii_hexdigit())
                        || !target[..4].eq_ignore_ascii_case("00a0")
                    {
                        return Err("unsupportedPackageObject");
                    }
                    impact.symlinks += 1;
                    (target.len() as u64 - 4) / 2
                } else {
                    impact.regular_file_bytes = impact
                        .regular_file_bytes
                        .checked_add(file.size)
                        .ok_or("spaceOverflow")?;
                    file.size
                };
                if self.files.insert(path.clone(), bytes).is_some() {
                    return Err("overlappingPackageFiles");
                }
                for prefix in [
                    "etc/init.d/",
                    "etc/hotplug.d/",
                    "etc/uci-defaults/",
                    "etc/modules.d/",
                ] {
                    if path.starts_with(prefix) {
                        impact.service_paths.push(path.clone());
                    }
                }
                impact.files += 1;
            }
            if self.files.len() + self.directories.len() > MAX_ENTRIES {
                return Err("tooManyPackageFiles");
            }
        }
        // Include implicit ancestors, and reject file/directory or symlink-parent clashes.
        for path in self.files.keys().chain(self.directories.clone().iter()) {
            let mut ancestor = path.as_str();
            while let Some((parent, _)) = ancestor.rsplit_once('/') {
                self.directories.insert(parent.to_owned());
                ancestor = parent;
            }
        }
        if self.directories.iter().any(|p| self.files.contains_key(p)) {
            return Err("overlappingPackageFiles");
        }
        if self.files.len() + self.directories.len() > MAX_ENTRIES {
            return Err("tooManyPackageFiles");
        }
        self.packages.push(impact);
        Ok(())
    }

    pub(crate) fn payload_budget(&self, block: u64) -> Result<(u64, u64), &'static str> {
        let files = self.files.values().try_fold(0u64, |sum, bytes| {
            sum.checked_add(rounded(*bytes, block)?)
                .ok_or("spaceOverflow")
        })?;
        // Two payload copies cover published and temporary files; no deletion credit.
        let bytes = files
            .checked_mul(2)
            .and_then(|n| n.checked_add((self.directories.len() as u64).checked_mul(block)?))
            .ok_or("spaceOverflow")?;
        let inodes = (self.files.len() as u64) * 2 + self.directories.len() as u64;
        Ok((bytes, inodes))
    }
}

#[cfg(target_os = "linux")]
pub(crate) mod linux {
    use super::*;
    use std::{
        ffi::CString,
        fs::File,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::fs::MetadataExt,
        },
    };

    #[derive(Debug, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Assessment {
        pub plan_sha256: String,
        pub packages: Vec<PackageImpact>,
        pub scope: &'static str,
        pub allocation_unit: u64,
        pub payload_budget_bytes: u64,
        pub payload_budget_inodes: u64,
        pub backup_candidate_bytes: u64,
        pub backup_candidate_inodes: u64,
        pub absent_targets: usize,
        pub available_bytes: u64,
        pub available_inodes: u64,
        pub known_budget_fits: bool,
        pub blockers: Vec<&'static str>,
        pub can_execute: bool,
        pub recovery: &'static str,
    }

    /// Open each component relative to a held directory; never follow symlinks,
    /// read file contents, or block on FIFOs. Mount crossings are not budgeted.
    fn inspect(root: &File, path: &str) -> Result<Option<std::fs::Metadata>, &'static str> {
        if !valid_path(path) {
            return Err("unsafePackagePath");
        }
        let device = root.metadata().map_err(|_| "targetUnavailable")?.dev();
        let mut parent = root.try_clone().map_err(|_| "targetUnavailable")?;
        let parts: Vec<_> = path.split('/').collect();
        for (i, component) in parts.iter().enumerate() {
            let name = CString::new(*component).map_err(|_| "unsafePackagePath")?;
            let fd = unsafe {
                libc::openat(
                    parent.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
                    return Ok(None);
                }
                return Err("targetUnavailable");
            }
            let file = unsafe { File::from_raw_fd(fd) };
            let meta = file.metadata().map_err(|_| "targetUnavailable")?;
            if meta.dev() != device {
                return Err("targetMountBoundary");
            }
            if i + 1 == parts.len() {
                return Ok(Some(meta));
            }
            if !meta.is_dir() {
                return Err("unsafeTargetAncestor");
            }
            parent = file;
        }
        Err("targetUnavailable")
    }

    pub(crate) fn assess(
        footprint: Footprint,
        root: &File,
        plan_sha256: String,
    ) -> Result<Assessment, &'static str> {
        let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::fstatvfs(root.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
            return Err("spaceUnavailable");
        }
        let stats = unsafe { stats.assume_init() };
        if stats.f_flag & libc::ST_RDONLY != 0 {
            return Err("readOnlyTarget");
        }
        let block = stats.f_frsize;
        let (payload_budget_bytes, payload_budget_inodes) = footprint.payload_budget(block)?;
        let mut backup_candidate_bytes = 0u64;
        let mut backup_candidate_inodes = 0u64;
        let mut absent_targets = 0;
        let mut targets: BTreeSet<String> = footprint
            .files
            .keys()
            .chain(footprint.directories.iter())
            .cloned()
            .collect();
        targets.extend(["lib/apk/db/installed", "etc/apk/world"].map(str::to_owned));
        for path in targets {
            match inspect(root, &path)? {
                None => absent_targets += 1,
                Some(meta) => {
                    if !meta.is_dir() && !meta.is_file() && !meta.file_type().is_symlink() {
                        return Err("unsupportedExistingObject");
                    }
                    // Sparse files are budgeted at logical size; hard links get no credit.
                    let bytes = if meta.is_dir() {
                        block
                    } else {
                        rounded(meta.len(), block)?
                    };
                    backup_candidate_bytes = backup_candidate_bytes
                        .checked_add(bytes)
                        .ok_or("spaceOverflow")?;
                    backup_candidate_inodes += 1;
                }
            }
        }
        let available_bytes = stats.f_bavail.checked_mul(block).ok_or("spaceOverflow")?;
        let required = payload_budget_bytes
            .checked_add(backup_candidate_bytes)
            .and_then(|n| n.checked_add(crate::package_artifacts::FREE_FLOOR))
            .ok_or("spaceOverflow")?;
        let known_budget_fits = available_bytes >= required
            && stats.f_favail >= payload_budget_inodes + backup_candidate_inodes + 128;
        let mut blockers = vec![
            "recoveryPointMissing",
            "fullTransactionBudgetIncomplete",
            "installedTriggersNotEvaluated",
        ];
        if footprint
            .packages
            .iter()
            .any(|p| !p.script_hooks.is_empty() || p.triggers > 0)
        {
            blockers.push("scriptSideEffectsUnbounded");
        }
        if !known_budget_fits {
            blockers.push("insufficientKnownBudget");
        }
        Ok(Assessment {
            plan_sha256,
            packages: footprint.packages,
            scope: "payloadAndBackupCandidatesOnly",
            allocation_unit: block,
            payload_budget_bytes,
            payload_budget_inodes,
            backup_candidate_bytes,
            backup_candidate_inodes,
            absent_targets,
            available_bytes,
            available_inodes: stats.f_favail,
            known_budget_fits,
            blockers,
            can_execute: false,
            recovery: "unavailable",
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::{
            fs,
            os::unix::{ffi::OsStrExt, fs::symlink},
            time::{SystemTime, UNIX_EPOCH},
        };

        #[test]
        fn existing_objects_are_inspected_without_following_or_reading_them() {
            let path = std::env::temp_dir().join(format!(
                "elysium-footprint-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&path).unwrap();
            fs::create_dir(path.join("etc")).unwrap();
            File::create(path.join("etc/sparse"))
                .unwrap()
                .set_len(1024 * 1024)
                .unwrap();
            symlink("/", path.join("escape")).unwrap();
            let fifo = CString::new(path.join("fifo").as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
            let root = File::open(&path).unwrap();
            assert_eq!(
                inspect(&root, "escape/etc").unwrap_err(),
                "unsafeTargetAncestor"
            );
            assert!(
                inspect(&root, "escape")
                    .unwrap()
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert!(inspect(&root, "missing/child").unwrap().is_none());
            let mut footprint = Footprint::new();
            footprint.files.insert("etc/sparse".into(), 1);
            let report = assess(footprint, &root, "a".repeat(64)).unwrap();
            assert_eq!(report.backup_candidate_bytes, 1024 * 1024);
            assert_eq!(report.backup_candidate_inodes, 1);
            assert_eq!(report.absent_targets, 2);
            assert!(!report.can_execute);
            assert!(report.blockers.contains(&"installedTriggersNotEvaluated"));
            let mut footprint = Footprint::new();
            footprint.files.insert("fifo".into(), 1);
            assert_eq!(
                assess(footprint, &root, String::new()).unwrap_err(),
                "unsupportedExistingObject"
            );
            let mut footprint = Footprint::new();
            footprint.files.insert("huge".into(), u64::MAX / 4);
            let report = assess(footprint, &root, String::new()).unwrap();
            assert!(!report.known_budget_fits);
            assert!(report.blockers.contains(&"insufficientKnownBudget"));
            drop(root);
            fs::remove_dir_all(path).unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn artifact() -> Artifact {
        Artifact {
            name: "test".into(),
            version: "1-r1".into(),
            filename: "test.apk".into(),
            bytes: 1,
            sha256: "a".repeat(64),
        }
    }
    fn sample(path: &str) -> String {
        serde_json::json!({"info":{"name":"test","version":"1-r1","installed-size":999},"paths":[{"name":path,"files":[{"name":"x","size":4097},{"name":"link","target":"00a078"}]}],"scripts":{"post-install":"do not execute"}}).to_string()
    }
    #[test]
    fn rounds_individual_files_counts_links_and_preserves_impacts() {
        let mut f = Footprint::new();
        f.add(&artifact(), &sample("etc/init.d")).unwrap();
        assert_eq!(f.payload_budget(4096).unwrap(), (32768, 6));
        assert_eq!(f.packages[0].regular_file_bytes, 4097);
        assert_eq!(f.packages[0].symlinks, 1);
        assert_eq!(f.packages[0].service_paths.len(), 2);
        assert_eq!(f.packages[0].script_hooks, ["post-install"]);
    }
    #[test]
    fn rejects_unsafe_paths_overlaps_wrong_identity_and_object_types() {
        for path in [
            "../etc",
            "/etc",
            "etc//config",
            "etc/./config",
            "etc\\config",
        ] {
            assert!(Footprint::new().add(&artifact(), &sample(path)).is_err());
        }
        let mut f = Footprint::new();
        f.add(&artifact(), &sample("etc")).unwrap();
        assert_eq!(
            f.add(&artifact(), &sample("etc")).unwrap_err(),
            "overlappingPackageFiles"
        );
        assert!(
            Footprint::new()
                .add(&artifact(), &sample("etc").replace("1-r1", "2-r1"))
                .is_err()
        );
        assert!(
            Footprint::new()
                .add(&artifact(), &sample("etc").replace("00a078", "001000"))
                .is_err()
        );
        assert!(
            Footprint::new()
                .add(&artifact(), &sample("etc").replace("00a078", "zzzzzz"))
                .is_err()
        );
    }
    #[test]
    fn budget_overflow_and_file_parent_conflicts_fail_closed() {
        assert!(rounded(u64::MAX, 4096).is_err());
        assert!(rounded(1, 0).is_err());
        let mut f = Footprint::new();
        f.add(&artifact(), &sample("etc")).unwrap();
        assert!(f.add(&artifact(), &sample("etc/link/child")).is_err());
        let mut f = Footprint::new();
        f.files.insert("large".into(), u64::MAX / 2);
        assert!(f.payload_budget(4096).is_err());
    }
}
