//! Frozen artifact inspection and staging, never an installation permit.
use crate::package_transaction::{Plan, fingerprint};
use serde::{Deserialize, Serialize};

const MANIFEST: &str =
    include_str!("../../../platform/openwrt/profiles/multi-uplink-artifacts.json");
pub const STAGING_RESERVE: u64 = 1024 * 1024;
pub const FREE_FLOOR: u64 = 16 * 1024 * 1024;
#[cfg(target_os = "linux")]
#[path = "package_candidate_build.rs"]
mod build;
#[cfg(target_os = "linux")]
#[path = "package_artifacts_candidate.rs"]
mod candidate;
#[cfg(target_os = "linux")]
pub use build::Report as CandidateTreeReport;
#[cfg(target_os = "linux")]
pub use candidate::Report as CandidateReport;
#[cfg(target_os = "linux")]
pub(crate) use candidate::stage_removal;
#[cfg(target_os = "linux")]
pub(crate) const CANDIDATE_KEY: &str = "/packages/keys/openwrt-25.12.pem";
#[cfg(target_os = "linux")]
pub(crate) const CANDIDATE_KEY_SHA256: &str =
    "27d61d827d64ccf2f46dce5f52aec6279404d4a00686dafb22f52f3b4ee675f8";

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Artifact {
    pub name: String,
    pub version: String,
    pub filename: String,
    pub bytes: u64,
    pub sha256: String,
}

#[cfg(any(target_os = "linux", test))]
fn verify_selection(output: &str, artifacts: &[Artifact]) -> Result<(), &'static str> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Selected {
        package: String,
    }
    let selected: Vec<Selected> =
        serde_json::from_str(output).map_err(|_| "artifactSelectionRejected")?;
    let expected = artifacts
        .iter()
        .map(|a| format!("{}-{}", a.name, a.version))
        .collect::<std::collections::BTreeSet<_>>();
    let actual = selected
        .iter()
        .map(|s| s.package.clone())
        .collect::<std::collections::BTreeSet<_>>();
    if selected.len() != expected.len() || actual != expected {
        return Err("artifactSelectionRejected");
    }
    Ok(())
}

#[derive(Deserialize)]
struct Catalog {
    artifacts: Vec<Artifact>,
    repositories: Vec<Repository>,
}

#[derive(Deserialize)]
struct Repository {
    id: String,
    index: Index,
}
#[derive(Deserialize)]
struct Index {
    bytes: u64,
    sha256: String,
}

fn catalog() -> Result<Catalog, &'static str> {
    serde_json::from_str(MANIFEST).map_err(|_| "invalidCatalog")
}
fn index_bytes() -> Result<u64, &'static str> {
    catalog()?.repositories.iter().try_fold(0u64, |sum, r| {
        if r.id.is_empty()
            || !r.id.bytes().all(|b| b.is_ascii_lowercase())
            || !fingerprint(&r.index.sha256)
        {
            return Err("invalidCatalog");
        }
        sum.checked_add(r.index.bytes).ok_or("spaceOverflow")
    })
}

/// Frozen expectations for candidate input snapshots. This does not replace
/// preparation's repository signature checks or held native/state locks.
#[cfg(target_os = "linux")]
pub fn candidate_input_specs(
    plan: &Plan,
) -> Result<Vec<crate::package_candidate_inputs::Spec>, &'static str> {
    use crate::package_candidate_inputs::Spec;
    let mut specs = artifacts_for(plan)?
        .into_iter()
        .map(|a| Spec {
            destination: format!("/packages/{}", a.filename),
            bytes: a.bytes,
            sha256: a.sha256,
        })
        .collect::<Vec<_>>();
    index_bytes()?;
    specs.extend(catalog()?.repositories.into_iter().map(|r| Spec {
        destination: format!("/packages/{}.adb", r.id),
        bytes: r.index.bytes,
        sha256: r.index.sha256,
    }));
    Ok(specs)
}

/// Selecting or verifying files does not clear core-system or recovery blockers.
pub fn artifacts_for(plan: &Plan) -> Result<Vec<Artifact>, &'static str> {
    plan.validate()?;
    let catalog: Catalog = serde_json::from_str(MANIFEST).map_err(|_| "invalidCatalog")?;
    let mut artifacts = Vec::new();
    for change in &plan.changes {
        let Some(version) = &change.to_version else {
            continue;
        };
        let matches: Vec<_> = catalog
            .artifacts
            .iter()
            .filter(|a| a.name == change.package && a.version == *version)
            .collect();
        if matches.len() != 1 {
            return Err("artifactNotFrozen");
        }
        let artifact = matches[0];
        if artifact.bytes == 0
            || artifact.bytes > 16 * 1024 * 1024
            || !fingerprint(&artifact.sha256)
            || !artifact.filename.ends_with(".apk")
            || artifact.filename.len() > 256
            || !artifact
                .filename
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+-~".contains(&b))
        {
            return Err("invalidCatalog");
        }
        artifacts.push(artifact.clone());
    }
    if artifacts.is_empty() {
        return Err("noArtifactsRequired");
    }
    Ok(artifacts)
}

pub fn space_required(artifacts: &[Artifact]) -> Result<u64, &'static str> {
    artifacts.iter().try_fold(
        STAGING_RESERVE
            .checked_add(index_bytes()?)
            .ok_or("spaceOverflow")?,
        |sum, artifact| sum.checked_add(artifact.bytes).ok_or("spaceOverflow"),
    )
}

pub fn check_space(available: u64, required: u64) -> Result<(), &'static str> {
    if required
        .checked_add(FREE_FLOOR)
        .is_none_or(|total| available < total)
    {
        Err("insufficientStagingSpace")
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::{
        package_preflight::{read_regular, run_apk, run_apk_discard, state},
        package_transaction_store::directory,
    };
    use sha2::{Digest, Sha256};
    use std::{
        ffi::CString,
        fs::File,
        io::Write,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::fs::MetadataExt,
        },
        path::{Path, PathBuf},
    };

    #[derive(Debug, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Report {
        pub schema_version: u8,
        pub plan_sha256: String,
        pub state_fingerprint: String,
        pub artifacts: Vec<Artifact>,
        pub payload_bytes: u64,
        pub index_bytes: u64,
        pub trust: &'static str,
        pub reserved_bytes: u64,
        pub available_bytes_before: u64,
        pub available_bytes_after: u64,
        pub space_scope: &'static str,
        pub installation_space: &'static str,
        pub can_execute: bool,
        pub recovery: &'static str,
    }

    /// Holds the staging lock while its owner inspects the report. Dropping this
    /// handle leaves evidence on disk, but no reusable execution token exists.
    pub struct PreparedArtifacts {
        pub report: Report,
        _directory: File,
        plan: Plan,
        artifacts: Vec<Artifact>,
    }

    impl PreparedArtifacts {
        pub(crate) fn verify_plan(&self, plan: &Plan) -> Result<(), &'static str> {
            if self.plan.digest() != plan.digest() {
                return Err("candidateArtifactPlanDiffers");
            }
            Ok(())
        }

        /// Fixed runtime/configuration tree construction, using the original
        /// authenticated plan. Source writers must be excluded by the service;
        /// repeated validation is not an atomic live-system snapshot.
        pub fn build_candidate_tree(
            &self,
            snapshot: &Path,
            destination: &Path,
        ) -> Result<CandidateTreeReport, &'static str> {
            super::build_live_candidate_tree(&self.plan, snapshot, destination)
        }
        /// Publish only the original plan's frozen inputs from this authenticated,
        /// locked stage. The service chooses the private candidate root; neither
        /// a public report nor this copy is an execution or recovery permit.
        pub fn stage_candidate(&self, root: &Path) -> Result<CandidateReport, &'static str> {
            if state()? != self.plan.before_fingerprint {
                return Err("stalePreflight");
            }
            let report = super::candidate::stage(&self.plan, &self._directory, root)?;
            if state()? != self.plan.before_fingerprint {
                return Err("stateChanged");
            }
            Ok(report)
        }
        pub fn assess_recovery(
            &self,
        ) -> Result<crate::package_script_policy::Policy, &'static str> {
            let footprint = self.authenticated_footprint()?;
            let installed = crate::package_installed_scope::inspect(&self.plan)?;
            let policy = crate::package_script_policy::Policy::new(
                &self.plan,
                installed.report().script_inventory.clone(),
                &footprint.packages,
                crate::package_script_policy::commit_hooks(
                    &File::open("/").map_err(|_| "targetUnavailable")?,
                )?,
            )?;
            if state()? != self.plan.before_fingerprint {
                return Err("stateChanged");
            }
            Ok(policy)
        }
        pub fn assess_backup(
            &self,
            storage: &Path,
        ) -> Result<crate::package_backup_budget::Budget, &'static str> {
            let targets = self.backup_targets()?;
            let report = crate::package_backup::Backup::assess_candidates(
                &File::open("/").map_err(|_| "targetUnavailable")?,
                storage,
                self.plan.digest(),
                targets,
            )?;
            if state()? != self.plan.before_fingerprint {
                return Err("stateChanged");
            }
            Ok(report)
        }

        pub fn backup_candidates(
            &self,
            destination: &Path,
        ) -> Result<crate::package_backup::Backup, &'static str> {
            let targets = self.backup_targets()?;
            let root = File::open("/").map_err(|_| "targetUnavailable")?;
            let backup = crate::package_backup::Backup::capture(
                &root,
                destination,
                self.plan.digest(),
                targets,
            )?;
            if state()? != self.plan.before_fingerprint {
                return Err("stateChanged");
            }
            Ok(backup)
        }

        fn backup_targets(&self) -> Result<std::collections::BTreeSet<String>, &'static str> {
            let footprint = self.authenticated_footprint()?;
            let installed = crate::package_installed_scope::inspect(&self.plan)?;
            let mut targets: std::collections::BTreeSet<String> = footprint
                .files
                .keys()
                .chain(footprint.directories.iter())
                .cloned()
                .collect();
            targets.extend(installed.targets());
            targets.extend(
                [
                    "lib/apk/db/installed",
                    "lib/apk/db/scripts.tar.gz",
                    "lib/apk/db/triggers",
                    "etc/apk/world",
                ]
                .map(str::to_owned),
            );
            Ok(targets)
        }

        /// Inspect only the authenticated, locked stage. Public report edits cannot
        /// alter the sealed identity. No extraction or package hooks are executed.
        pub fn assess_installation(
            &self,
        ) -> Result<crate::package_footprint::Assessment, &'static str> {
            let footprint = self.authenticated_footprint()?;
            let root = File::open("/").map_err(|_| "targetUnavailable")?;
            let hash = format!(
                "{:x}",
                Sha256::digest(serde_json::to_vec(&self.plan).map_err(|_| "invalidPlan")?)
            );
            let mut assessment = crate::package_footprint::linux::assess(footprint, &root, hash)?;
            if self.plan.changes.iter().any(|c| c.from_version.is_some()) {
                assessment.blockers.push("oldPackageFilesNotEvaluated");
            }
            if state()? != self.plan.before_fingerprint {
                return Err("stateChanged");
            }
            Ok(assessment)
        }

        fn authenticated_footprint(
            &self,
        ) -> Result<crate::package_footprint::Footprint, &'static str> {
            if state()? != self.plan.before_fingerprint {
                return Err("stalePreflight");
            }
            let mut footprint = crate::package_footprint::Footprint::new();
            for artifact in &self.artifacts {
                let path = descriptor_path(&self._directory).join(&artifact.filename);
                verify_bytes(&read_regular(&path, artifact.bytes)?, artifact)?;
                let metadata = run_apk(&[
                    "--no-network".into(),
                    "--no-cache".into(),
                    "--repositories-file".into(),
                    "/dev/null".into(),
                    "adbdump".into(),
                    "--format".into(),
                    "json".into(),
                    path.to_string_lossy().into_owned(),
                ])?;
                verify_bytes(&read_regular(&path, artifact.bytes)?, artifact)?;
                footprint.add(artifact, &metadata)?;
            }
            if state()? != self.plan.before_fingerprint {
                return Err("stateChanged");
            }
            Ok(footprint)
        }
    }

    fn descriptor_path(file: &File) -> PathBuf {
        PathBuf::from(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            file.as_raw_fd()
        ))
    }

    fn available(file: &File) -> Result<u64, &'static str> {
        let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::fstatvfs(file.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
            return Err("spaceUnavailable");
        }
        let stats = unsafe { stats.assume_init() };
        if stats.f_flag & libc::ST_RDONLY != 0 {
            return Err("readOnlyStaging");
        }
        let mut fs = std::mem::MaybeUninit::<libc::statfs>::uninit();
        if unsafe { libc::fstatfs(file.as_raw_fd(), fs.as_mut_ptr()) } != 0 {
            return Err("spaceUnavailable");
        }
        if i128::from(unsafe { fs.assume_init() }.f_type) == i128::from(libc::TMPFS_MAGIC) {
            return Err("volatileStaging");
        }
        stats
            .f_bavail
            .checked_mul(stats.f_frsize)
            .ok_or("spaceOverflow")
    }

    pub(super) fn allocate(directory: &File, name: &str, bytes: u64) -> Result<File, &'static str> {
        let name = CString::new(name).map_err(|_| "invalidArtifactPath")?;
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err("stagingWriteFailed");
        }
        let file = unsafe { File::from_raw_fd(fd) };
        if unsafe {
            libc::posix_fallocate(fd, 0, i64::try_from(bytes).map_err(|_| "spaceOverflow")?)
        } != 0
        {
            return Err("stagingAllocationFailed");
        }
        let metadata = file.metadata().map_err(|_| "stagingWriteFailed")?;
        if metadata.len() != bytes || metadata.blocks().saturating_mul(512) < bytes {
            return Err("stagingAllocationFailed");
        }
        Ok(file)
    }

    fn verify_bytes(bytes: &[u8], artifact: &Artifact) -> Result<(), &'static str> {
        if bytes.len() as u64 != artifact.bytes
            || format!("{:x}", Sha256::digest(bytes)) != artifact.sha256
        {
            return Err("artifactHashMismatch");
        }
        Ok(())
    }

    /// Internal only. Paths must be chosen by the service, never from an HTTP body.
    /// Uses only frozen local files and system keys; no download, scripts or APK writes.
    pub fn prepare(
        plan: &Plan,
        cache: &Path,
        staging: &Path,
    ) -> Result<PreparedArtifacts, &'static str> {
        let artifacts = artifacts_for(plan)?;
        let required = space_required(&artifacts)?;
        let before = state()?;
        if before != plan.before_fingerprint {
            return Err("stalePreflight");
        }
        if !run_apk(&["--version".into()])?.starts_with("apk-tools 3.0.5,") {
            return Err("unsupportedPlatform");
        }
        let cache = directory(cache, false).map_err(|_| "unsafeArtifactCache")?;
        let stage = directory(staging, true).map_err(|_| "unsafeStagingDirectory")?;
        let available_before = available(&stage)?;
        check_space(available_before, required)?;
        let reserve = allocate(&stage, "staging-reserve.bin", STAGING_RESERVE)?;
        reserve.sync_all().map_err(|_| "stagingWriteFailed")?;
        // Reserve every output before copying any bytes. A failed allocation leaves
        // an incomplete directory, never a successful report or executable plan.
        let mut outputs = artifacts
            .iter()
            .map(|a| allocate(&stage, &a.filename, a.bytes))
            .collect::<Result<Vec<_>, _>>()?;
        for (artifact, output) in artifacts.iter().zip(outputs.iter_mut()) {
            let bytes = read_regular(
                &descriptor_path(&cache).join(&artifact.filename),
                artifact.bytes,
            )
            .map_err(|_| "artifactUnavailable")?;
            verify_bytes(&bytes, artifact)?;
            output.write_all(&bytes).map_err(|_| "stagingWriteFailed")?;
            output.sync_all().map_err(|_| "stagingWriteFailed")?;
        }
        let mut args: Vec<String> = [
            "--no-network",
            "--no-cache",
            "--no-progress",
            "--repositories-file",
            "/dev/null",
            "--keys-dir",
            "/etc/apk/keys",
            "--quiet",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        for repo in &catalog()?.repositories {
            if repo.id.is_empty() || !repo.id.bytes().all(|b| b.is_ascii_lowercase()) {
                return Err("invalidCatalog");
            }
            let bytes = read_regular(
                &Path::new("/var/lib/elysium/package-catalog")
                    .join(&repo.id)
                    .join("packages.adb"),
                repo.index.bytes,
            )?;
            if bytes.len() as u64 != repo.index.bytes
                || format!("{:x}", Sha256::digest(&bytes)) != repo.index.sha256
            {
                return Err("catalogMismatch");
            }
            let name = format!("{}.adb", repo.id);
            let mut index = allocate(&stage, &name, repo.index.bytes)?;
            index.write_all(&bytes).map_err(|_| "stagingWriteFailed")?;
            index.sync_all().map_err(|_| "stagingWriteFailed")?;
            args.push("--repository".into());
            args.push(
                descriptor_path(&stage)
                    .join(name)
                    .to_string_lossy()
                    .into_owned(),
            );
        }
        stage.sync_all().map_err(|_| "stagingWriteFailed")?;
        let targets = artifacts
            .iter()
            .map(|a| format!("{}-{}", a.name, a.version))
            .collect::<Vec<_>>();
        // APK 3.0.5 parses '~' in a full package identity as a dependency
        // comparator outside search mode. Search avoids that parser, but its
        // complete result set must first equal our exact frozen identities.
        let mut query = args.clone();
        query.extend(
            [
                "query",
                "--match",
                "package",
                "--search",
                "--all-matches",
                "--fields",
                "package",
                "--format",
                "json",
                "--from",
                "repositories",
                "--",
            ]
            .map(str::to_owned),
        );
        query.extend(targets.clone());
        verify_selection(&run_apk(&query)?, &artifacts)?;
        // OpenWrt trusts signed repository indexes, not standalone package signatures.
        // fetch --stdout always checks the indexed metadata identity and every data
        // block, while sending the payload to /dev/null. Do not use --link or output
        // files: fetch may skip verification if a same-size destination already exists.
        args.extend([
            "fetch".into(),
            "--stdout".into(),
            "--match".into(),
            "package".into(),
            "--search".into(),
            "--from".into(),
            "repositories".into(),
            "--".into(),
        ]);
        args.extend(targets);
        run_apk_discard(&args).map_err(|_| "artifactTrustRejected")?;
        for artifact in &artifacts {
            let bytes = read_regular(
                &descriptor_path(&stage).join(&artifact.filename),
                artifact.bytes,
            )
            .map_err(|_| "stagingChanged")?;
            verify_bytes(&bytes, artifact)?;
        }
        if state()? != before {
            return Err("stateChanged");
        }
        let available_after = available(&stage)?;
        check_space(available_after, 0)?;
        Ok(PreparedArtifacts {
            plan: plan.clone(),
            artifacts: artifacts.clone(),
            report: Report {
                schema_version: 1,
                plan_sha256: format!(
                    "{:x}",
                    Sha256::digest(serde_json::to_vec(plan).map_err(|_| "invalidPlan")?)
                ),
                state_fingerprint: before,
                artifacts,
                payload_bytes: required - STAGING_RESERVE - index_bytes()?,
                index_bytes: index_bytes()?,
                trust: "signedIndexAndContent",
                reserved_bytes: STAGING_RESERVE,
                available_bytes_before: available_before,
                available_bytes_after: available_after,
                space_scope: "stagingOnly",
                installation_space: "notEvaluated",
                can_execute: false,
                recovery: "unavailable",
            },
            _directory: stage,
        })
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn build_live_candidate_tree(
    plan: &Plan,
    snapshot: &std::path::Path,
    destination: &std::path::Path,
) -> Result<CandidateTreeReport, &'static str> {
    use crate::package_preflight::state;
    if state()? != plan.before_fingerprint {
        return Err("stalePreflight");
    }
    let source = std::fs::File::open("/").map_err(|_| "runtimeSourceUnavailable")?;
    let report = build::build(&source, plan, snapshot, destination)?;
    if state()? != plan.before_fingerprint {
        return Err("stateChanged");
    }
    Ok(report)
}

#[cfg(target_os = "linux")]
pub use linux::{PreparedArtifacts, prepare};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        package_preflight::Action,
        package_transaction::{ChangeAction, PlannedChange},
    };
    fn plan() -> Plan {
        Plan {
            action: Action::Install,
            package: "mwan3".into(),
            before_fingerprint: "a".repeat(64),
            changes: vec![PlannedChange {
                action: ChangeAction::Install,
                package: "mwan3".into(),
                from_version: None,
                to_version: Some("2.12.0-r3".into()),
            }],
        }
    }
    #[test]
    fn frozen_identity_required_and_removal_needs_no_payload() {
        let mut p = plan();
        let artifacts = artifacts_for(&p).unwrap();
        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts[0].filename, "mwan3-2.12.0-r3.apk");
        assert!(verify_selection(r#"[{"package":"mwan3-2.12.0-r3"}]"#, &artifacts).is_ok());
        for wrong in [
            "[]",
            r#"[{"package":"mwan3-2.12.0-r30"}]"#,
            r#"[{"package":"mwan3-2.12.0-r3"},{"package":"mwan3-2.12.0-r3"}]"#,
            r#"[{"package":"mwan3-2.12.0-r3","extra":true}]"#,
            r#"[{"package":"other","package":"mwan3-2.12.0-r3"}]"#,
        ] {
            assert!(verify_selection(wrong, &artifacts).is_err());
        }
        let rpcd = catalog()
            .unwrap()
            .artifacts
            .into_iter()
            .find(|a| a.name == "rpcd")
            .unwrap();
        assert!(
            verify_selection(r#"[{"package":"rpcd-2026.07.19~e37ed9d8-r1"}]"#, &[rpcd]).is_ok()
        );
        p.changes[0].to_version = Some("2.12.0-r99".into());
        assert_eq!(artifacts_for(&p).unwrap_err(), "artifactNotFrozen");
        p.action = Action::Remove;
        p.changes[0].action = ChangeAction::Remove;
        p.changes[0].to_version = None;
        p.changes[0].from_version = Some("2.12.0-r3".into());
        assert_eq!(artifacts_for(&p).unwrap_err(), "noArtifactsRequired");
    }
    #[test]
    fn staging_budget_keeps_floor_and_checks_overflow() {
        let mut artifacts = artifacts_for(&plan()).unwrap();
        let required = space_required(&artifacts).unwrap();
        assert_eq!(
            required,
            artifacts[0].bytes + STAGING_RESERVE + index_bytes().unwrap()
        );
        assert!(check_space(required + FREE_FLOOR, required).is_ok());
        assert!(check_space(required + FREE_FLOOR - 1, required).is_err());
        assert!(check_space(u64::MAX, u64::MAX).is_err());
        artifacts[0].bytes = u64::MAX;
        assert!(space_required(&artifacts).is_err());
    }
}
