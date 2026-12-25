//! Original-worker preparation of authenticated target init bodies.
//! These seals are not published, executed, or used to authorize mutable paths.
use crate::{package_artifacts, package_candidate_inputs::seal, package_transaction::Plan};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs::File, io, os::fd::AsRawFd};

const CATALOG: &str =
    include_str!("../../../platform/openwrt/profiles/multi-uplink-init-catalog.json");
const ARTIFACTS: &str =
    include_str!("../../../platform/openwrt/profiles/multi-uplink-artifacts.json");
const MAX_BODY: usize = 65536;
const MAX_TOTAL: usize = 256 * 1024;
const MAX_FILES: usize = 16;
const SEALS: i32 = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Catalog {
    schema_version: u8,
    scope: String,
    artifact_catalog_sha256: String,
    packages: Vec<Package>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Package {
    name: String,
    version: String,
    artifact_sha256: String,
    files: Vec<Body>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    path: String,
    mode: u32,
    bytes: usize,
    sha256: String,
    body: String,
}
fn invalid() -> io::Error {
    io::Error::other("authenticated target init preparation differs")
}
fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn canonical<T: Serialize>(value: &T) -> io::Result<Vec<u8>> {
    Ok(serde_json::to_vec(&serde_json::to_value(value)?)?)
}
pub(super) fn reviewed_mode(package: &str, version: &str, path: &str) -> Option<u32> {
    if let Some(name) = path.strip_prefix("/etc/init.d/") {
        return (!name.is_empty()
            && name.len() <= 64
            && name.as_bytes()[0].is_ascii_alphanumeric()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)))
        .then_some(0o755);
    }
    (package == "mwan3"
        && version == "2.12.0-r3"
        && ["/lib/mwan3/common.sh", "/lib/mwan3/mwan3.sh"].contains(&path))
    .then_some(0o644)
}
pub(super) fn header(mode: u32) -> &'static [u8] {
    if mode == 0o755 {
        b"#!/bin/sh /etc/rc.common\n"
    } else {
        b"#!/bin/sh\n"
    }
}
pub(super) fn reviewed_body(package: &str, version: &str, path: &str) -> io::Result<Vec<u8>> {
    decode(CATALOG)?
        .packages
        .into_iter()
        .find(|p| p.name == package && p.version == version)
        .and_then(|p| p.files.into_iter().find(|f| f.path == path))
        .map(|f| f.body.into_bytes())
        .ok_or_else(invalid)
}
fn decode(text: &str) -> io::Result<Catalog> {
    let catalog: Catalog = serde_json::from_str(text)?;
    let artifacts: serde_json::Value = serde_json::from_str(ARTIFACTS)?;
    let expected = digest(&canonical(&artifacts)?);
    let artifacts = artifacts["artifacts"].as_array().ok_or_else(invalid)?;
    if catalog.schema_version != 2
        || catalog.scope != "frozenArtifactInitAndReviewedMwan3ShellBodiesOnly"
        || catalog.artifact_catalog_sha256 != expected
        || catalog.packages.len() != artifacts.len()
    {
        return Err(invalid());
    }
    let mut identities = BTreeSet::new();
    let mut count = 0usize;
    let mut total = 0usize;
    for package in &catalog.packages {
        if !identities.insert((&package.name, &package.version))
            || !artifacts.iter().any(|a| {
                a["name"] == package.name
                    && a["version"] == package.version
                    && a["sha256"] == package.artifact_sha256
            })
        {
            return Err(invalid());
        }
        let mut paths = BTreeSet::new();
        for file in &package.files {
            if reviewed_mode(&package.name, &package.version, &file.path) != Some(file.mode)
                || !paths.insert(&file.path)
                || file.bytes == 0
                || file.bytes > MAX_BODY
                || file.bytes != file.body.len()
                || file.body.as_bytes().contains(&0)
                || !file.body.as_bytes().starts_with(header(file.mode))
                || digest(file.body.as_bytes()) != file.sha256
            {
                return Err(invalid());
            }
            count = count.checked_add(1).ok_or_else(invalid)?;
            total = total.checked_add(file.bytes).ok_or_else(invalid)?;
            if count > MAX_FILES || total > MAX_TOTAL {
                return Err(invalid());
            }
        }
    }
    Ok(catalog)
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryReport {
    pub package: String,
    pub version: String,
    pub artifact_sha256: String,
    pub path: String,
    pub mode: u32,
    pub bytes: usize,
    pub sha256: String,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub baseline_sha256: String,
    pub catalog_sha256: String,
    pub selected_sha256: String,
    pub files: Vec<EntryReport>,
    pub total_bytes: usize,
    pub snapshots_published: bool,
    pub execution_uses_snapshots: bool,
    pub can_execute: bool,
}
pub(crate) struct Targets {
    owner: u32,
    entries: Vec<File>,
    report: Report,
}
impl Targets {
    // The owner must have already verified the same original sealed Inputs.
    // No caller-selected body, expected digest, or serialized report is accepted.
    pub(crate) fn capture(plan: &Plan, baseline: &str) -> io::Result<Self> {
        plan.validate().map_err(io::Error::other)?;
        if !crate::package_transaction::fingerprint(baseline) {
            return Err(invalid());
        }
        let catalog = decode(CATALOG)?;
        let artifacts = if plan.changes.iter().all(|c| c.to_version.is_none()) {
            vec![]
        } else {
            package_artifacts::artifacts_for(plan).map_err(io::Error::other)?
        };
        let mut entries = Vec::new();
        let mut files = Vec::new();
        let mut selected_paths = BTreeSet::new();
        for artifact in artifacts {
            let package = catalog
                .packages
                .iter()
                .find(|p| {
                    p.name == artifact.name
                        && p.version == artifact.version
                        && p.artifact_sha256 == artifact.sha256
                })
                .ok_or_else(invalid)?;
            for body in &package.files {
                if !selected_paths.insert(&body.path) {
                    return Err(invalid());
                }
                entries.push(seal_body(body.body.as_bytes())?);
                files.push(EntryReport {
                    package: package.name.clone(),
                    version: package.version.clone(),
                    artifact_sha256: package.artifact_sha256.clone(),
                    path: body.path.clone(),
                    mode: body.mode,
                    bytes: body.bytes,
                    sha256: body.sha256.clone(),
                });
            }
        }
        let report = Report {
            scope: "sealedAuthenticatedTargetInitAndFixedLibrariesPreparationOnly",
            plan_sha256: plan.digest(),
            baseline_sha256: baseline.into(),
            catalog_sha256: digest(&canonical(&serde_json::from_str::<serde_json::Value>(
                CATALOG,
            )?)?),
            selected_sha256: digest(&canonical(&files)?),
            total_bytes: files.iter().map(|f| f.bytes).sum(),
            files,
            snapshots_published: false,
            execution_uses_snapshots: false,
            can_execute: false,
        };
        let value = Self {
            owner: std::process::id(),
            entries,
            report,
        };
        value.validate(&plan.digest(), baseline)?;
        Ok(value)
    }
    pub(super) fn items(&self) -> impl Iterator<Item = (&File, &EntryReport)> {
        self.entries.iter().zip(&self.report.files)
    }
    pub(crate) fn report(&self) -> &Report {
        &self.report
    }
    pub(crate) fn validate(&self, plan: &str, baseline: &str) -> io::Result<()> {
        if self.owner != std::process::id()
            || self.report.plan_sha256 != plan
            || self.report.baseline_sha256 != baseline
            || self.entries.len() != self.report.files.len()
            || self.report.snapshots_published
            || self.report.execution_uses_snapshots
            || self.report.can_execute
        {
            return Err(invalid());
        }
        for (file, expected) in self.entries.iter().zip(&self.report.files) {
            validate_sealed(file, expected.bytes)?;
        }
        Ok(())
    }
}

pub(super) fn seal_body(body: &[u8]) -> io::Result<File> {
    let file = seal(body)?;
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o400) } != 0 {
        return Err(io::Error::last_os_error());
    }
    validate_sealed(&file, body.len())?;
    Ok(file)
}
pub(super) fn validate_sealed(file: &File, bytes: usize) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let m = file.metadata()?;
    if !m.is_file()
        || m.nlink() != 0
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o7777 != 0o400
        || m.len() != bytes as u64
        || unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) } != SEALS
        || unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) } != libc::FD_CLOEXEC
    {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::FileExt;
    fn plan(remove: bool) -> Plan {
        serde_json::from_value(serde_json::json!({"action":if remove {"remove"} else {"upgrade"},"package":"rpcd","beforeFingerprint":"a".repeat(64),"changes":[{"action":if remove {"remove"} else {"upgrade"},"package":"rpcd","fromVersion":"2026.06.04~28faf640-r1","toVersion":if remove {None} else {Some("2026.07.19~e37ed9d8-r1")}}]})).unwrap()
    }
    #[test]
    fn catalog_binds_all_artifacts_and_rejects_modified_bodies_paths_or_identity() {
        let catalog = decode(CATALOG).unwrap();
        assert_eq!(catalog.packages.len(), 50);
        assert_eq!(
            catalog
                .packages
                .iter()
                .map(|p| p.files.len())
                .sum::<usize>(),
            4
        );
        let original: serde_json::Value = serde_json::from_str(CATALOG).unwrap();
        let index = original["packages"]
            .as_array()
            .unwrap()
            .iter()
            .position(|p| p["name"] == "rpcd")
            .unwrap();
        for case in 0..10 {
            let mut value = original.clone();
            match case {
                0 => value["scope"] = "other".into(),
                1 => value["artifactCatalogSha256"] = "0".repeat(64).into(),
                2 => value["packages"][index]["artifactSha256"] = "0".repeat(64).into(),
                3 => {
                    value["packages"].as_array_mut().unwrap().pop();
                }
                4 => {
                    value["packages"][index]["files"][0]["body"] =
                        "#!/bin/sh\nprintf changed\n".into()
                }
                5 => value["packages"][index]["files"][0]["path"] = "/etc/init.d/../rpcd".into(),
                6 => value["packages"][index]["files"][0]["mode"] = 0o777.into(),
                7 => value["packages"][index]["files"][0]["bytes"] = 65537.into(),
                8 => {
                    let duplicate = value["packages"][index]["files"][0].clone();
                    value["packages"][index]["files"]
                        .as_array_mut()
                        .unwrap()
                        .push(duplicate);
                }
                _ => value["packages"][0] = value["packages"][index].clone(),
            }
            assert!(decode(&value.to_string()).is_err(), "case {case}");
        }
    }
    #[test]
    fn selected_bodies_are_sealed_nonexecutable_and_bound_to_owner_plan_and_baseline() {
        let plan = plan(false);
        let mut targets = Targets::capture(&plan, &"b".repeat(64)).unwrap();
        assert_eq!(targets.report.files.len(), 1);
        assert_eq!(targets.report.files[0].path, "/etc/init.d/rpcd");
        assert_eq!(targets.report.total_bytes, 393);
        let file = &targets.entries[0];
        let mut bytes = vec![0; 393];
        file.read_exact_at(&mut bytes, 0).unwrap();
        assert_eq!(digest(&bytes), targets.report.files[0].sha256);
        assert!(file.write_at(b"changed", 0).is_err());
        assert!(file.set_len(0).is_err());
        assert!(
            !targets.report.snapshots_published
                && !targets.report.execution_uses_snapshots
                && !targets.report.can_execute
        );
        assert!(targets.validate(&"c".repeat(64), &"b".repeat(64)).is_err());
        assert!(targets.validate(&plan.digest(), &"c".repeat(64)).is_err());
        targets.owner = targets.owner.wrapping_add(1);
        assert!(targets.validate(&plan.digest(), &"b".repeat(64)).is_err());
    }
    #[test]
    fn removal_prepares_no_target_bodies_and_public_report_cannot_replace_held_state() {
        let plan = plan(true);
        let targets = Targets::capture(&plan, &"b".repeat(64)).unwrap();
        assert!(targets.report.files.is_empty() && targets.entries.is_empty());
        assert_eq!(targets.report.total_bytes, 0);
        let mut public = targets.report().clone();
        public.plan_sha256 = "c".repeat(64);
        public.can_execute = true;
        targets.validate(&plan.digest(), &"b".repeat(64)).unwrap();
        assert!(!targets.report().can_execute && public.can_execute);
    }
}
