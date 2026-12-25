//! Compiled target payload metadata, bound to the original sealed inputs.
//! This rejects protected destinations before payload execution. It neither
//! approves later tree effects nor excludes writers or authorizes activation.
use crate::{package_artifacts, package_candidate_inputs::Inputs, package_transaction::Plan};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, io};

const CATALOG: &str =
    include_str!("../../../platform/openwrt/profiles/multi-uplink-payload-catalog.json");
const ARTIFACTS: &str =
    include_str!("../../../platform/openwrt/profiles/multi-uplink-artifacts.json");
const MAX_PATHS: usize = 16384;
const MAX_PATH_BYTES: usize = 8 * 1024 * 1024;
const MAX_BODY_BYTES: u64 = 64 * 1024 * 1024;
#[path = "package_candidate_ordinary_scope.rs"]
mod ordinary;
pub(crate) use ordinary::Selection as OrdinarySelection;
pub(crate) use ordinary::allows_parent as allows_ordinary_parent;
pub(crate) struct RpcdFile {
    pub(crate) path: &'static str,
    pub(crate) package: String,
    pub(crate) version: String,
    pub(crate) artifact_sha256: String,
    pub(crate) bytes: usize,
    pub(crate) mode: u32,
    pub(crate) sha256: String,
}

pub(crate) fn rpcd_files(plan: &Plan) -> io::Result<[RpcdFile; 3]> {
    use crate::{package_preflight::Action, package_transaction::ChangeAction};
    plan.validate().map_err(io::Error::other)?;
    if plan.action != Action::Upgrade
        || plan.package != "rpcd"
        || !plan
            .changes
            .iter()
            .any(|change| change.package == "rpcd" && change.action == ChangeAction::Upgrade)
    {
        return Err(invalid());
    }
    let artifacts = package_artifacts::artifacts_for(plan).map_err(io::Error::other)?;
    let catalog = decode(CATALOG)?;
    let file = |name, path| {
        let artifact = artifacts.iter().find(|artifact| artifact.name == name);
        let mut matching = catalog.packages.iter().filter(|package| {
            package.name == name
                && artifact.is_none_or(|artifact| {
                    package.version == artifact.version
                        && package.artifact_sha256 == artifact.sha256
                })
        });
        let package = matching.next().ok_or_else(invalid)?;
        if matching.next().is_some() {
            return Err(invalid());
        }
        match package.files.iter().find(|file| file.path() == path) {
            Some(Entry::File {
                bytes,
                mode: 0o755,
                sha256,
                ..
            }) => Ok(RpcdFile {
                path,
                package: package.name.clone(),
                version: package.version.clone(),
                artifact_sha256: package.artifact_sha256.clone(),
                bytes: usize::try_from(*bytes).map_err(io::Error::other)?,
                mode: 0o755,
                sha256: sha256.clone(),
            }),
            _ => Err(invalid()),
        }
    };
    Ok([
        file("rpcd", "sbin/rpcd")?,
        file("rpcd-mod-ucode", "usr/lib/rpcd/ucode.so")?,
        file("rpcd", "etc/uci-defaults/50-migrate-rpcd-ubus-sock.sh")?,
    ])
}

#[path = "package_candidate_configuration_scope.rs"]
mod configuration;
pub use configuration::Report as ConfigurationReport;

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
    directories: Vec<Directory>,
    files: Vec<Entry>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Directory {
    path: String,
    mode: u32,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum Entry {
    File {
        path: String,
        mode: u32,
        mtime: u64,
        bytes: u64,
        sha256: String,
    },
    Symlink {
        path: String,
        mode: u32,
        mtime: u64,
        #[serde(rename = "targetHex")]
        target_hex: String,
    },
}
// Paths are map keys: do not retain a second copy inside each object.
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
enum Object {
    File {
        mode: u32,
        mtime: u64,
        bytes: u64,
        sha256: String,
    },
    Symlink {
        mode: u32,
        mtime: u64,
        #[serde(rename = "targetHex")]
        target_hex: String,
    },
}
impl Entry {
    fn path(&self) -> &str {
        match self {
            Self::File { path, .. } | Self::Symlink { path, .. } => path,
        }
    }
    fn split(self) -> (String, Object) {
        match self {
            Self::File {
                path,
                mode,
                mtime,
                bytes,
                sha256,
            } => (
                path,
                Object::File {
                    mode,
                    mtime,
                    bytes,
                    sha256,
                },
            ),
            Self::Symlink {
                path,
                mode,
                mtime,
                target_hex,
            } => (
                path,
                Object::Symlink {
                    mode,
                    mtime,
                    target_hex,
                },
            ),
        }
    }
    fn valid(&self) -> bool {
        match self {
            Self::File {
                mode,
                mtime,
                bytes,
                sha256,
                ..
            } => {
                *mode <= 0o7777
                    && *mtime <= i64::MAX as u64
                    && *bytes <= 16 * 1024 * 1024
                    && crate::package_transaction::fingerprint(sha256)
                    && (*bytes != 0 || sha256 == &digest(b""))
            }
            Self::Symlink {
                mode,
                mtime,
                target_hex,
                ..
            } => {
                *mode == 0o777
                    && *mtime <= i64::MAX as u64
                    && !target_hex.is_empty()
                    && target_hex.len() <= 8192
                    && target_hex.len().is_multiple_of(2)
                    && target_hex
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    && target_hex.as_bytes().chunks_exact(2).all(|b| b != b"00")
            }
        }
    }
}
fn invalid() -> io::Error {
    io::Error::other("authenticated target payload metadata differs")
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
struct JsonDigest(Sha256);
impl io::Write for JsonDigest {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn json_digest<T: Serialize>(value: &T) -> io::Result<String> {
    let mut sink = JsonDigest(Sha256::new());
    serde_json::to_writer(&mut sink, value)?;
    Ok(format!("{:x}", sink.0.finalize()))
}
fn relative(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && !path.contains('\\')
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .all(|p| !p.is_empty() && p != "." && p != ".." && p.len() <= 255)
}
fn parent(path: &str) -> Option<&str> {
    path.rsplit_once('/').map(|(p, _)| p)
}
fn decode(text: &str) -> io::Result<Catalog> {
    if text.len() > 8 * 1024 * 1024 {
        return Err(invalid());
    }
    let catalog: Catalog = serde_json::from_str(text)?;
    let artifacts: serde_json::Value = serde_json::from_str(ARTIFACTS)?;
    let expected = json_digest(&artifacts)?;
    let artifacts = artifacts["artifacts"].as_array().ok_or_else(invalid)?;
    if catalog.schema_version != 1
        || catalog.scope != "frozenArtifactPayloadMetadataOnly"
        || catalog.artifact_catalog_sha256 != expected
        || catalog.packages.len() != artifacts.len()
    {
        return Err(invalid());
    }
    for (package, artifact) in catalog.packages.iter().zip(artifacts) {
        if artifact["name"] != package.name
            || artifact["version"] != package.version
            || artifact["sha256"] != package.artifact_sha256
            || package.directories.len() + package.files.len() > MAX_PATHS
        {
            return Err(invalid());
        }
        let mut paths = BTreeMap::new();
        let mut last = "";
        let mut path_bytes = 0usize;
        let mut body_bytes = 0u64;
        for directory in &package.directories {
            if !relative(&directory.path)
                || directory.mode != 0o755
                || directory.path.as_str() <= last
            {
                return Err(invalid());
            }
            last = &directory.path;
            paths.insert(directory.path.as_str(), true);
            path_bytes = path_bytes
                .checked_add(directory.path.len())
                .ok_or_else(invalid)?;
        }
        last = "";
        for file in &package.files {
            let path = file.path();
            if !relative(path)
                || !file.valid()
                || path <= last
                || paths.insert(path, false).is_some()
            {
                return Err(invalid());
            }
            last = path;
            path_bytes = path_bytes.checked_add(path.len()).ok_or_else(invalid)?;
            if let Entry::File { bytes, .. } = file {
                body_bytes = body_bytes.checked_add(*bytes).ok_or_else(invalid)?;
            }
        }
        if path_bytes > MAX_PATH_BYTES
            || body_bytes > MAX_BODY_BYTES
            || paths
                .keys()
                .any(|path| parent(path).is_some_and(|p| paths.get(p) != Some(&true)))
        {
            return Err(invalid());
        }
    }
    Ok(catalog)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ArtifactBinding {
    name: String,
    version: String,
    sha256: String,
}
#[derive(Default, Serialize)]
struct Selection {
    artifacts: Vec<ArtifactBinding>,
    directories: BTreeMap<String, u32>,
    files: BTreeMap<String, Object>,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub baseline_sha256: String,
    pub catalog_sha256: String,
    pub selected_sha256: String,
    pub packages: usize,
    pub directories: usize,
    pub regular_files: usize,
    pub symlinks: usize,
    pub body_bytes: u64,
    pub symlink_target_bytes: usize,
    pub configuration: ConfigurationReport,
    pub protected_destinations_checked: bool,
    pub effects_classified: bool,
    pub source_writers_excluded: bool,
    pub can_execute: bool,
}
pub(super) struct Scope {
    owner: u32,
    selection: Selection,
    report: Report,
}
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct MetadataMismatches {
    pub(super) kind: bool,
    pub(super) mode: bool,
    pub(super) uid: bool,
    pub(super) gid: bool,
    pub(super) mtime_seconds: bool,
    pub(super) mtime_nanoseconds: bool,
    pub(super) extended: bool,
    pub(super) file_flags: bool,
    pub(super) hardlinks: bool,
    pub(super) observed_file_flags: u32,
}
impl MetadataMismatches {
    pub(super) fn bits(self) -> u16 {
        [
            self.kind,
            self.mode,
            self.uid,
            self.gid,
            self.mtime_seconds,
            self.mtime_nanoseconds,
            self.extended,
            self.file_flags,
            self.hardlinks,
        ]
        .into_iter()
        .enumerate()
        .fold(0, |bits, (index, set)| bits | (u16::from(set) << index))
    }
    fn any(self) -> bool {
        self.bits() != 0
    }
}
pub(super) struct Match {
    pub(super) directory: bool,
    pub(super) body: bool,
    pub(super) metadata: bool,
    pub(super) mismatches: MetadataMismatches,
}
fn expected_attributes(
    a: &crate::package_backup::EffectAttributes,
    mode: u32,
    mtime: Option<u64>,
) -> MetadataMismatches {
    MetadataMismatches {
        mode: a.mode != mode,
        uid: a.uid != 0,
        gid: a.gid != 0,
        mtime_seconds: mtime.is_some_and(|t| a.mtime < 0 || a.mtime as u64 != t),
        mtime_nanoseconds: mtime.is_some() && a.mtime_nsec != 0,
        extended: !a.extended_empty,
        file_flags: a.file_flags != 0,
        observed_file_flags: a.file_flags,
        ..Default::default()
    }
}
fn target_bytes_match(hex: &str, bytes: &[u8]) -> bool {
    fn nibble(value: u8) -> u8 {
        if value <= b'9' {
            value - b'0'
        } else {
            value - b'a' + 10
        }
    }
    hex.len() == 2 * bytes.len()
        && hex
            .as_bytes()
            .chunks_exact(2)
            .zip(bytes)
            .all(|(pair, byte)| nibble(pair[0]) * 16 + nibble(pair[1]) == *byte)
}
impl Scope {
    #[cfg(test)]
    pub(super) fn metadata_fixture(plan: &Plan, baseline: &str) -> io::Result<Self> {
        Self::select(plan, baseline, decode(CATALOG)?)
    }
    // A relation to authenticated metadata is a diagnostic, never permission to
    // accept an effect. Unsupported inode flags/xattrs remain non-matching.
    pub(super) fn matches(
        &self,
        path: &str,
        object: Option<&crate::package_backup::EffectObject<'_>>,
    ) -> Option<Match> {
        use crate::package_backup::EffectObject as V;
        if let Some(expected) = self.selection.files.get(path) {
            let (body, mismatches) = match (expected, object) {
                (
                    Object::File {
                        mode,
                        mtime,
                        bytes,
                        sha256,
                    },
                    Some(V::File {
                        attributes,
                        bytes: n,
                        sha256: h,
                        links,
                        grouped,
                    }),
                ) => {
                    let mut mismatches = expected_attributes(attributes, *mode, Some(*mtime));
                    mismatches.hardlinks = *links != 1 || *grouped;
                    (*bytes == *n && sha256.as_str() == *h, mismatches)
                }
                (
                    Object::Symlink {
                        mode,
                        mtime,
                        target_hex,
                    },
                    Some(V::Symlink { attributes, target }),
                ) => (
                    target_bytes_match(target_hex, target),
                    expected_attributes(attributes, *mode, Some(*mtime)),
                ),
                _ => (
                    false,
                    MetadataMismatches {
                        kind: true,
                        ..Default::default()
                    },
                ),
            };
            return Some(Match {
                directory: false,
                body,
                metadata: !mismatches.any(),
                mismatches,
            });
        }
        self.selection.directories.get(path).map(|mode| {
            let (body, mismatches) = match object {
                Some(V::Directory { attributes, .. }) => {
                    (true, expected_attributes(attributes, *mode, None))
                }
                _ => (
                    false,
                    MetadataMismatches {
                        kind: true,
                        ..Default::default()
                    },
                ),
            };
            Match {
                directory: true,
                body,
                metadata: !mismatches.any(),
                mismatches,
            }
        })
    }
    pub(super) fn capture(plan: &Plan, baseline: &str, inputs: &Inputs) -> io::Result<Self> {
        // Keep the original verification once, before any target metadata is used.
        inputs.verify_frozen_artifacts(plan)?;
        Self::select(plan, baseline, decode(CATALOG)?)
    }
    fn select(plan: &Plan, baseline: &str, catalog: Catalog) -> io::Result<Self> {
        plan.validate().map_err(io::Error::other)?;
        if !crate::package_transaction::fingerprint(baseline) {
            return Err(invalid());
        }
        let artifacts = if plan.changes.iter().all(|c| c.to_version.is_none()) {
            vec![]
        } else {
            package_artifacts::artifacts_for(plan).map_err(io::Error::other)?
        };
        let mut selection = Selection::default();
        let configuration_catalog = configuration::Catalog::load(&catalog)?;
        for package in catalog.packages {
            if !artifacts.iter().any(|a| {
                a.name == package.name
                    && a.version == package.version
                    && a.sha256 == package.artifact_sha256
            }) {
                continue;
            }
            selection.artifacts.push(ArtifactBinding {
                name: package.name,
                version: package.version,
                sha256: package.artifact_sha256,
            });
            for directory in package.directories {
                crate::package_candidate_native::validate_payload_path(&directory.path, true)?;
                if selection
                    .directories
                    .insert(directory.path, directory.mode)
                    .is_some_and(|old| old != directory.mode)
                {
                    return Err(invalid());
                }
            }
            for file in package.files {
                crate::package_candidate_native::validate_payload_path(file.path(), false)?;
                let (path, object) = file.split();
                if selection.files.insert(path, object).is_some() {
                    return Err(invalid());
                }
            }
        }
        let count = selection.files.len() + selection.directories.len();
        let path_bytes: usize = selection
            .files
            .keys()
            .chain(selection.directories.keys())
            .map(String::len)
            .sum();
        if selection.artifacts.len() != artifacts.len()
            || count > MAX_PATHS
            || path_bytes > MAX_PATH_BYTES
            || selection
                .files
                .keys()
                .any(|p| selection.directories.contains_key(p))
            || selection
                .files
                .keys()
                .chain(selection.directories.keys())
                .any(|p| {
                    parent(p).is_some_and(|parent| !selection.directories.contains_key(parent))
                })
        {
            return Err(invalid());
        }
        let mut regular_files = 0;
        let mut body_bytes = 0u64;
        let mut symlink_target_bytes = 0;
        for file in selection.files.values() {
            match file {
                Object::File { bytes, .. } => {
                    regular_files += 1;
                    body_bytes = body_bytes.checked_add(*bytes).ok_or_else(invalid)?;
                }
                Object::Symlink { target_hex, .. } => symlink_target_bytes += target_hex.len() / 2,
            }
        }
        if body_bytes > MAX_BODY_BYTES {
            return Err(invalid());
        }
        let selected_sha256 = json_digest(&selection)?;
        let configuration =
            configuration_catalog.select(plan, baseline, &selected_sha256, &selection)?;
        let report = Report {
            scope: "originalSealedInputsTargetPayloadMetadataOnly",
            plan_sha256: plan.digest(),
            baseline_sha256: baseline.into(),
            catalog_sha256: digest(CATALOG.as_bytes()),
            selected_sha256,
            packages: selection.artifacts.len(),
            directories: selection.directories.len(),
            regular_files,
            symlinks: selection.files.len() - regular_files,
            body_bytes,
            symlink_target_bytes,
            configuration,
            protected_destinations_checked: true,
            effects_classified: false,
            source_writers_excluded: false,
            can_execute: false,
        };
        let scope = Self {
            owner: std::process::id(),
            selection,
            report,
        };
        scope.validate(&plan.digest(), baseline)?;
        Ok(scope)
    }
    pub(super) fn report(&self) -> &Report {
        &self.report
    }
    pub(super) fn validate(&self, plan: &str, baseline: &str) -> io::Result<()> {
        self.report
            .configuration
            .validate(plan, baseline, &self.report.selected_sha256)?;
        // Private immutable maps: do not serialize/hash all paths for each script
        // event. No report or deserialized value can construct this binding.
        if self.owner != std::process::id()
            || self.report.plan_sha256 != plan
            || self.report.baseline_sha256 != baseline
            || self.selection.files.len() != self.report.regular_files + self.report.symlinks
            || self.selection.directories.len() != self.report.directories
            || self.selection.artifacts.len() != self.report.packages
            || !self.report.protected_destinations_checked
            || self.report.effects_classified
            || self.report.source_writers_excluded
            || self.report.can_execute
        {
            return Err(invalid());
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "package_candidate_payload_relation_tests.rs"]
mod relation_tests;
#[cfg(test)]
#[path = "package_candidate_payload_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "package_candidate_payload_metadata_tests.rs"]
mod metadata_tests;
