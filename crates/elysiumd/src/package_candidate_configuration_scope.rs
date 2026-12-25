//! Compiled, authenticated configuration metadata; never write authority.
use super::{
    ArtifactBinding, Catalog as PayloadCatalog, Entry, Object, Selection, digest, invalid, relative,
};
use crate::package_transaction::{Plan, fingerprint};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, io};

const SOURCE: &str =
    include_str!("../../../platform/openwrt/profiles/multi-uplink-configuration-catalog.json");
const MAX_CATALOG: usize = 1024 * 1024;
const MAX_DECLARATION: usize = 65536;
const MAX_CONFIGURATIONS: usize = 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireCatalog {
    schema_version: u8,
    scope: String,
    artifact_catalog_sha256: String,
    payload_catalog_sha256: String,
    packages: Vec<Package>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Package {
    name: String,
    version: String,
    artifact_sha256: String,
    declaration: Option<Declaration>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Declaration {
    path: String,
    bytes: usize,
    sha256: String,
    body: String,
}
fn visit_rules(
    body: &str,
    mut visit: impl FnMut(&str, &str) -> io::Result<()>,
) -> io::Result<usize> {
    if body.len() > MAX_DECLARATION
        || body.contains('\r')
        || (!body.is_empty() && !body.ends_with('\n'))
    {
        return Err(invalid());
    }
    let mut seen = BTreeSet::new();
    for line in body.lines() {
        let (absolute, sha256) = line.split_once(' ').ok_or_else(invalid)?;
        let path = absolute.strip_prefix('/').ok_or_else(invalid)?;
        if !relative(path)
            || !fingerprint(sha256)
            || seen.len() == MAX_CONFIGURATIONS
            || !seen.insert(path)
        {
            return Err(invalid());
        }
        visit(path, sha256)?;
    }
    Ok(seen.len())
}
pub(super) struct Catalog {
    packages: Vec<Package>,
    sha256: String,
}
impl Catalog {
    pub(super) fn load(payload: &PayloadCatalog) -> io::Result<Self> {
        Self::decode(SOURCE, payload)
    }
    fn decode(text: &str, payload: &PayloadCatalog) -> io::Result<Self> {
        if text.len() > MAX_CATALOG {
            return Err(invalid());
        }
        let wire: WireCatalog = serde_json::from_str(text)?;
        if wire.schema_version != 1
            || wire.scope != "frozenArtifactConfigurationDeclarationsOnly"
            || wire.artifact_catalog_sha256 != digest(super::ARTIFACTS.as_bytes())
            || wire.payload_catalog_sha256 != digest(super::CATALOG.as_bytes())
            || wire.packages.len() != payload.packages.len()
        {
            return Err(invalid());
        }
        let mut total = 0usize;
        for (package, original) in wire.packages.iter().zip(&payload.packages) {
            if package.name != original.name
                || package.version != original.version
                || package.artifact_sha256 != original.artifact_sha256
            {
                return Err(invalid());
            }
            let expected_path = format!("lib/apk/packages/{}.conffiles_static", package.name);
            let find = |path: &str| {
                original
                    .files
                    .binary_search_by(|entry| entry.path().cmp(path))
                    .ok()
                    .map(|i| &original.files[i])
            };
            let original_declaration = find(&expected_path);
            match (&package.declaration, original_declaration) {
                (None, None) => {}
                (Some(declaration), Some(Entry::File { bytes, sha256, .. })) => {
                    if declaration.path != expected_path
                        || declaration.bytes != declaration.body.len()
                        || declaration.bytes > MAX_DECLARATION
                        || declaration.bytes as u64 != *bytes
                        || declaration.sha256 != *sha256
                        || digest(declaration.body.as_bytes()) != *sha256
                    {
                        return Err(invalid());
                    }
                    total += visit_rules(&declaration.body, |path, checksum| match find(path) {
                        Some(Entry::File { sha256, .. }) if sha256 == checksum => Ok(()),
                        _ => Err(invalid()),
                    })?;
                    if total > MAX_CONFIGURATIONS {
                        return Err(invalid());
                    }
                }
                _ => return Err(invalid()),
            }
        }
        Ok(Self {
            packages: wire.packages,
            sha256: digest(text.as_bytes()),
        })
    }
    pub(super) fn select(
        &self,
        plan: &Plan,
        baseline: &str,
        selected: &str,
        payload: &Selection,
    ) -> io::Result<Report> {
        let mut sink = super::JsonDigest(Sha256::new());
        serde_json::to_writer(
            &mut sink,
            &(
                "authenticatedConfigurationDeclarations-v1",
                plan.digest(),
                baseline,
                &self.sha256,
                selected,
            ),
        )?;
        let mut files = 0usize;
        let mut configurations = 0usize;
        let mut declaration_bytes = 0usize;
        let mut default_body_bytes = 0u64;
        for package in &self.packages {
            if !payload.artifacts.iter().any(|a: &ArtifactBinding| {
                a.name == package.name
                    && a.version == package.version
                    && a.sha256 == package.artifact_sha256
            }) {
                continue;
            }
            let Some(declaration) = &package.declaration else {
                continue;
            };
            match payload.files.get(&declaration.path) {
                Some(Object::File { bytes, sha256, .. })
                    if *bytes == declaration.bytes as u64 && *sha256 == declaration.sha256 => {}
                _ => return Err(invalid()),
            }
            files += 1;
            declaration_bytes += declaration.bytes;
            configurations += visit_rules(&declaration.body, |path, checksum| {
                match payload.files.get(path) {
                    Some(Object::File { bytes, sha256, .. }) if sha256 == checksum => {
                        default_body_bytes =
                            default_body_bytes.checked_add(*bytes).ok_or_else(invalid)?
                    }
                    _ => return Err(invalid()),
                }
                serde_json::to_writer(
                    &mut sink,
                    &(
                        &package.name,
                        &package.version,
                        &package.artifact_sha256,
                        &declaration.path,
                        &declaration.sha256,
                        path,
                        checksum,
                    ),
                )?;
                Ok(())
            })?;
        }
        let report = Report {
            scope: "originalSealedInputsConfigurationMetadataOnly",
            plan_sha256: plan.digest(),
            baseline_sha256: baseline.into(),
            catalog_sha256: self.sha256.clone(),
            target_selection_sha256: selected.into(),
            configuration_selection_sha256: format!("{:x}", sink.0.finalize()),
            packages: payload.artifacts.len(),
            declaration_files: files,
            configurations,
            declaration_bytes,
            default_body_bytes,
            configuration_policy_approved: false,
            source_writers_excluded: false,
            can_execute: false,
        };
        report.validate(&plan.digest(), baseline, selected)?;
        Ok(report)
    }
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub baseline_sha256: String,
    pub catalog_sha256: String,
    pub target_selection_sha256: String,
    pub configuration_selection_sha256: String,
    pub packages: usize,
    pub declaration_files: usize,
    pub configurations: usize,
    pub declaration_bytes: usize,
    pub default_body_bytes: u64,
    pub configuration_policy_approved: bool,
    pub source_writers_excluded: bool,
    pub can_execute: bool,
}
impl Report {
    pub(super) fn validate(&self, plan: &str, baseline: &str, selected: &str) -> io::Result<()> {
        if self.scope != "originalSealedInputsConfigurationMetadataOnly"
            || self.plan_sha256 != plan
            || self.baseline_sha256 != baseline
            || self.target_selection_sha256 != selected
            || !fingerprint(&self.catalog_sha256)
            || !fingerprint(&self.configuration_selection_sha256)
            || self.declaration_files > self.packages
            || self.configurations > MAX_CONFIGURATIONS
            || self.declaration_bytes > MAX_CATALOG
            || self.default_body_bytes > super::MAX_BODY_BYTES
            || self.configuration_policy_approved
            || self.source_writers_excluded
            || self.can_execute
        {
            return Err(invalid());
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "package_candidate_configuration_tests.rs"]
mod tests;
