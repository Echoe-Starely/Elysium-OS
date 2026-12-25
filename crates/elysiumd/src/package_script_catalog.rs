//! Compiled, reviewed expectations for the existing frozen-only product scope.
//! Artifact bytes must independently match original sealed Inputs before use.
use super::{Hook, TargetScripts};
use crate::{package_artifacts, package_transaction::Plan};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const FROZEN_CATALOG: &str =
    include_str!("../../../platform/openwrt/profiles/multi-uplink-script-catalog.json");
const ARTIFACTS: &str =
    include_str!("../../../platform/openwrt/profiles/multi-uplink-artifacts.json");
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Catalog {
    schema_version: u8,
    scope: String,
    artifact_catalog_sha256: String,
    tools: BTreeMap<String, String>,
    packages: Vec<Package>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Package {
    name: String,
    version: String,
    artifact_sha256: String,
    hooks: Vec<Body>,
    triggers: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    kind: String,
    bytes: usize,
    sha256: String,
}
fn decode(text: &str) -> Result<Catalog, &'static str> {
    let catalog: Catalog = serde_json::from_str(text).map_err(|_| "invalidFrozenScriptCatalog")?;
    let artifacts: serde_json::Value =
        serde_json::from_str(ARTIFACTS).map_err(|_| "invalidCatalog")?;
    let catalog_hash = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&artifacts).map_err(|_| "invalidCatalog")?)
    );
    let artifacts = artifacts["artifacts"].as_array().ok_or("invalidCatalog")?;
    let mut seen = BTreeSet::new();
    if catalog.schema_version != 1
        || catalog.scope != "frozenArtifactScriptDigestsOnly"
        || catalog.artifact_catalog_sha256 != catalog_hash
        || catalog.packages.len() != artifacts.len()
        || catalog.tools.len() != 5
        || [
            "apk",
            "libc.so",
            "libmbedcrypto.so.16",
            "libz.so.1",
            "libgcc_s.so.1",
        ]
        .iter()
        .any(|name| {
            !catalog
                .tools
                .get(*name)
                .is_some_and(|s| crate::package_transaction::fingerprint(s))
        })
    {
        return Err("invalidFrozenScriptCatalog");
    }
    for package in &catalog.packages {
        if !seen.insert((&package.name, &package.version))
            || !artifacts.iter().any(|a| {
                a["name"] == package.name
                    && a["version"] == package.version
                    && a["sha256"] == package.artifact_sha256
            })
        {
            return Err("invalidFrozenScriptCatalog");
        }
        super::validate_patterns(&package.triggers)?;
        let mut kinds = BTreeSet::new();
        for hook in &package.hooks {
            if !super::HOOKS.contains(&hook.kind.as_str())
                || !kinds.insert(hook.kind.as_str())
                || hook.bytes > super::MAX_SCRIPT
                || !crate::package_transaction::fingerprint(&hook.sha256)
            {
                return Err("invalidFrozenScriptCatalog");
            }
        }
        if !package.triggers.is_empty() && !kinds.contains("trigger") {
            return Err("invalidFrozenScriptCatalog");
        }
    }
    Ok(catalog)
}
pub(crate) fn frozen_targets(plan: &Plan) -> Result<Vec<TargetScripts>, &'static str> {
    let catalog = decode(FROZEN_CATALOG)?;
    if plan.changes.iter().all(|c| c.to_version.is_none()) {
        return Ok(vec![]);
    }
    package_artifacts::artifacts_for(plan)?
        .iter()
        .map(|artifact| {
            let p = catalog
                .packages
                .iter()
                .find(|p| {
                    p.name == artifact.name
                        && p.version == artifact.version
                        && p.artifact_sha256 == artifact.sha256
                })
                .ok_or("missingFrozenScriptCatalogEntry")?;
            Ok(TargetScripts {
                package: p.name.clone(),
                version: p.version.clone(),
                patterns: p.triggers.clone(),
                hooks: p
                    .hooks
                    .iter()
                    .map(|h| Hook {
                        package: p.name.clone(),
                        version: p.version.clone(),
                        origin: "authenticatedTarget",
                        hook: h.kind.clone(),
                        bytes: h.bytes,
                        sha256: h.sha256.clone(),
                    })
                    .collect(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn catalog_covers_exact_artifacts_and_rejects_changed_identity_or_incomplete_coverage() {
        assert_eq!(decode(FROZEN_CATALOG).unwrap().packages.len(), 50);
        let source: serde_json::Value = serde_json::from_str(FROZEN_CATALOG).unwrap();
        for change in [
            "artifact",
            "coverage",
            "body",
            "kind",
            "duplicate",
            "trigger",
            "manifest",
        ] {
            let mut changed = source.clone();
            match change {
                "artifact" => changed["packages"][0]["artifactSha256"] = "0".repeat(64).into(),
                "coverage" => {
                    changed["packages"].as_array_mut().unwrap().pop();
                }
                "body" => {
                    changed["packages"][0]["hooks"] = serde_json::json!([{"kind":"post-install","bytes":1048577,"sha256":"a".repeat(64)}])
                }
                "kind" => {
                    changed["packages"][0]["hooks"] =
                        serde_json::json!([{"kind":"unknown","bytes":1,"sha256":"a".repeat(64)}])
                }
                "duplicate" => changed["packages"][1] = changed["packages"][0].clone(),
                "trigger" => {
                    changed["packages"][0]["hooks"] = serde_json::json!([]);
                    changed["packages"][0]["triggers"] = serde_json::json!(["/etc/*"]);
                }
                _ => changed["artifactCatalogSha256"] = "0".repeat(64).into(),
            }
            assert!(decode(&changed.to_string()).is_err(), "{change}");
        }
    }
}
