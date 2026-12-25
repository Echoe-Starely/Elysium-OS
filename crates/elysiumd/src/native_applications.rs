//! Bounded, read-only application declarations. Declarations never grant authority.
use crate::contract::SnapshotSource;
#[cfg(any(target_os = "linux", test))]
use crate::package_inventory::{InstalledPackage, PackageInventory};
use serde::{Deserialize, Serialize};
#[cfg(any(target_os = "linux", test))]
use std::collections::{BTreeMap, BTreeSet};

pub const ROOT: &str = "/usr/share/elysium/applications";
#[cfg(any(target_os = "linux", test))]
const MAX_APPLICATIONS: usize = 64;
#[cfg(any(target_os = "linux", test))]
const MAX_MANIFEST_BYTES: usize = 8192;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Definition {
    schema_version: u8,
    id: String,
    name: String,
    version: String,
    package: String,
    runtime: String,
    services: Vec<String>,
    requested_capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Application {
    #[serde(flatten)]
    definition: Definition,
    package_version: Option<String>,
    state: &'static str,
    trust_status: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Catalogue {
    schema_version: u8,
    source: SnapshotSource,
    observed_at_epoch_seconds: u64,
    read_only: bool,
    grants_capabilities: bool,
    applications: Vec<Application>,
}

pub fn valid_id(value: &str) -> bool {
    (3..=96).contains(&value.len())
        && value.split('.').all(|part| {
            !part.is_empty()
                && part.as_bytes()[0].is_ascii_lowercase()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

#[cfg(any(target_os = "linux", test))]
fn definition(bytes: &[u8]) -> Result<Definition, &'static str> {
    if bytes.is_empty() || bytes.len() > MAX_MANIFEST_BYTES {
        return Err("invalid application declaration size");
    }
    let mut value: Definition =
        serde_json::from_slice(bytes).map_err(|_| "invalid application declaration")?;
    if value.schema_version != 1
        || !valid_id(&value.id)
        || value.name.is_empty()
        || value.name.len() > 128
        || value.name.chars().any(char::is_control)
        || value.version.is_empty()
        || value.version.len() > 64
        || !value
            .version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+-_".contains(&b))
        || !crate::package_preflight::package_name(&value.package)
        || value.runtime != "systemService"
        || value.services.is_empty()
        || value.services.len() > 16
        || value
            .services
            .iter()
            .any(|name| !crate::package_metadata::valid_service_name(name))
        || value.requested_capabilities.len() > 4
        || value.requested_capabilities.iter().any(|capability| {
            !matches!(
                capability.as_str(),
                "system.read"
                    | "system.update.write"
                    | "network.read"
                    | "network.write"
                    | "package.write"
            )
        })
    {
        return Err("unsupported application declaration");
    }
    let unique_services = value.services.iter().collect::<BTreeSet<_>>().len();
    let unique_capabilities = value
        .requested_capabilities
        .iter()
        .collect::<BTreeSet<_>>()
        .len();
    if unique_services != value.services.len()
        || unique_capabilities != value.requested_capabilities.len()
    {
        return Err("duplicate application declaration member");
    }
    value.services.sort();
    value.requested_capabilities.sort();
    Ok(value)
}

#[cfg(any(target_os = "linux", test))]
fn catalogue(
    definitions: Vec<Definition>,
    inventory: &PackageInventory,
) -> Result<Catalogue, &'static str> {
    if definitions.len() > MAX_APPLICATIONS {
        return Err("application catalogue limit exceeded");
    }
    let packages: BTreeMap<&str, &InstalledPackage> = inventory
        .packages
        .iter()
        .map(|package| (package.name.as_str(), package))
        .collect();
    if packages.len() != inventory.packages.len() {
        return Err("ambiguous application package identity");
    }
    let mut applications = Vec::new();
    let mut ids = BTreeSet::new();
    for definition in definitions {
        if !ids.insert(definition.id.clone()) {
            return Err("duplicate application identity");
        }
        let installed = packages.get(definition.package.as_str());
        let state = match installed {
            None => "packageMissing",
            Some(package) if package.metadata.services.status != "known" => "ownershipUnavailable",
            Some(package)
                if definition
                    .services
                    .iter()
                    .any(|service| !package.metadata.services.init_scripts.contains(service)) =>
            {
                "ownershipMismatch"
            }
            Some(_) => "installed",
        };
        applications.push(Application {
            package_version: installed.map(|p| p.version.clone()),
            definition,
            state,
            trust_status: "notEvaluated",
        });
    }
    applications.sort_by(|a, b| a.definition.id.cmp(&b.definition.id));
    Ok(Catalogue {
        schema_version: 1,
        source: inventory.source,
        observed_at_epoch_seconds: inventory.observed_at_epoch_seconds,
        read_only: true,
        grants_capabilities: false,
        applications,
    })
}

pub fn mock() -> Catalogue {
    Catalogue {
        schema_version: 1,
        source: SnapshotSource::Mock,
        observed_at_epoch_seconds: 0,
        read_only: true,
        grants_capabilities: false,
        applications: vec![],
    }
}

impl Catalogue {
    pub(crate) fn installed(self, id: &str) -> Result<Application, (u16, &'static str)> {
        let application = self
            .applications
            .into_iter()
            .find(|application| application.definition.id == id)
            .ok_or((404, "native_application_not_found"))?;
        if application.state != "installed" {
            return Err((409, "native_application_not_installed"));
        }
        Ok(application)
    }
}

impl Application {
    pub(crate) fn package(&self) -> &str {
        &self.definition.package
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn services(&self) -> &[String] {
        &self.definition.services
    }

    /// Observation comparison only; this digest grants no execution authority.
    pub(crate) fn revision(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut digest = Sha256::new();
        digest.update(b"elysium-native-application-v1\0");
        digest.update(serde_json::to_vec(self).expect("serializable application"));
        format!("app-{:x}", digest.finalize())
    }
}

#[cfg(target_os = "linux")]
pub fn local() -> Result<Catalogue, &'static str> {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "native_applications_unavailable")?
        .as_secs();
    let inventory = crate::package_inventory::local_inventory(now)
        .map_err(|_| "native_applications_unavailable")?;
    let definitions =
        read(std::path::Path::new(ROOT)).map_err(|_| "native_applications_unavailable")?;
    catalogue(definitions, &inventory).map_err(|_| "native_applications_unavailable")
}

#[cfg(not(target_os = "linux"))]
pub fn local() -> Result<Catalogue, &'static str> {
    Err("native_applications_unavailable")
}

#[cfg(target_os = "linux")]
fn read(path: &std::path::Path) -> std::io::Result<Vec<Definition>> {
    use std::{
        fs::{self, File},
        io::{self, Read},
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::fs::MetadataExt,
        },
    };
    let invalid = || io::Error::other("unsafe application catalogue");
    let root = crate::package_candidate_resources::open_directory(path)?;
    let before = root.metadata()?;
    if before.uid() != 0 || before.mode() & 0o022 != 0 {
        return Err(invalid());
    }
    let mut definitions = Vec::new();
    for entry in fs::read_dir(format!("/proc/self/fd/{}", root.as_raw_fd()))? {
        if definitions.len() == MAX_APPLICATIONS {
            return Err(invalid());
        }
        let name = entry?.file_name();
        let name = name.to_str().ok_or_else(invalid)?;
        let stem = name
            .strip_suffix(".json")
            .filter(|stem| valid_id(stem))
            .ok_or_else(invalid)?;
        let name = std::ffi::CString::new(name).map_err(|_| invalid())?;
        let fd = unsafe {
            libc::openat(
                root.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
            || metadata.nlink() != 1
            || metadata.len() > MAX_MANIFEST_BYTES as u64
        {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        (&file)
            .take(MAX_MANIFEST_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        let after = file.metadata()?;
        if bytes.len() as u64 != metadata.len()
            || (
                metadata.mtime(),
                metadata.mtime_nsec(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            ) != (
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec(),
            )
        {
            return Err(invalid());
        }
        let value = definition(&bytes).map_err(|_| invalid())?;
        if value.id != stem {
            return Err(invalid());
        }
        definitions.push(value);
    }
    let after = root.metadata()?;
    let named = crate::package_candidate_resources::open_directory(path)?.metadata()?;
    if (
        before.dev(),
        before.ino(),
        before.mtime(),
        before.mtime_nsec(),
    ) != (after.dev(), after.ino(), after.mtime(), after.mtime_nsec())
        || (after.dev(), after.ino()) != (named.dev(), named.ino())
    {
        return Err(invalid());
    }
    Ok(definitions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn sample() -> serde_json::Value {
        json!({"schemaVersion":1,"id":"elysium.system","name":"Elysium system service","version":"0.1.0","package":"elysiumd","runtime":"systemService","services":["elysiumd"],"requestedCapabilities":["system.read"]})
    }
    #[test]
    fn packaged_system_declaration_uses_the_supported_schema() {
        let value = definition(include_bytes!(
            "../../../platform/openwrt/package/elysiumd/files/elysium-system.application.json"
        ))
        .unwrap();
        assert_eq!(value.id, "elysium.system");
        assert_eq!(value.package, "elysiumd");
        assert_eq!(value.services, ["elysium-networkd", "elysiumd"]);
    }
    #[test]
    fn declarations_reject_commands_unbounded_values_and_unknown_authority() {
        assert!(definition(&serde_json::to_vec(&sample()).unwrap()).is_ok());
        for (field, value) in [
            ("command", json!("/bin/sh")),
            ("id", json!("../other")),
            ("runtime", json!("rootCommand")),
            ("services", json!(["../rpcd"])),
            ("services", json!(["elysiumd", "elysiumd"])),
            ("requestedCapabilities", json!(["root"])),
            (
                "requestedCapabilities",
                json!(["system.read", "system.read"]),
            ),
            ("version", json!("0.1\n")),
            ("name", json!("bad\0name")),
        ] {
            let mut value_object = sample();
            value_object[field] = value;
            assert!(
                definition(&serde_json::to_vec(&value_object).unwrap()).is_err(),
                "{field}"
            );
        }
        assert!(definition(&vec![b' '; MAX_MANIFEST_BYTES + 1]).is_err());
    }
    #[test]
    fn installation_requires_package_and_declared_service_ownership() {
        let def = definition(&serde_json::to_vec(&sample()).unwrap()).unwrap();
        let mut inventory = crate::package_inventory::mock_inventory(0);
        assert_eq!(
            catalogue(vec![def.clone()], &inventory)
                .unwrap()
                .applications[0]
                .state,
            "packageMissing"
        );
        let mut package = inventory.packages.remove(0);
        package.name = "elysiumd".into();
        package.metadata.services =
            crate::package_metadata::PackageServices::known(vec!["other".into()]).unwrap();
        inventory.packages = vec![package];
        assert_eq!(
            catalogue(vec![def.clone()], &inventory)
                .unwrap()
                .applications[0]
                .state,
            "ownershipMismatch"
        );
        inventory.packages[0].metadata.services =
            crate::package_metadata::PackageServices::unavailable();
        assert_eq!(
            catalogue(vec![def.clone()], &inventory)
                .unwrap()
                .applications[0]
                .state,
            "ownershipUnavailable"
        );
        inventory.packages[0].metadata.services =
            crate::package_metadata::PackageServices::known(vec!["elysiumd".into()]).unwrap();
        let result = catalogue(vec![def.clone()], &inventory).unwrap();
        assert_eq!(result.applications[0].state, "installed");
        assert!(!result.grants_capabilities);
        let mut another_architecture = inventory.packages[0].clone();
        another_architecture.architecture = "other-architecture".into();
        inventory.packages.push(another_architecture);
        assert!(catalogue(vec![def.clone()], &inventory).is_err());
        inventory.packages.pop();
        assert!(catalogue(vec![def.clone(), def], &inventory).is_err());
    }

    fn review_catalogue(mutation: Option<(&str, serde_json::Value)>) -> Catalogue {
        let mut value = sample();
        value["id"] = json!("elysium.rpcd");
        value["package"] = json!("rpcd");
        value["services"] = json!(["rpcd"]);
        if let Some((field, replacement)) = mutation {
            value[field] = replacement;
        }
        let mut inventory = crate::package_inventory::mock_inventory(1);
        let mut package = inventory.packages.remove(0);
        package.name = "rpcd".into();
        package.version = "1-r0".into();
        package.metadata.services =
            crate::package_metadata::PackageServices::known(vec!["rpcd".into(), "other".into()])
                .unwrap();
        inventory.packages = vec![package];
        catalogue(
            vec![definition(&serde_json::to_vec(&value).unwrap()).unwrap()],
            &inventory,
        )
        .unwrap()
    }

    fn solve_upgrade(
        intent: crate::package_preflight::Intent,
    ) -> crate::package_preflight::Preflight {
        use crate::package_preflight::{Action, Change, Preflight};
        assert_eq!(intent.action, Action::Upgrade);
        assert_eq!(intent.package, "rpcd");
        Preflight {
            schema_version: 1,
            read_only: true,
            can_execute: false,
            intent,
            catalog_status: "verifiedFrozenIndexes",
            dependency_status: "solved",
            state_fingerprint: Some("a".repeat(64)),
            changes: vec![Change {
                action: "upgrade",
                package: "rpcd".into(),
                from_version: Some("1-r0".into()),
                to_version: Some("2-r0".into()),
            }],
            blockers: vec!["executionDisabled", "recoveryUnavailable"],
            recovery: "unavailable",
        }
    }

    #[test]
    fn upgrade_review_binds_the_selected_application_and_original_package_plan() {
        use crate::native_application_review::{evaluate, parse_request};
        let initial = || parse_request(br#"{"expected":null}"#).unwrap();
        let (status, first) = evaluate(
            "elysium.rpcd",
            initial(),
            || Ok(review_catalogue(None)),
            solve_upgrade,
        );
        assert_eq!(status, 200);
        assert_eq!(first["application"]["trustStatus"], "notEvaluated");
        assert_eq!(first["readOnly"], true);
        assert_eq!(first["canExecute"], false);
        assert_eq!(first["review"]["canExecute"], false);
        let request = json!({"expected":{"applicationRevision":first["applicationRevision"],"planId":first["review"]["planId"]}});
        let repeat = || parse_request(&serde_json::to_vec(&request).unwrap()).unwrap();
        assert_eq!(
            evaluate(
                "elysium.rpcd",
                repeat(),
                || Ok(review_catalogue(None)),
                solve_upgrade
            ),
            (200, first)
        );
        let (status, body) = evaluate(
            "elysium.rpcd",
            repeat(),
            || Ok(review_catalogue(None)),
            |intent| {
                let mut preflight = solve_upgrade(intent);
                preflight.state_fingerprint = Some("b".repeat(64));
                preflight
            },
        );
        assert_eq!(status, 409);
        assert_eq!(body, json!({"error":"package_plan_changed"}));
        let (status, blocked) = evaluate(
            "elysium.rpcd",
            initial(),
            || Ok(review_catalogue(None)),
            |intent| {
                let mut preflight = solve_upgrade(intent);
                preflight.blockers.push("coreSystemChange");
                preflight
            },
        );
        assert_eq!(status, 200);
        assert!(blocked["review"]["planId"].is_null());
        assert!(
            blocked["review"]["preflight"]["blockers"]
                .as_array()
                .unwrap()
                .contains(&json!("coreSystemChange"))
        );
    }

    #[test]
    fn upgrade_review_rejects_changed_declarations_versions_and_ownership() {
        use crate::native_application_review::{evaluate, parse_request};
        let initial = || parse_request(br#"{"expected":null}"#).unwrap();
        let (_, first) = evaluate(
            "elysium.rpcd",
            initial(),
            || Ok(review_catalogue(None)),
            solve_upgrade,
        );
        let request = json!({"expected":{"applicationRevision":first["applicationRevision"],"planId":first["review"]["planId"]}});
        for (field, value) in [
            ("name", json!("Renamed application")),
            ("version", json!("0.2.0")),
            ("services", json!(["rpcd", "other"])),
            ("requestedCapabilities", json!(["package.write"])),
        ] {
            let repeat = parse_request(&serde_json::to_vec(&request).unwrap()).unwrap();
            let (status, body) = evaluate(
                "elysium.rpcd",
                repeat,
                || Ok(review_catalogue(Some((field, value.clone())))),
                |_| panic!("changed application must not reach solver"),
            );
            assert_eq!(
                (status, body),
                (409, json!({"error":"native_application_changed"}))
            );
            let mut count = 0;
            let (status, body) = evaluate(
                "elysium.rpcd",
                initial(),
                || {
                    count += 1;
                    Ok(review_catalogue(
                        (count == 2).then_some((field, value.clone())),
                    ))
                },
                solve_upgrade,
            );
            assert_eq!(
                (status, body),
                (409, json!({"error":"native_application_changed"}))
            );
        }
        for change in ["packageVersion", "ownership", "removed", "unavailable"] {
            let mut count = 0;
            let (status, body) = evaluate(
                "elysium.rpcd",
                initial(),
                || {
                    count += 1;
                    let mut value = review_catalogue(None);
                    if count == 2 {
                        match change {
                            "packageVersion" => {
                                value.applications[0].package_version = Some("2-r0".into())
                            }
                            "ownership" => value.applications[0].state = "ownershipMismatch",
                            "removed" => value.applications.clear(),
                            _ => return Err("native_applications_unavailable"),
                        }
                    }
                    Ok(value)
                },
                solve_upgrade,
            );
            assert_eq!(status, if change == "unavailable" { 503 } else { 409 });
            assert_eq!(
                body["error"],
                if change == "unavailable" {
                    "native_applications_unavailable"
                } else {
                    "native_application_changed"
                }
            );
        }
    }

    #[test]
    fn upgrade_review_stops_before_solving_unknown_or_uninstalled_applications() {
        use crate::native_application_review::{evaluate, parse_request};
        for (id, state, expected) in [
            ("../rpcd", "installed", 400),
            ("elysium.unknown", "installed", 404),
            ("elysium.rpcd", "packageMissing", 409),
            ("elysium.rpcd", "ownershipUnavailable", 409),
            ("elysium.rpcd", "ownershipMismatch", 409),
        ] {
            let (status, _) = evaluate(
                id,
                parse_request(br#"{"expected":null}"#).unwrap(),
                || {
                    let mut value = review_catalogue(None);
                    value.applications[0].state = state;
                    Ok(value)
                },
                |_| panic!("invalid selection must not reach solver"),
            );
            assert_eq!(status, expected);
        }
        assert_eq!(
            evaluate(
                "elysium.rpcd",
                parse_request(br#"{"expected":null}"#).unwrap(),
                || Err("details must not leak"),
                |_| panic!("unavailable catalogue")
            ),
            (503, json!({"error":"native_applications_unavailable"}))
        );
    }

    #[test]
    fn runtime_observes_only_owned_service_counters_without_exposing_registry_secrets() {
        let (status, body) = crate::native_application_runtime::evaluate(
            "elysium.rpcd",
            || {
                Ok(review_catalogue(Some((
                    "services",
                    json!(["rpcd", "other"]),
                ))))
            },
            |tag| {
                crate::package_service_state::Snapshot::parse(tag, br#"{
                "rpcd":{"instances":{"main":{"running":true,"pid":123,"command":["secret-command"],"env":{"TOKEN":"private-value"}},"second":{"running":false,"exit_code":1}}},
                "unrelated":{"instances":{"other":{"running":true,"pid":456}}}
            }"#)
            },
            || Ok(42),
        );
        assert_eq!(status, 200);
        assert_eq!(
            body["services"],
            json!([
                {"name":"other","registered":false,"instances":0,"runningInstances":0},
                {"name":"rpcd","registered":true,"instances":2,"runningInstances":1}
            ])
        );
        assert_eq!(body["observedAtEpochSeconds"], 42);
        assert_eq!(body["scope"], "procdRuntimeObservationOnly");
        assert_eq!(body["healthStatus"], "notEvaluated");
        assert_eq!(body["canExecute"], false);
        for private in [
            "pid",
            "command",
            "TOKEN",
            "secret-command",
            "private-value",
            "unrelated",
        ] {
            assert!(!body.to_string().contains(private));
        }
    }

    #[test]
    fn runtime_refuses_changed_application_ownership_and_unavailable_observations() {
        use crate::native_application_runtime::evaluate;
        for scenario in [
            "version",
            "ownership",
            "removed",
            "catalogue",
            "capture",
            "clock",
        ] {
            let mut calls = 0;
            let (status, body) = evaluate(
                "elysium.rpcd",
                || {
                    calls += 1;
                    let mut value = review_catalogue(None);
                    if calls == 2 {
                        match scenario {
                            "version" => {
                                value.applications[0].package_version = Some("2-r0".into())
                            }
                            "ownership" => value.applications[0].state = "ownershipMismatch",
                            "removed" => value.applications.clear(),
                            "catalogue" => return Err("private catalogue error"),
                            _ => (),
                        }
                    }
                    Ok(value)
                },
                |tag| {
                    if scenario == "capture" {
                        Err("private ubus error")
                    } else {
                        crate::package_service_state::Snapshot::parse(tag, b"{}")
                    }
                },
                || {
                    if scenario == "clock" {
                        Err("clock")
                    } else {
                        Ok(42)
                    }
                },
            );
            let changed = ["version", "ownership", "removed"].contains(&scenario);
            assert_eq!(status, if changed { 409 } else { 503 });
            assert_eq!(
                body["error"],
                if changed {
                    "native_application_changed"
                } else if scenario == "catalogue" {
                    "native_applications_unavailable"
                } else {
                    "native_application_runtime_unavailable"
                }
            );
        }
        for (id, state, expected) in [
            ("../rpcd", "installed", 400),
            ("elysium.unknown", "installed", 404),
            ("elysium.rpcd", "packageMissing", 409),
            ("elysium.rpcd", "ownershipMismatch", 409),
        ] {
            assert_eq!(
                evaluate(
                    id,
                    || {
                        let mut value = review_catalogue(None);
                        value.applications[0].state = state;
                        Ok(value)
                    },
                    |_| panic!("invalid selection must not capture registry"),
                    || panic!("invalid selection must not read clock")
                )
                .0,
                expected
            );
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn reader_refuses_links_writable_files_and_mismatched_identity() {
        use std::{
            fs,
            os::unix::fs::{PermissionsExt, symlink},
            time::{SystemTime, UNIX_EPOCH},
        };
        let fixture = std::env::temp_dir().join(format!(
            "elysium-app-catalogue-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&fixture).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(fixture.clone());
        let path = fixture.join("catalogue");
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        let file = path.join("elysium.system.json");
        fs::write(&file, serde_json::to_vec(&sample()).unwrap()).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(read(&path).unwrap().len(), 1);
        let saved = fixture.join("saved");
        fs::rename(&file, &saved).unwrap();
        symlink(&saved, &file).unwrap();
        assert!(read(&path).is_err());
        fs::remove_file(&file).unwrap();
        fs::hard_link(&saved, &file).unwrap();
        assert!(read(&path).is_err());
        fs::remove_file(&file).unwrap();
        fs::rename(&saved, &file).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(read(&path).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        fs::rename(&file, path.join("elysium.other.json")).unwrap();
        assert!(read(&path).is_err());
    }
}
