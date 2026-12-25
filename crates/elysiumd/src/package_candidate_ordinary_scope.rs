//! A small complete ordinary payload window from compiled authenticated metadata.
use super::*;
use crate::package_file_publication::{FILE_BYTES, LIMIT, name, plan_digest};
use std::collections::BTreeSet;

pub(crate) struct FileSpec {
    pub(crate) path: String,
    pub(crate) mode: u32,
    pub(crate) mtime: u64,
    pub(crate) bytes: u64,
    pub(crate) sha256: String,
}

pub(crate) struct Selection {
    pub(crate) plan_sha256: String,
    pub(crate) database_sha256: String,
    pub(crate) artifact_sha256: String,
    pub(crate) files: Vec<FileSpec>,
    pub(crate) package_list: FileSpec,
    pub(crate) owned: BTreeSet<String>,
}

pub(crate) fn allows_parent(package: &str, directory: &str) -> bool {
    if directory == "usr/lib/rpcd" {
        return package == "rpcd-mod-ucode";
    }
    directory == "usr/lib"
        || directory == format!("usr/lib/{package}")
        || directory == format!("usr/share/{package}")
}

impl Selection {
    pub(crate) fn capture(plan: &Plan, database: &str) -> io::Result<Self> {
        Self::select(plan, database, decode(CATALOG)?)
    }
    fn select(plan: &Plan, database: &str, catalog: Catalog) -> io::Result<Self> {
        Self::select_phase(plan, database, catalog, false)
    }
    pub(crate) fn capture_committed(plan: &Plan, database: &str) -> io::Result<Self> {
        Self::select_phase(plan, database, decode(CATALOG)?, true)
    }
    fn select_phase(
        plan: &Plan,
        database: &str,
        catalog: Catalog,
        after: bool,
    ) -> io::Result<Self> {
        let plan_sha256 = plan_digest(plan)?;
        let artifacts = package_artifacts::artifacts_for(plan).map_err(io::Error::other)?;
        let [artifact] = artifacts.as_slice() else {
            return Err(invalid());
        };
        let package = catalog
            .packages
            .into_iter()
            .find(|p| {
                p.name == artifact.name
                    && p.version == artifact.version
                    && p.artifact_sha256 == artifact.sha256
            })
            .ok_or_else(invalid)?;
        let list = format!("lib/apk/packages/{}.list", plan.package);
        let mut package_list = None;
        let mut files = vec![];
        let mut owned = BTreeSet::new();
        let mut parent = None;
        for entry in package.files {
            let Entry::File {
                path,
                mode,
                mtime,
                bytes,
                sha256,
            } = entry
            else {
                return Err(invalid());
            };
            if bytes > FILE_BYTES as u64 || !matches!(mode, 0o600 | 0o644 | 0o700 | 0o755) {
                return Err(invalid());
            }
            owned.insert(path.clone());
            let spec = FileSpec {
                path,
                mode,
                mtime,
                bytes,
                sha256,
            };
            if spec.path == list {
                package_list = Some(spec);
                continue;
            }
            let (directory, leaf) = spec.path.rsplit_once('/').ok_or_else(invalid)?;
            // First library/data subset only: no configuration, init, alternatives,
            // multiple parents, symlinks or caller-selected partial file lists.
            if !name(leaf)
                || !allows_parent(&plan.package, directory)
                || (directory == "usr/lib/rpcd" && spec.path != "usr/lib/rpcd/ucode.so")
                || parent.as_deref().is_some_and(|p| p != directory)
                || files.len() == LIMIT
            {
                return Err(invalid());
            }
            crate::package_candidate_native::validate_payload_path(&spec.path, false)?;
            parent = Some(directory.to_owned());
            files.push(spec);
        }
        if files.is_empty() {
            return Err(invalid());
        }
        crate::package_installed_scope::exact_upgrade_files(plan, database, after, &owned)
            .map_err(io::Error::other)?;
        Ok(Self {
            plan_sha256,
            database_sha256: digest(database.as_bytes()),
            artifact_sha256: artifact.sha256.clone(),
            files,
            package_list: package_list.ok_or_else(invalid)?,
            owned,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn plan(package: &str) -> Plan {
        let catalog = decode(CATALOG).unwrap();
        let version = &catalog
            .packages
            .iter()
            .find(|p| p.name == package)
            .unwrap()
            .version;
        serde_json::from_value(serde_json::json!({"action":"upgrade","package":package,"beforeFingerprint":"a".repeat(64),
            "changes":[{"action":"upgrade","package":package,"fromVersion":"0-r0","toVersion":version}]})).unwrap()
    }
    fn database(package: &str, version: &str) -> String {
        let catalog = decode(CATALOG).unwrap();
        let p = catalog.packages.iter().find(|p| p.name == package).unwrap();
        let mut value = format!("P:{package}\nV:{version}\nA:x86_64\n");
        let mut directory = "";
        for file in &p.files {
            let (parent, leaf) = file.path().rsplit_once('/').unwrap();
            if parent != directory {
                value.push_str(&format!("F:{parent}\n"));
                directory = parent;
            }
            value.push_str(&format!("R:{leaf}\n"));
        }
        value.push('\n');
        value
    }
    #[test]
    fn ordinary_selection_covers_the_complete_frozen_payload_and_exact_original_owner() {
        let p = plan("libnl-tiny1");
        let db = database(&p.package, "0-r0");
        let selection = Selection::capture(&p, &db).unwrap();
        assert_eq!(selection.files.len(), 1);
        assert_eq!(selection.files[0].path, "usr/lib/libnl-tiny.so.1");
        assert_eq!(
            selection.package_list.path,
            "lib/apk/packages/libnl-tiny1.list"
        );
        assert_eq!(selection.owned.len(), 2);
        assert_eq!(selection.database_sha256, digest(db.as_bytes()));
        assert_eq!(selection.plan_sha256, p.digest());
        assert!(Selection::capture(&p, &db.replace("R:libnl-tiny.so.1\n", "")).is_err());
        assert!(
            Selection::capture(
                &p,
                &db.replace("R:libnl-tiny.so.1", "R:libnl-tiny.so.1\nR:extra")
            )
            .is_err()
        );
    }
    #[test]
    fn managed_rpcd_module_admits_only_the_frozen_ucode_file() {
        let p = plan("rpcd-mod-ucode");
        let db = database(&p.package, "0-r0");
        let chosen = Selection::capture(&p, &db).unwrap();
        assert_eq!(chosen.files.len(), 1);
        assert_eq!(chosen.files[0].path, "usr/lib/rpcd/ucode.so");
        assert!(!allows_parent("rpcd", "usr/lib/rpcd"));
        let mut catalog = decode(CATALOG).unwrap();
        let entry = catalog
            .packages
            .iter_mut()
            .find(|pkg| pkg.name == p.package)
            .unwrap()
            .files
            .iter_mut()
            .find(|f| f.path() == "usr/lib/rpcd/ucode.so")
            .unwrap();
        let Entry::File { path, .. } = entry else {
            unreachable!()
        };
        *path = "usr/lib/rpcd/other.so".into();
        assert!(Selection::select(&p, &db.replace("R:ucode.so", "R:other.so"), catalog).is_err());
    }
    #[test]
    fn ordinary_selection_rejects_core_links_configuration_multiple_parents_and_partial_plans() {
        for package in ["libc", "libxtables12", "rpcd", "jshn", "iptables-nft"] {
            let p = plan(package);
            assert!(
                Selection::capture(&p, &database(package, "0-r0")).is_err(),
                "{package}"
            );
        }
        let mut p = plan("libnl-tiny1");
        p.changes.push(plan("libmnl0").changes.remove(0));
        assert!(Selection::capture(&p, &database("libnl-tiny1", "0-r0")).is_err());
    }
    #[test]
    fn ordinary_metadata_rejects_unsupported_names_size_and_modes() {
        for case in 0..5 {
            let p = plan("libnl-tiny1");
            let db = database(&p.package, "0-r0");
            let mut catalog = decode(CATALOG).unwrap();
            let package = catalog
                .packages
                .iter_mut()
                .find(|v| v.name == p.package)
                .unwrap();
            let entry = package
                .files
                .iter_mut()
                .find(|v| v.path() == "usr/lib/libnl-tiny.so.1")
                .unwrap();
            let Entry::File {
                path, mode, bytes, ..
            } = entry
            else {
                unreachable!()
            };
            match case {
                0 => *bytes = FILE_BYTES as u64 + 1,
                1 => *mode = 0o4755,
                2 => *path = "usr/lib/.hidden".into(),
                3 => *path = "etc/config/network".into(),
                _ => package.files.retain(|f| !f.path().ends_with(".list")),
            }
            assert!(Selection::select(&p, &db, catalog).is_err());
        }
    }
    #[test]
    fn committed_selection_requires_candidate_ownership_and_version() {
        let p = plan("libnl-tiny1");
        let old = database(&p.package, "0-r0");
        let candidate = database(&p.package, p.changes[0].to_version.as_ref().unwrap());
        let selected = Selection::capture_committed(&p, &candidate).unwrap();
        assert_eq!(selected.database_sha256, digest(candidate.as_bytes()));
        assert!(Selection::capture_committed(&p, &old).is_err());
        assert!(Selection::capture(&p, &candidate).is_err());
        for db in [
            candidate.replace("R:libnl-tiny.so.1", "R:libnl-tiny.so.1\nR:extra"),
            format!("{candidate}P:other\nV:1\nA:all\nF:usr/lib\nR:libnl-tiny.so.1\n\n"),
        ] {
            assert!(Selection::capture_committed(&p, &db).is_err());
        }
    }
    #[test]
    fn exact_upgrade_ownership_distinguishes_versions_and_rejects_other_package_claims() {
        let p = plan("libnl-tiny1");
        let db = database(&p.package, "0-r0");
        let selection = Selection::capture(&p, &db).unwrap();
        let check = |text: &str, after| {
            crate::package_installed_scope::exact_upgrade_files(&p, text, after, &selection.owned)
        };
        assert!(check(&db, false).is_ok());
        assert!(check(&db, true).is_err());
        let upgraded = database(&p.package, p.changes[0].to_version.as_ref().unwrap());
        assert!(check(&upgraded, true).is_ok());
        assert!(check(&upgraded, false).is_err());
        for extra in [
            "F:usr/lib\nR:libnl-tiny.so.1",
            "F:usr/lib/libnl-tiny.so.1",
            "F:usr/lib/libnl-tiny.so.1/child",
            "F:usr\nR:lib",
            "F:usr/../lib\nR:x",
        ] {
            assert!(
                check(&format!("{db}P:other\nV:1\nA:all\n{extra}\n\n"), false).is_err(),
                "{extra}"
            );
        }
        assert!(
            check(
                &format!("{db}P:other\nV:1\nA:all\nF:usr/lib\nR:unrelated.so\n\n"),
                false
            )
            .is_ok()
        );
    }
}
