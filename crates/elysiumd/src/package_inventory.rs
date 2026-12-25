//! Read-only installed-package inventory. Never invokes a package manager or a shell.
use crate::contract::SnapshotSource;
use crate::package_metadata::{self, PackageMetadata, PackageServices};
use serde::Serialize;
use std::{collections::BTreeMap, fs, io::Read, path::Path};

const MAX_DATABASE_BYTES: usize = 32 * 1024 * 1024;
const MAX_PACKAGES: usize = 20_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PackageManager {
    Apk,
    Opkg,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledPackage {
    pub name: String,
    pub version: String,
    pub architecture: String,
    pub metadata: PackageMetadata,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageInventory {
    pub schema_version: u8,
    pub source: SnapshotSource,
    pub observed_at_epoch_seconds: u64,
    pub read_only: bool,
    pub package_manager: PackageManager,
    pub packages: Vec<InstalledPackage>,
}

fn inventory(
    manager: PackageManager,
    packages: Vec<InstalledPackage>,
    source: SnapshotSource,
    observed: u64,
) -> PackageInventory {
    PackageInventory {
        schema_version: 2,
        source,
        observed_at_epoch_seconds: observed,
        read_only: true,
        package_manager: manager,
        packages,
    }
}

pub fn mock_inventory(observed: u64) -> PackageInventory {
    inventory(
        PackageManager::Apk,
        vec![
            InstalledPackage {
                name: "busybox".into(),
                version: "1.0-r0".into(),
                architecture: "x86_64".into(),
                metadata: package_metadata::metadata(
                    PackageManager::Apk,
                    "busybox",
                    &BTreeMap::new(),
                    PackageServices::known(vec![]).unwrap(),
                )
                .unwrap(),
            },
            InstalledPackage {
                name: "luci-app-example".into(),
                version: "1.0-r0".into(),
                architecture: "all".into(),
                metadata: package_metadata::metadata(
                    PackageManager::Apk,
                    "luci-app-example",
                    &BTreeMap::new(),
                    PackageServices::known(vec![]).unwrap(),
                )
                .unwrap(),
            },
        ],
        SnapshotSource::Mock,
        observed,
    )
}

pub fn local_inventory(observed: u64) -> Result<PackageInventory, &'static str> {
    read_inventory(Path::new("/"), observed)
}

// The root is internal/test-only, never accepted from an HTTP request or package name.
fn read_inventory(root: &Path, observed: u64) -> Result<PackageInventory, &'static str> {
    if !root.join("etc/openwrt_release").is_file() {
        return Err("软件包清单只能在 OpenWrt 本机读取");
    }
    let mut databases = BTreeMap::new();
    for (relative, manager) in [
        ("lib/apk/db/installed", PackageManager::Apk),
        ("usr/lib/apk/db/installed", PackageManager::Apk),
        ("usr/lib/opkg/status", PackageManager::Opkg),
    ] {
        let path = root.join(relative);
        match fs::canonicalize(&path) {
            Ok(canonical) => {
                databases.insert(canonical, manager);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("无法读取软件包数据库"),
        }
    }
    if databases.len() != 1 {
        return Err("未找到唯一受支持的软件包数据库；不能将未知状态显示为空清单");
    }
    let (path, manager) = databases.into_iter().next().expect("one database");
    let file = fs::File::open(&path).map_err(|_| "无法读取软件包数据库")?;
    let before = file.metadata().map_err(|_| "无法读取软件包数据库状态")?;
    if !before.is_file() || before.len() > MAX_DATABASE_BYTES as u64 {
        return Err("软件包数据库超出支持范围");
    }
    let mut text = String::new();
    file.take((MAX_DATABASE_BYTES + 1) as u64)
        .read_to_string(&mut text)
        .map_err(|_| "无法读取受支持的软件包数据库文本")?;
    let after = fs::metadata(&path).map_err(|_| "软件包数据库正在变化，请重试")?;
    if before.len() != after.len()
        || before.modified().ok() != after.modified().ok()
        || text.len() as u64 != after.len()
    {
        return Err("软件包数据库正在变化，请重试");
    }
    let mut packages = parse_database(manager, &text)?;
    if manager == PackageManager::Opkg {
        let mut budget = package_metadata::MAX_LIST_TOTAL;
        for package in &mut packages {
            package.metadata.services =
                package_metadata::read_opkg_services(root, &package.name, &mut budget);
        }
        let final_state = fs::metadata(&path).map_err(|_| "软件包数据库正在变化，请重试")?;
        if before.len() != final_state.len()
            || before.modified().ok() != final_state.modified().ok()
        {
            return Err("软件包数据库正在变化，请重试");
        }
    }
    Ok(inventory(
        manager,
        packages,
        SnapshotSource::Openwrt,
        observed,
    ))
}

fn valid_token(value: &str, version: bool) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || b"+._-".contains(&byte)
                || (version && b"~:".contains(&byte))
        })
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct InstalledIdentity<'a> {
    pub(crate) name: &'a str,
    pub(crate) version: &'a str,
}
// Complete original record validation remains shared with the public owned inventory.
pub(crate) fn apk_identities(text: &str) -> Result<Vec<InstalledIdentity<'_>>, &'static str> {
    parse_database_projected(PackageManager::Apk, text, |_package, name, version| {
        InstalledIdentity { name, version }
    })
}

/// Exposes bounded metadata and init-script ownership; URLs, script bodies and full file lists stay private.
pub fn parse_database(
    manager: PackageManager,
    text: &str,
) -> Result<Vec<InstalledPackage>, &'static str> {
    parse_database_projected(manager, text, |package, _, _| package)
}
fn parse_database_projected<'a, T>(
    manager: PackageManager,
    text: &'a str,
    project: impl Fn(InstalledPackage, &'a str, &'a str) -> T,
) -> Result<Vec<T>, &'static str> {
    if text.len() > MAX_DATABASE_BYTES || text.contains('\0') {
        return Err("软件包数据库超出支持范围或已损坏");
    }
    let mut packages = BTreeMap::new();
    let mut fields = BTreeMap::new();
    let mut has_record = false;
    let mut continuation_allowed = false;
    let mut records = 0usize;
    let mut init_directory = false;
    let mut services = Vec::new();
    for line in text.lines().chain(std::iter::once("")) {
        if line.trim().is_empty() {
            if has_record {
                records += 1;
                if records > MAX_PACKAGES {
                    return Err("软件包清单超出支持范围");
                }
                add_record(manager, &fields, &services, &mut packages, &project)?;
            }
            fields.clear();
            has_record = false;
            continuation_allowed = false;
            init_directory = false;
            services.clear();
            continue;
        }
        if manager == PackageManager::Opkg && line.starts_with([' ', '\t']) {
            if !continuation_allowed {
                return Err("软件包数据库字段不完整");
            }
            continue;
        }
        has_record = true;
        let (key, value) = line.split_once(':').ok_or("软件包数据库格式不受支持")?;
        if manager == PackageManager::Apk {
            if key == "F" {
                init_directory = value == "etc/init.d";
            }
            if key == "R" && init_directory {
                if !package_metadata::valid_service_name(value)
                    || services.len() >= package_metadata::MAX_SERVICES
                {
                    return Err("软件包服务关联超出支持范围");
                }
                services.push(value.to_owned());
            }
        }
        let tracked = match manager {
            PackageManager::Apk => matches!(key, "P" | "V" | "A" | "o" | "D" | "p"),
            PackageManager::Opkg => {
                matches!(
                    key,
                    "Package"
                        | "Version"
                        | "Architecture"
                        | "Status"
                        | "Source"
                        | "Depends"
                        | "Pre-Depends"
                        | "Provides"
                )
            }
        };
        continuation_allowed = !tracked;
        if tracked && fields.insert(key, value.trim()).is_some() {
            return Err("软件包数据库含重复身份字段");
        }
    }
    Ok(packages.into_values().collect())
}

fn add_record<'a, T>(
    manager: PackageManager,
    fields: &BTreeMap<&'a str, &'a str>,
    services: &[String],
    packages: &mut BTreeMap<(&'a str, &'a str), T>,
    project: &impl Fn(InstalledPackage, &'a str, &'a str) -> T,
) -> Result<(), &'static str> {
    let keys = match manager {
        PackageManager::Apk => ["P", "V", "A"],
        PackageManager::Opkg => {
            let status = fields.get("Status").ok_or("软件包数据库缺少安装状态")?;
            let parts: Vec<_> = status.split_whitespace().collect();
            if parts.len() != 3 {
                return Err("软件包数据库安装状态不完整");
            }
            match parts[2] {
                "installed" => {}
                "not-installed" | "config-files" => return Ok(()),
                _ => return Err("软件包安装未完成，请先检查包管理器状态"),
            }
            ["Package", "Version", "Architecture"]
        }
    };
    let name = *fields.get(keys[0]).ok_or("软件包数据库缺少名称")?;
    let version = *fields.get(keys[1]).ok_or("软件包数据库缺少版本")?;
    let architecture = *fields.get(keys[2]).ok_or("软件包数据库缺少架构")?;
    if !valid_token(name, false) || !valid_token(version, true) || !valid_token(architecture, false)
    {
        return Err("软件包身份字段无效");
    }
    let package = InstalledPackage {
        name: name.into(),
        version: version.into(),
        architecture: architecture.into(),
        metadata: package_metadata::metadata(
            manager,
            name,
            fields,
            match manager {
                PackageManager::Apk => PackageServices::known(services.to_vec())?,
                PackageManager::Opkg => PackageServices::unavailable(),
            },
        )?,
    };
    if packages
        .insert((name, architecture), project(package, name, version))
        .is_some()
    {
        return Err("软件包数据库含重复包记录");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const APK: &str = "P:luci-app-example\nV:1.0-r0\nA:all\nU:https://private.invalid/token\nF:etc\nR:example\n\nP:busybox\nV:1.36.1-r2\nA:x86_64\n";
    const OPKG: &str = "Package: busybox\r\nVersion: 1.36.1-r2\r\nArchitecture: x86_64\r\nStatus: install hold installed\r\nDescription: utility\r\n continuation text\r\n\r\nPackage: removed\r\nStatus: deinstall ok config-files\r\n";

    #[test]
    fn compact_identities_keep_full_validation_and_architecture_order() {
        let text = "P:z\nV:2\nA:all\nD:libc libz\np:virtual=2\no:feeds/base/z\nF:etc/init.d\nR:z\n\nP:a\nV:1\nA:x86_64\n\nP:a\nV:3\nA:all\n";
        let full = parse_database(PackageManager::Apk, text).unwrap();
        let compact = apk_identities(text).unwrap();
        let expected = full
            .iter()
            .map(|p| InstalledIdentity {
                name: p.name.as_str(),
                version: p.version.as_str(),
            })
            .collect::<Vec<_>>();
        assert_eq!(compact, expected);
        assert_eq!(
            compact
                .iter()
                .map(|p| (p.name, p.version))
                .collect::<Vec<_>>(),
            [("a", "3"), ("a", "1"), ("z", "2")]
        );
        let full = parse_database(PackageManager::Apk, text).unwrap();
        assert_eq!(full[2].metadata.depends, ["libc", "libz"]);
        assert_eq!(full[2].metadata.provides, ["virtual=2"]);
        assert_eq!(full[2].metadata.services.init_scripts, ["z"]);
    }
    #[test]
    fn compact_identities_never_skip_malformed_metadata_or_duplicate_checks() {
        let base = "P:demo\nV:1-r1\nA:all\n";
        let excess = (0..=crate::package_metadata::MAX_RELATIONS)
            .map(|_| "libc")
            .collect::<Vec<_>>()
            .join(" ");
        let cases = [
            format!("{base}D:libc ?\n"),
            format!("{base}D:{excess}\n"),
            format!("{base}p:{excess}\n"),
            format!("{base}F:etc/init.d\nR:../escape\n"),
            format!("{base}D:libc\nD:libz\n"),
            format!("{base}\n{base}"),
            base.replace("A:all", "A:../invalid"),
        ];
        for text in cases {
            let full = parse_database(PackageManager::Apk, &text).unwrap_err();
            assert_eq!(apk_identities(&text).unwrap_err(), full);
        }
        assert!(apk_identities("").unwrap().is_empty());
    }

    #[test]
    fn apk_metadata_is_sorted_without_disclosing_urls_or_files() {
        let packages = parse_database(PackageManager::Apk, APK).unwrap();
        assert_eq!(packages.len(), 2);
        assert_eq!(packages[0].name, "busybox");
        let json = serde_json::to_string(&packages).unwrap();
        assert!(!json.contains("private"));
        assert!(!json.contains("etc"));
    }

    #[test]
    fn opkg_only_reports_installed_packages_including_held_packages() {
        let packages = parse_database(PackageManager::Opkg, OPKG).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].version, "1.36.1-r2");
    }

    #[test]
    fn apk_service_ownership_tracks_directory_and_record_boundaries() {
        let packages = parse_database(PackageManager::Apk, "P:a\nV:1\nA:all\no:feeds/base/a\nD:libc\nF:etc/init.d\nR:a\nR:other\nF:usr/bin\nR:private-command\n\nP:b\nV:1\nA:all\nF:usr/bin\nR:b\n").unwrap();
        assert_eq!(packages[0].metadata.services.init_scripts, ["a", "other"]);
        assert_eq!(packages[1].metadata.services.status, "known");
        assert!(packages[1].metadata.services.init_scripts.is_empty());
        let json = serde_json::to_string(&packages).unwrap();
        assert!(!json.contains("private-command"));
        assert!(
            parse_database(
                PackageManager::Apk,
                "P:a\nV:1\nA:all\nF:etc/init.d\nR:../secret"
            )
            .is_err()
        );
        assert!(parse_database(PackageManager::Apk, "P:a\nV:1\nA:all\nD:libc\nD:other").is_err());
        let packages = parse_database(PackageManager::Opkg, "Package: demo\nVersion: 1\nArchitecture: all\nStatus: install ok installed\nSource: https://user:secret@private/path\n").unwrap();
        assert_eq!(packages[0].metadata.build_origin, None);
        assert!(!serde_json::to_string(&packages).unwrap().contains("secret"));
    }

    #[test]
    fn broken_or_ambiguous_records_never_become_partial_success() {
        for text in [
            "P:test\nA:all",
            "P:test\nP:other\nV:1\nA:all",
            "P:../test\nV:1\nA:all",
            "not a database",
            "\0",
            "P:test\nV:1\nA:all\n\nP:test\nV:2\nA:all",
        ] {
            assert!(
                parse_database(PackageManager::Apk, text).is_err(),
                "{text:?}"
            );
        }
        assert!(
            parse_database(
                PackageManager::Opkg,
                "Package: test\nVersion: 1\nArchitecture: all"
            )
            .is_err()
        );
        assert!(
            parse_database(PackageManager::Opkg, &OPKG.replace("installed", "unpacked")).is_err()
        );
        assert!(parse_database(PackageManager::Opkg, "Package: test\n continuation\n").is_err());
    }

    #[test]
    fn empty_database_is_distinct_from_unsupported_or_oversized_data() {
        assert!(parse_database(PackageManager::Apk, "").unwrap().is_empty());
        assert!(parse_database(PackageManager::Opkg, "").unwrap().is_empty());
        assert!(parse_database(PackageManager::Apk, &" ".repeat(MAX_DATABASE_BYTES + 1)).is_err());
        let too_many =
            "Package: removed\nStatus: deinstall ok config-files\n\n".repeat(MAX_PACKAGES + 1);
        assert!(parse_database(PackageManager::Opkg, &too_many).is_err());
    }

    #[test]
    fn local_reader_requires_openwrt_and_one_database_and_preserves_files() {
        let root = std::env::temp_dir().join(format!(
            "elysium-package-inventory-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("lib/apk/db")).unwrap();
        fs::create_dir_all(root.join("usr/lib/opkg")).unwrap();
        fs::create_dir_all(root.join("etc")).unwrap();
        assert!(read_inventory(&root, 1).is_err());
        fs::write(root.join("etc/openwrt_release"), "DISTRIB_ID='OpenWrt'").unwrap();
        assert!(read_inventory(&root, 1).is_err());
        fs::write(root.join("lib/apk/db/installed"), APK).unwrap();
        let result = read_inventory(&root, 123).unwrap();
        assert_eq!(result.packages.len(), 2);
        assert_eq!(result.observed_at_epoch_seconds, 123);
        assert_eq!(
            fs::read_to_string(root.join("lib/apk/db/installed")).unwrap(),
            APK
        );
        fs::write(root.join("usr/lib/opkg/status"), OPKG).unwrap();
        assert!(read_inventory(&root, 1).is_err());
        fs::remove_file(root.join("lib/apk/db/installed")).unwrap();
        let result = read_inventory(&root, 1).unwrap();
        assert_eq!(result.package_manager, PackageManager::Opkg);
        assert_eq!(result.packages[0].metadata.services.status, "unavailable");
        fs::create_dir_all(root.join("usr/lib/opkg/info")).unwrap();
        let list = root.join("usr/lib/opkg/info/busybox.list");
        let content = "/etc/init.d/cron\n/usr/bin/private-command\n/etc/init.d/cron\n";
        fs::write(&list, content).unwrap();
        assert_eq!(
            read_inventory(&root, 1).unwrap().packages[0]
                .metadata
                .services
                .init_scripts,
            ["cron"]
        );
        assert_eq!(fs::read_to_string(&list).unwrap(), content);
        fs::write(&list, "").unwrap();
        assert_eq!(
            read_inventory(&root, 1).unwrap().packages[0]
                .metadata
                .services
                .status,
            "known"
        );
        fs::write(&list, "/etc/init.d/../private\n").unwrap();
        assert_eq!(
            read_inventory(&root, 1).unwrap().packages[0]
                .metadata
                .services
                .status,
            "unavailable"
        );
        fs::write(&list, "x".repeat(256 * 1024 + 1)).unwrap();
        assert_eq!(
            read_inventory(&root, 1).unwrap().packages[0]
                .metadata
                .services
                .status,
            "unavailable"
        );
        fs::write(&list, "/etc/init.d/cron\n").unwrap();
        let mut budget = 5;
        fs::write(&list, b"bad\0").unwrap();
        assert_eq!(
            package_metadata::read_opkg_services(&root, "busybox", &mut budget).status,
            "unavailable"
        );
        assert_eq!(budget, 0);
        budget = 3;
        fs::write(&list, [0xff, 0xfe]).unwrap();
        assert_eq!(
            package_metadata::read_opkg_services(&root, "busybox", &mut budget).status,
            "unavailable"
        );
        assert_eq!(budget, 0);
        assert_eq!(
            package_metadata::read_opkg_services(&root, "busybox", &mut 0).status,
            "unavailable"
        );
        // Only the unique temporary fixture tree created in this test is removed.
        assert!(root.starts_with(std::env::temp_dir()));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn compact_identity_fields_borrow_the_validated_original_text() {
        let text = String::from("P: z \nV: 2-r1 \nA: all \nD:libc\n\nP:a\nV:1-r1\nA:x86_64\n");
        let result = apk_identities(&text).unwrap();
        let start = text.as_ptr() as usize;
        let end = start + text.len();
        assert_eq!(
            result
                .iter()
                .map(|x| (x.name, x.version))
                .collect::<Vec<_>>(),
            [("a", "1-r1"), ("z", "2-r1")]
        );
        for identity in &result {
            for value in [identity.name, identity.version] {
                let ptr = value.as_ptr() as usize;
                assert!(ptr >= start && ptr + value.len() <= end);
            }
        }
        let public = parse_database(PackageManager::Apk, &text).unwrap();
        assert_eq!(
            public
                .iter()
                .map(|x| (x.name.as_str(), x.version.as_str()))
                .collect::<Vec<_>>(),
            result
                .iter()
                .map(|x| (x.name, x.version))
                .collect::<Vec<_>>()
        );
    }
}
