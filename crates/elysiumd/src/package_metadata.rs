//! Bounded declarations and file ownership, never dependency solving or service execution.
use crate::package_inventory::PackageManager;
use serde::Serialize;
use std::{collections::BTreeMap, fs, io::Read, path::Path};

pub const MAX_RELATIONS: usize = 512;
pub const MAX_SERVICES: usize = 64;
const MAX_LIST_BYTES: usize = 256 * 1024;
pub const MAX_LIST_TOTAL: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageMetadata {
    pub build_origin: Option<String>,
    // An installed database cannot attest which repository supplied a package.
    pub repository_status: &'static str,
    pub depends: Vec<String>,
    pub pre_depends: Vec<String>,
    pub provides: Vec<String>,
    pub dependency_status: &'static str,
    pub services: PackageServices,
    pub role: &'static str,
    pub installation: &'static str,
    pub compatibility: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageServices {
    pub status: &'static str,
    pub init_scripts: Vec<String>,
}

impl PackageServices {
    pub fn unavailable() -> Self {
        Self {
            status: "unavailable",
            init_scripts: Vec::new(),
        }
    }

    pub fn known(mut names: Vec<String>) -> Result<Self, &'static str> {
        names.sort();
        names.dedup();
        if names.len() > MAX_SERVICES || names.iter().any(|name| !valid_service_name(name)) {
            return Err("软件包服务关联超出支持范围");
        }
        Ok(Self {
            status: "known",
            init_scripts: names,
        })
    }
}

pub fn valid_service_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+._-".contains(&b))
}

fn build_origin(value: &str) -> Option<String> {
    // Only a relative build identifier is public. URLs, credentials and local absolute paths are not.
    if value.len() > 512 || !value.split('/').all(valid_service_name) {
        return None;
    }
    Some(value.to_owned())
}

fn declarations(manager: PackageManager, value: &str) -> Result<Vec<String>, &'static str> {
    if value.trim().is_empty() {
        return Ok(Vec::new());
    }
    let parts: Vec<&str> = match manager {
        PackageManager::Apk => value
            .split_ascii_whitespace()
            .take(MAX_RELATIONS + 1)
            .collect(),
        PackageManager::Opkg => value
            .split(',')
            .map(str::trim)
            .take(MAX_RELATIONS + 1)
            .collect(),
    };
    if parts.len() > MAX_RELATIONS {
        return Err("软件包依赖数量超出支持范围");
    }
    parts
        .into_iter()
        .map(|part| {
            if part.is_empty()
                || part.len() > 512
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+._-~:!=<>@()| *".contains(&b))
            {
                return Err("软件包依赖声明不受支持");
            }
            Ok(part.to_owned())
        })
        .collect()
}

pub fn metadata(
    manager: PackageManager,
    name: &str,
    fields: &BTreeMap<&str, &str>,
    services: PackageServices,
) -> Result<PackageMetadata, &'static str> {
    let keys = match manager {
        PackageManager::Apk => ["o", "D", "p"],
        PackageManager::Opkg => ["Source", "Depends", "Provides"],
    };
    Ok(PackageMetadata {
        build_origin: fields.get(keys[0]).and_then(|value| build_origin(value)),
        repository_status: "unknown",
        depends: declarations(manager, fields.get(keys[1]).copied().unwrap_or(""))?,
        pre_depends: declarations(manager, fields.get("Pre-Depends").copied().unwrap_or(""))?,
        provides: declarations(manager, fields.get(keys[2]).copied().unwrap_or(""))?,
        dependency_status: "notEvaluated",
        services,
        role: if name == "elysiumd" {
            "native"
        } else if name.starts_with("luci-app-") {
            "compatibility"
        } else {
            "package"
        },
        installation: "installed",
        compatibility: "unverified",
    })
}

pub fn read_opkg_services(root: &Path, name: &str, budget: &mut usize) -> PackageServices {
    // Only a validated package name reaches this fixed directory; do not follow .list symlinks.
    let path = root.join("usr/lib/opkg/info").join(format!("{name}.list"));
    let mut read = || -> Result<String, ()> {
        let before = fs::symlink_metadata(&path).map_err(|_| ())?;
        if !before.is_file()
            || before.len() > MAX_LIST_BYTES as u64
            || before.len() > *budget as u64
        {
            return Err(());
        }
        let file = open_list(&path).map_err(|_| ())?;
        let opened = file.metadata().map_err(|_| ())?;
        if !same_file(&before, &opened) {
            return Err(());
        }
        // Reserve the whole bounded read, including the extra byte used to detect growth.
        // Invalid UTF-8, NUL and concurrent-change failures consume this allowance too.
        let allowance = before.len() as usize + 1;
        if allowance > *budget {
            return Err(());
        }
        *budget -= allowance;
        let mut text = String::new();
        (&file)
            .take(allowance as u64)
            .read_to_string(&mut text)
            .map_err(|_| ())?;
        let after = fs::symlink_metadata(&path).map_err(|_| ())?;
        if !same_file(&opened, &after)
            || !same_file(&opened, &file.metadata().map_err(|_| ())?)
            || before.len() != text.len() as u64
            || before.len() != after.len()
            || before.modified().ok() != after.modified().ok()
            || text.contains('\0')
        {
            return Err(());
        }
        Ok(text)
    };
    match read() {
        Ok(text) => {
            let mut names = Vec::new();
            for path in text.lines() {
                if let Some(name) = path.strip_prefix("/etc/init.d/") {
                    if !valid_service_name(name) || names.len() >= MAX_SERVICES {
                        return PackageServices::unavailable();
                    }
                    names.push(name.to_owned());
                }
            }
            PackageServices::known(names).unwrap_or_else(|_| PackageServices::unavailable())
        }
        Err(()) => PackageServices::unavailable(),
    }
}

fn open_list(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options.open(path)
}

fn same_file(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    if !before.is_file()
        || !after.is_file()
        || before.len() != after.len()
        || before.modified().ok() != after.modified().ok()
    {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        if before.dev() != after.dev()
            || before.ino() != after.ino()
            || before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declarations_preserve_constraints_virtual_providers_and_alternatives() {
        let fields = BTreeMap::from([
            ("o", "feeds/base/network/service"),
            ("D", "libc !old<2 so:libfoo.so.1=1 cmd:tool"),
            ("p", "virtual=2"),
        ]);
        let apk = metadata(
            PackageManager::Apk,
            "luci-app-demo",
            &fields,
            PackageServices::known(vec!["demo".into()]).unwrap(),
        )
        .unwrap();
        assert_eq!(
            apk.depends,
            ["libc", "!old<2", "so:libfoo.so.1=1", "cmd:tool"]
        );
        assert_eq!(apk.provides, ["virtual=2"]);
        assert_eq!(
            apk.build_origin.as_deref(),
            Some("feeds/base/network/service")
        );
        assert_eq!(apk.role, "compatibility");
        assert_eq!(apk.compatibility, "unverified");
        assert_eq!(apk.repository_status, "unknown");
        let opkg = metadata(
            PackageManager::Opkg,
            "elysiumd",
            &BTreeMap::from([
                ("Depends", "libc, foo (>= 2) | bar"),
                ("Pre-Depends", "base (= 1)"),
                ("Provides", "virtual"),
            ]),
            PackageServices::unavailable(),
        )
        .unwrap();
        assert_eq!(opkg.depends, ["libc", "foo (>= 2) | bar"]);
        assert_eq!(opkg.pre_depends, ["base (= 1)"]);
        assert_eq!(opkg.role, "native");
        assert_eq!(opkg.dependency_status, "notEvaluated");
    }

    #[test]
    fn source_secrets_and_unbounded_or_unsafe_declarations_are_not_returned() {
        for origin in [
            "https://user:secret@host/path",
            "/private/build",
            "../secret",
            "a/../secret",
            "",
            "C:\\build",
        ] {
            assert_eq!(build_origin(origin), None);
        }
        for input in ["$(command)", "https://secret/", "libc\0", "foo,,bar"] {
            assert!(declarations(PackageManager::Opkg, input).is_err());
        }
        assert!(declarations(PackageManager::Apk, &"x ".repeat(MAX_RELATIONS + 1)).is_err());
        assert!(declarations(PackageManager::Apk, &"x".repeat(513)).is_err());
        assert!(PackageServices::known(vec!["../passwd".into()]).is_err());
    }
}
