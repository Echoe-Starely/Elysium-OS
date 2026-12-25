//! Installed ownership for backup selection; never predicts script side effects.
#[cfg(target_os = "linux")]
#[path = "package_installed_effect_index.rs"]
mod effect_index;
#[path = "package_installed_records.rs"]
mod records;
use crate::{package_inventory::apk_identities, package_transaction::Plan};
#[cfg(target_os = "linux")]
pub(crate) use effect_index::Index as EffectIndex;
pub(crate) use records::records;
use serde::Serialize;
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
};

const MAX_INSTALLED_PATHS: usize = 16384;
fn path_room(files: usize, directories: usize) -> Result<(), &'static str> {
    if files + directories >= MAX_INSTALLED_PATHS {
        return Err("tooManyInstalledPaths");
    }
    Ok(())
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OldPackage {
    pub name: String,
    pub version: String,
    pub files: usize,
    pub directories: usize,
}
#[derive(Debug)]
pub struct InstalledScope {
    pub packages: Vec<OldPackage>,
    files: BTreeSet<String>,
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    directories: BTreeSet<String>,
}
fn path(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 4096
        && !value.chars().any(|c| c.is_control() || c == '\\')
        && value
            .split('/')
            .all(|p| !p.is_empty() && p != "." && p != ".." && p.len() <= 255)
}
impl InstalledScope {
    pub fn files(&self) -> &BTreeSet<String> {
        &self.files
    }
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn targets(&self) -> BTreeSet<String> {
        self.files.union(&self.directories).cloned().collect()
    }
}

/// A logical original F/R path. Both slices remain tied to the original database;
/// sorting and equality use the complete path, not the tuple's component order.
#[derive(Clone, Copy, Debug)]
struct PathRef<'a> {
    directory: &'a str,
    name: &'a str,
}
impl<'a> PathRef<'a> {
    fn whole(name: &'a str) -> Self {
        Self {
            directory: "",
            name,
        }
    }
    fn chunks(self) -> [&'a [u8]; 3] {
        [
            self.directory.as_bytes(),
            if self.directory.is_empty() { b"" } else { b"/" },
            self.name.as_bytes(),
        ]
    }
    fn owned(self) -> String {
        if self.directory.is_empty() {
            return self.name.to_owned();
        }
        let mut value = String::with_capacity(self.directory.len() + 1 + self.name.len());
        value.push_str(self.directory);
        value.push('/');
        value.push_str(self.name);
        value
    }
}
impl Ord for PathRef<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        if std::ptr::eq(self.directory, other.directory) {
            return self.name.cmp(other.name);
        }
        let left_directory = self.directory.as_bytes();
        let right_directory = other.directory.as_bytes();
        let n = left_directory.len().min(right_directory.len());
        let order = left_directory[..n].cmp(&right_directory[..n]);
        if order != Ordering::Equal {
            return order;
        }
        if left_directory.len() == right_directory.len() {
            return self.name.cmp(other.name);
        }
        if !left_directory.is_empty() && !right_directory.is_empty() {
            let order = if left_directory.len() < right_directory.len() {
                b'/'.cmp(&right_directory[n])
            } else {
                left_directory[n].cmp(&b'/')
            };
            if order != Ordering::Equal {
                return order;
            }
        }
        {
            let mut left = self.chunks();
            let mut right = other.chunks();
            let (mut a, mut b) = (0, 0);
            loop {
                while a < left.len() && left[a].is_empty() {
                    a += 1;
                }
                while b < right.len() && right[b].is_empty() {
                    b += 1;
                }
                if a == left.len() || b == right.len() {
                    return (a < left.len()).cmp(&(b < right.len()));
                }
                let n = left[a].len().min(right[b].len());
                let order = left[a][..n].cmp(&right[b][..n]);
                if order != Ordering::Equal {
                    return order;
                }
                left[a] = &left[a][n..];
                right[b] = &right[b][n..];
            }
        }
    }
}
impl PartialOrd for PathRef<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for PathRef<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for PathRef<'_> {}

pub(crate) struct ValidatedScope<'a> {
    pub(crate) packages: Vec<OldPackage>,
    files: BTreeSet<PathRef<'a>>,
    directories: BTreeSet<PathRef<'a>>,
}
impl ValidatedScope<'_> {
    #[cfg(target_os = "linux")]
    pub(crate) fn init_paths(&self) -> BTreeSet<String> {
        self.files
            .iter()
            .filter(|p| {
                p.directory == "etc/init.d"
                    || p.directory.starts_with("etc/init.d/")
                    || (p.directory == "lib/mwan3" && ["common.sh", "mwan3.sh"].contains(&p.name))
            })
            .map(|p| p.owned())
            .collect()
    }
}
pub fn parse(plan: &Plan, database: &str) -> Result<InstalledScope, &'static str> {
    let scope = validate_scope(plan, database)?;
    Ok(InstalledScope {
        packages: scope.packages,
        files: scope.files.into_iter().map(PathRef::owned).collect(),
        directories: scope.directories.into_iter().map(PathRef::owned).collect(),
    })
}
pub(crate) fn validate_scope<'a>(
    plan: &Plan,
    database: &'a str,
) -> Result<ValidatedScope<'a>, &'static str> {
    validate_scope_at(plan, database, false)
}

fn validate_scope_at<'a>(
    plan: &Plan,
    database: &'a str,
    candidate: bool,
) -> Result<ValidatedScope<'a>, &'static str> {
    plan.validate()?;
    let inventory = apk_identities(database).map_err(|_| "invalidInstalledDatabase")?;
    let mut versions = BTreeMap::new();
    for package in inventory {
        if versions.insert(package.name, package.version).is_some() {
            return Err("ambiguousInstalledPackage");
        }
    }
    for change in &plan.changes {
        let expected = if candidate {
            &change.to_version
        } else {
            &change.from_version
        };
        if versions.get(change.package.as_str()).copied() != expected.as_deref() {
            return Err("installedVersionMismatch");
        }
    }
    let selected: BTreeSet<_> = plan
        .changes
        .iter()
        .filter(|c| {
            if candidate {
                c.to_version.is_some()
            } else {
                c.from_version.is_some()
            }
        })
        .map(|c| c.package.as_str())
        .collect();
    let mut scope = ValidatedScope {
        packages: vec![],
        files: BTreeSet::new(),
        directories: BTreeSet::new(),
    };
    for record in records(database, |line| line.trim().is_empty()) {
        let name = record
            .lines()
            .find_map(|l| l.strip_prefix("P:"))
            .ok_or("invalidInstalledDatabase")?;
        if !selected.contains(name) {
            continue;
        }
        let mut directory = None;
        let mut files = BTreeSet::new();
        let mut dirs = BTreeSet::new();
        for line in record.lines() {
            if let Some(value) = line.strip_prefix("F:") {
                if !value.is_empty() {
                    let key = PathRef::whole(value);
                    if !path(value) || dirs.contains(&key) {
                        return Err("unsafeInstalledPath");
                    }
                    path_room(files.len(), dirs.len())?;
                    dirs.insert(key);
                }
                directory = Some(value);
            } else if let Some(value) = line.strip_prefix("R:") {
                let parent = directory.ok_or("installedFileWithoutDirectory")?;
                if !path(value) || value.contains('/') {
                    return Err("unsafeInstalledPath");
                }
                let full = PathRef {
                    directory: parent,
                    name: value,
                };
                if files.contains(&full) {
                    return Err("duplicateInstalledFile");
                }
                path_room(files.len(), dirs.len())?;
                files.insert(full);
            } else if let Some(flags) = line.strip_prefix("f:")
                && flags.bytes().any(|b| b != b'S')
            {
                return Err("brokenInstalledPackage");
            }
        }
        if files.iter().any(|p| dirs.contains(p)) {
            return Err("installedPathConflict");
        }
        let file_count = files.len();
        let directory_count = dirs.len();
        for file in files {
            if scope.files.contains(&file) {
                return Err("duplicateInstalledFile");
            }
            path_room(scope.files.len(), scope.directories.len())?;
            scope.files.insert(file);
        }
        for directory in dirs {
            if !scope.directories.contains(&directory) {
                path_room(scope.files.len(), scope.directories.len())?;
                scope.directories.insert(directory);
            }
        }
        scope.packages.push(OldPackage {
            name: name.into(),
            version: versions[name].to_owned(),
            files: file_count,
            directories: directory_count,
        });
    }
    if scope.packages.len() != selected.len() {
        return Err("incompleteInstalledScope");
    }
    let parents: BTreeSet<_> = scope
        .files
        .iter()
        .map(|p| p.directory)
        .filter(|p| !p.is_empty())
        .collect();
    for file in &scope.files {
        if scope.directories.contains(file) {
            return Err("installedPathConflict");
        }
    }
    for parent in &parents {
        let mut part = *parent;
        while let Some((ancestor, _)) = part.rsplit_once('/') {
            if scope.files.contains(&PathRef::whole(ancestor)) {
                return Err("installedPathConflict");
            }
            part = ancestor;
        }
    }
    for parent in parents {
        let mut part = parent;
        while let Some((ancestor, _)) = part.rsplit_once('/') {
            let key = PathRef::whole(ancestor);
            if !scope.directories.contains(&key) {
                path_room(scope.files.len(), scope.directories.len())?;
                scope.directories.insert(key);
            }
            part = ancestor;
        }
    }
    Ok(scope)
}

/// Exact single-package upgrade ownership, including conflicts in other records.
/// This is an observation of the original plan, not a changed/fabricated plan.
#[cfg(target_os = "linux")]
pub(crate) fn exact_upgrade_files(
    plan: &Plan,
    database: &str,
    candidate: bool,
    expected: &BTreeSet<String>,
) -> Result<(), &'static str> {
    if plan.action != crate::package_preflight::Action::Upgrade
        || plan.changes.len() != 1
        || plan.changes[0].action != crate::package_transaction::ChangeAction::Upgrade
        || database.len() > 32 * 1024 * 1024
    {
        return Err("unsupportedPublicationOwnership");
    }
    let scope = validate_scope_at(plan, database, candidate)?;
    if scope.files.len() != expected.len()
        || !expected
            .iter()
            .all(|p| scope.files.contains(&PathRef::whole(p)))
    {
        return Err("publicationOwnershipChanged");
    }
    for record in records(database, |line| line.trim().is_empty()) {
        let owner = record
            .lines()
            .find_map(|l| l.strip_prefix("P:"))
            .ok_or("invalidInstalledDatabase")?;
        if owner == plan.package {
            continue;
        }
        let mut directory = None;
        for line in record.lines() {
            if let Some(value) = line.strip_prefix("F:") {
                if !value.is_empty() && !path(value) {
                    return Err("unsafeInstalledPath");
                }
                let mut part = value;
                loop {
                    if scope.files.contains(&PathRef::whole(part)) {
                        return Err("publicationOwnershipConflict");
                    }
                    match part.rsplit_once('/') {
                        Some((parent, _)) => part = parent,
                        None => break,
                    }
                }
                directory = Some(value);
            } else if let Some(value) = line.strip_prefix("R:") {
                if !path(value) || value.contains('/') {
                    return Err("unsafeInstalledPath");
                }
                let full = PathRef {
                    directory: directory.ok_or("installedFileWithoutDirectory")?,
                    name: value,
                };
                if scope.files.contains(&full) || scope.directories.contains(&full) {
                    return Err("publicationOwnershipConflict");
                }
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::{
        package_backup::Backup,
        package_preflight::{read_regular, state},
        package_transaction::ChangeAction,
    };
    use sha2::{Digest, Sha256};
    use std::{fs::File, path::Path};
    #[derive(Debug, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Report {
        pub plan_sha256: String,
        pub installed_database_sha256: String,
        pub scripts_sha256: String,
        pub triggers_sha256: String,
        pub scripts_bytes: usize,
        pub triggers_bytes: usize,
        pub old_packages: Vec<OldPackage>,
        pub old_files: usize,
        pub script_inventory: crate::package_script_policy::InstalledInventory,
        pub script_effects: &'static str,
        pub trigger_effects: &'static str,
        pub can_execute: bool,
    }
    pub struct PreparedInstalled {
        plan: Plan,
        scope: InstalledScope,
        report: Report,
    }
    fn hash(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }
    pub fn inspect(plan: &Plan) -> Result<PreparedInstalled, &'static str> {
        if state()? != plan.before_fingerprint {
            return Err("stalePreflight");
        }
        let database = read_regular(Path::new("/lib/apk/db/installed"), 32 * 1024 * 1024)?;
        let scripts = read_regular(Path::new("/lib/apk/db/scripts.tar.gz"), 16 * 1024 * 1024)?;
        let triggers = read_regular(Path::new("/lib/apk/db/triggers"), 1024 * 1024)?;
        let scope = parse(
            plan,
            std::str::from_utf8(&database).map_err(|_| "invalidInstalledDatabase")?,
        )?;
        let script_inventory = crate::package_script_policy::inspect_installed(
            plan,
            std::str::from_utf8(&database).map_err(|_| "invalidInstalledDatabase")?,
            &scripts,
            std::str::from_utf8(&triggers).map_err(|_| "invalidTriggerRegistry")?,
        )?;
        let report = Report {
            plan_sha256: hash(&serde_json::to_vec(plan).map_err(|_| "invalidPlan")?),
            installed_database_sha256: hash(&database),
            scripts_sha256: hash(&scripts),
            triggers_sha256: hash(&triggers),
            scripts_bytes: scripts.len(),
            triggers_bytes: triggers.len(),
            old_packages: scope.packages.clone(),
            old_files: scope.files.len(),
            script_effects: if script_inventory.affected_hooks.is_empty() {
                "noAffectedPackageHooks"
            } else {
                "unbounded"
            },
            trigger_effects: if script_inventory.trigger_candidates.is_empty() {
                "noRegisteredTriggers"
            } else {
                "potentialUnboundedEffects"
            },
            script_inventory,
            can_execute: false,
        };
        if state()? != plan.before_fingerprint {
            return Err("stateChanged");
        }
        Ok(PreparedInstalled {
            plan: plan.clone(),
            scope,
            report,
        })
    }
    impl PreparedInstalled {
        pub fn report(&self) -> &Report {
            &self.report
        }
        pub fn files(&self) -> &BTreeSet<String> {
            self.scope.files()
        }
        pub fn assess_recovery(
            &self,
        ) -> Result<crate::package_script_policy::Policy, &'static str> {
            if self.plan.changes.iter().any(|c| c.to_version.is_some()) {
                return Err("targetScriptsRequired");
            }
            let fresh = inspect(&self.plan)?;
            let commit_hooks = crate::package_script_policy::commit_hooks(
                &File::open("/").map_err(|_| "targetUnavailable")?,
            )?;
            if state()? != self.plan.before_fingerprint {
                return Err("stateChanged");
            }
            crate::package_script_policy::Policy::new(
                &self.plan,
                fresh.report.script_inventory,
                &[],
                commit_hooks,
            )
        }
        pub(crate) fn targets(&self) -> BTreeSet<String> {
            self.scope.targets()
        }
        pub fn backup_removal(&self, destination: &Path) -> Result<Backup, &'static str> {
            let targets = self.removal_targets()?;
            let backup = Backup::capture(
                &File::open("/").map_err(|_| "targetUnavailable")?,
                destination,
                self.plan.digest(),
                targets,
            )?;
            if state()? != self.plan.before_fingerprint {
                return Err("stateChanged");
            }
            Ok(backup)
        }
        pub fn assess_removal(
            &self,
            storage: &Path,
        ) -> Result<crate::package_backup_budget::Budget, &'static str> {
            let targets = self.removal_targets()?;
            let report = Backup::assess_candidates(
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
        fn removal_targets(&self) -> Result<BTreeSet<String>, &'static str> {
            if self
                .plan
                .changes
                .iter()
                .any(|c| c.action != ChangeAction::Remove)
            {
                return Err("removalBackupOnly");
            }
            if state()? != self.plan.before_fingerprint {
                return Err("stalePreflight");
            }
            let mut targets = self.targets();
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
    }
}
#[cfg(target_os = "linux")]
pub use linux::{PreparedInstalled, Report, inspect};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        package_preflight::Action,
        package_transaction::{ChangeAction, PlannedChange},
    };
    fn plan() -> Plan {
        Plan {
            action: Action::Upgrade,
            package: "demo".into(),
            before_fingerprint: "a".repeat(64),
            changes: vec![PlannedChange {
                action: ChangeAction::Upgrade,
                package: "demo".into(),
                from_version: Some("1-r1".into()),
                to_version: Some("2-r1".into()),
            }],
        }
    }
    const DB: &str = "P:demo\nV:1-r1\nA:all\nF:etc/demo\nR:old-only\nF:usr/bin\nR:demo\n\nP:other\nV:1\nA:all\nF:etc\nR:unrelated\n";
    #[test]
    fn shared_file_parents_expand_once_without_expanding_empty_directories() {
        let scope = parse(
            &plan(),
            "P:demo\nV:1-r1\nA:all\nF:a/b/c\nR:one\nR:two\nF:empty/deep\nF:\nR:root\n",
        )
        .unwrap();
        assert_eq!(
            scope.files,
            BTreeSet::from(["a/b/c/one".into(), "a/b/c/two".into(), "root".into()])
        );
        assert_eq!(
            scope.directories,
            BTreeSet::from([
                "a".into(),
                "a/b".into(),
                "a/b/c".into(),
                "empty/deep".into()
            ])
        );
        assert_eq!(
            (scope.packages[0].files, scope.packages[0].directories),
            (3, 2)
        );
    }
    #[test]
    fn bounds_local_file_and_directory_sets_before_growth() {
        for directory_only in [false, true] {
            let mut database = String::from("P:demo\nV:1-r1\nA:all\nF:\n");
            for i in 0..MAX_INSTALLED_PATHS {
                database.push_str(&format!(
                    "{}:p{i:05}\n",
                    if directory_only { "F" } else { "R" }
                ));
            }
            let scope = parse(&plan(), &database).unwrap();
            assert_eq!(
                scope.files.len() + scope.directories.len(),
                MAX_INSTALLED_PATHS
            );
            let mut duplicate = database.clone();
            duplicate.push_str(if directory_only {
                "F:p00000\n"
            } else {
                "R:p00000\n"
            });
            assert_eq!(
                parse(&plan(), &duplicate).unwrap_err(),
                if directory_only {
                    "unsafeInstalledPath"
                } else {
                    "duplicateInstalledFile"
                }
            );
            database.push_str(if directory_only {
                "F:extra\n"
            } else {
                "R:extra\n"
            });
            assert_eq!(
                parse(&plan(), &database).unwrap_err(),
                "tooManyInstalledPaths"
            );
        }
    }
    #[test]
    fn counts_shared_and_implicit_directories_once_across_packages() {
        let mut p = plan();
        let mut other = p.changes[0].clone();
        other.package = "other".into();
        p.changes.push(other);
        let mut database = String::new();
        for (name, start) in [("demo", 0), ("other", 8191)] {
            database.push_str(&format!("P:{name}\nV:1-r1\nA:all\nF:a/b\n"));
            for i in start..start + 8191 {
                database.push_str(&format!("R:p{i:05}\n"));
            }
            database.push('\n');
        }
        let scope = parse(&p, &database).unwrap();
        assert_eq!(scope.files.len(), 16382);
        assert_eq!(
            scope.directories,
            BTreeSet::from(["a".into(), "a/b".into()])
        );
        assert_eq!(scope.packages[0].directories, 1);
        assert_eq!(scope.packages[1].directories, 1);
        database.push_str("R:extra\n");
        // Keep the extra entry in the second record, rather than creating a record without P.
        database = database.replace("\n\nR:extra\n", "\nR:extra\n");
        assert_eq!(parse(&p, &database).unwrap_err(), "tooManyInstalledPaths");
    }
    #[test]
    fn detects_late_parent_conflicts_before_expansion_capacity_refusal() {
        let mut database = String::from("P:demo\nV:1-r1\nA:all\n");
        for i in 0..9 {
            database.push_str(&format!("F:d{i:03}/{}z\nR:f\n", "a/".repeat(2040)));
        }
        assert_eq!(
            parse(&plan(), &database).unwrap_err(),
            "tooManyInstalledPaths"
        );
        database.push_str("F:\nR:zzz\nF:zzz/a\nR:f\n");
        assert_eq!(
            parse(&plan(), &database).unwrap_err(),
            "installedPathConflict"
        );
    }
    #[test]
    fn keeps_old_only_paths_and_removal_without_new_payload() {
        let mut p = plan();
        let scope = parse(&p, DB).unwrap();
        assert_eq!(scope.files.len(), 2);
        assert!(scope.files.contains("etc/demo/old-only"));
        assert!(!scope.files.contains("etc/unrelated"));
        assert!(scope.targets().contains("usr"));
        p.action = Action::Remove;
        p.changes[0].action = ChangeAction::Remove;
        p.changes[0].to_version = None;
        assert_eq!(parse(&p, DB).unwrap().files, scope.files);
    }
    #[test]
    fn rejects_wrong_version_ambiguous_architecture_and_existing_install() {
        assert!(parse(&plan(), &DB.replace("1-r1", "3-r1")).is_err());
        assert!(parse(&plan(), &format!("{DB}\nP:demo\nV:1-r1\nA:x86_64\n")).is_err());
        let mut p = plan();
        p.changes[0].action = ChangeAction::Install;
        p.changes[0].from_version = None;
        assert!(parse(&p, DB).is_err());
        assert!(parse(&plan(), "").is_err());
    }
    #[test]
    fn rejects_unsafe_duplicate_or_broken_old_file_lists() {
        for bad in [
            DB.replace("etc/demo", "../etc"),
            DB.replace("R:old-only", "R:../escape"),
            DB.replace("F:etc/demo\n", ""),
            DB.replace("R:old-only", "R:old-only\nR:old-only"),
            DB.replace("F:etc/demo", "f:f\nF:etc/demo"),
            DB.replace("F:usr/bin", "F:etc/demo/old-only"),
        ] {
            assert!(parse(&plan(), &bad).is_err(), "{bad}");
        }
        assert!(parse(&plan(), &DB.replace("F:etc/demo", "f:S\nF:etc/demo")).is_ok());
        assert!(
            parse(&plan(), &DB.replace("F:etc/demo", "F:"))
                .unwrap()
                .files
                .contains("old-only")
        );
    }
}

#[cfg(test)]
mod borrowed_tests {
    use super::*;
    #[test]
    fn segmented_paths_match_complete_byte_order_and_duplicate_identity() {
        let long = "x".repeat(255);
        let mut paths = Vec::new();
        for directory in ["", "a", "a-", "a.", "a/b", "a/bc", "ab", "é", &long] {
            for name in ["a", "b", "bc", "z", "é", &long] {
                paths.push(PathRef { directory, name });
            }
        }
        for left in &paths {
            let full = left.owned();
            let whole = PathRef::whole(&full);
            assert_eq!(*left, whole);
            for right in &paths {
                assert_eq!(left.cmp(right), full.cmp(&right.owned()));
                assert_eq!(whole.cmp(right), left.cmp(right));
            }
        }
        let expected = paths.iter().map(|p| p.owned()).collect::<BTreeSet<_>>();
        let actual = paths
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(PathRef::owned)
            .collect::<Vec<_>>();
        assert_eq!(actual, expected.into_iter().collect::<Vec<_>>());
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn init_projection_keeps_flat_and_nested_owned_paths_and_reviewed_libraries() {
        let plan:Plan=serde_json::from_value(serde_json::json!({"action":"remove","package":"demo","beforeFingerprint":"a".repeat(64),"changes":[{"action":"remove","package":"demo","fromVersion":"1-r1","toVersion":null}]})).unwrap();
        let database = format!(
            "P:demo\nV:1-r1\nA:all\nC:X1{}\nF:etc/init.d\nR:demo\nF:etc/init.d/sub\nR:child\nF:lib/mwan3\nR:common.sh\nR:mwan3.sh\nR:other.sh\nF:other/etc/init.d\nR:ignored\n",
            "01".repeat(20)
        );
        let scope = validate_scope(&plan, &database).unwrap();
        let expected = [
            "etc/init.d/demo",
            "etc/init.d/sub/child",
            "lib/mwan3/common.sh",
            "lib/mwan3/mwan3.sh",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
        assert_eq!(scope.init_paths(), expected);
        assert_eq!(parse(&plan, &database).unwrap().files().len(), 6);
    }
}
