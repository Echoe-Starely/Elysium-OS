//! Bounded, no-follow APK state observation by the trusted supervisor.
//! Call only after stopping the candidate workload. This is not activation authority.
use crate::{
    package_inventory::{InstalledPackage, PackageManager, parse_database},
    package_transaction::{ChangeAction, Plan},
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs::{File, OpenOptions},
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};

const FILES: [(&str, usize); 4] = [
    ("lib/apk/db/installed", 32 * 1024 * 1024),
    ("lib/apk/db/scripts.tar.gz", 16 * 1024 * 1024),
    ("lib/apk/db/triggers", 1024 * 1024),
    ("etc/apk/world", 1024 * 1024),
];

pub struct CandidateState {
    packages: Vec<InstalledPackage>,
    world: BTreeSet<String>,
    hashes: BTreeMap<String, String>,
}

pub(crate) fn accounting_digest(hashes: &BTreeMap<String, String>) -> String {
    let bytes = serde_json::to_vec(hashes).expect("serializable APK state hashes");
    format!("{:x}", Sha256::digest(bytes))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CandidateAssessment {
    scope: &'static str,
    can_execute: bool,
    packages_before: usize,
    packages_after: usize,
    installed_changes: usize,
    existing_packages_unchanged: bool,
    world_matches_intent: bool,
    state_hashes: BTreeMap<String, String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CandidateRemovalAssessment {
    scope: &'static str,
    can_execute: bool,
    packages_before: usize,
    packages_after: usize,
    removed_changes: usize,
    remaining_packages_unchanged: bool,
    world_matches_intent: bool,
    state_hashes: BTreeMap<String, String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CandidateUpgradeAssessment {
    scope: &'static str,
    can_execute: bool,
    packages_before: usize,
    packages_after: usize,
    upgraded_changes: usize,
    downgraded_changes: usize,
    installed_changes: usize,
    removed_changes: usize,
    unplanned_packages_unchanged: bool,
    world_matches_intent: bool,
    state_hashes: BTreeMap<String, String>,
}

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

pub(crate) fn with_state_file<T>(
    root: &File,
    relative: &str,
    limit: usize,
    read: impl FnOnce(&mut File, u64) -> io::Result<T>,
) -> io::Result<T> {
    let components: Vec<_> = relative.split('/').collect();
    let mut file = root.try_clone()?;
    for (index, component) in components.iter().enumerate() {
        let last = index + 1 == components.len();
        let name = CString::new(*component).unwrap();
        let flags = libc::O_PATH
            | libc::O_NOFOLLOW
            | libc::O_CLOEXEC
            | libc::O_NONBLOCK
            | if last { 0 } else { libc::O_DIRECTORY };
        let fd = unsafe { libc::openat(file.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        file = unsafe { File::from_raw_fd(fd) };
        let metadata = file.metadata()?;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
            return Err(invalid(
                "untrusted candidate state ownership or permissions",
            ));
        }
    }
    let before = file.metadata()?;
    if !before.is_file() || before.nlink() != 1 || before.len() > limit as u64 {
        return Err(invalid("unsupported candidate state object or size"));
    }
    // Classify with O_PATH first: opening an untrusted device/FIFO readably
    // could have side effects before a later metadata check rejects it.
    let mut readable = File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
    let result = read(&mut readable, before.len())?;
    let after = file.metadata()?;
    if (
        before.len(),
        before.mtime(),
        before.mtime_nsec(),
        before.ctime(),
        before.ctime_nsec(),
    ) != (
        after.len(),
        after.mtime(),
        after.mtime_nsec(),
        after.ctime(),
        after.ctime_nsec(),
    ) {
        return Err(invalid("candidate state changed during observation"));
    }
    Ok(result)
}

fn state_exact(file: &mut File, bytes: &mut [u8]) -> io::Result<()> {
    file.read_exact(bytes).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            invalid("candidate state changed during observation")
        } else {
            error
        }
    })
}
fn state_end(file: &mut File) -> io::Result<()> {
    let mut probe = [0u8; 1];
    loop {
        match file.read(&mut probe) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(invalid("candidate state changed during observation")),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}
fn safe_read(root: &File, relative: &str, limit: usize) -> io::Result<Vec<u8>> {
    with_state_file(root, relative, limit, |file, length| {
        let length =
            usize::try_from(length).map_err(|_| invalid("candidate state size overflow"))?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(length)
            .map_err(|_| io::Error::from_raw_os_error(libc::ENOMEM))?;
        bytes.resize(length, 0);
        state_exact(file, &mut bytes)?;
        state_end(file)?;
        Ok(bytes)
    })
}
fn safe_hash(root: &File, relative: &str, limit: usize) -> io::Result<String> {
    with_state_file(root, relative, limit, |file, mut remaining| {
        let mut hash = Sha256::new();
        let mut buffer = [0u8; 8192];
        while remaining > 0 {
            let length = remaining.min(buffer.len() as u64) as usize;
            state_exact(file, &mut buffer[..length])?;
            hash.update(&buffer[..length]);
            remaining -= length as u64;
        }
        state_end(file)?;
        Ok(format!("{:x}", hash.finalize()))
    })
}

impl CandidateState {
    pub(crate) fn installed_version(&self, package: &str) -> Option<&str> {
        self.packages
            .iter()
            .find(|entry| entry.name == package)
            .map(|entry| entry.version.as_str())
    }
    // Original observation only: no report import or expected-hash constructor.
    pub(crate) fn observed_hash(&self, path: &str) -> Option<&str> {
        self.hashes.get(path).map(String::as_str)
    }

    /// Canonical digest of the four original observed APK state files.
    pub(crate) fn accounting_sha256(&self) -> String {
        accounting_digest(&self.hashes)
    }
    /// Internal supervisor path only, never accept it from an HTTP request.
    /// The caller must stop writers; these reads do not create an atomic snapshot.
    pub fn capture(path: &Path) -> io::Result<Self> {
        let root = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let metadata = root.metadata()?;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
            return Err(invalid("untrusted candidate root"));
        }
        // Keep original file validation order and error precedence. Only the
        // database and world need text; scripts/triggers retain their SHA only.
        let mut hashes = BTreeMap::new();
        let database_bytes = safe_read(&root, FILES[0].0, FILES[0].1)?;
        hashes.insert(
            FILES[0].0.to_owned(),
            format!("{:x}", Sha256::digest(&database_bytes)),
        );
        for (name, limit) in [FILES[1], FILES[2]] {
            hashes.insert(name.to_owned(), safe_hash(&root, name, limit)?);
        }
        let world_bytes = safe_read(&root, FILES[3].0, FILES[3].1)?;
        hashes.insert(
            FILES[3].0.to_owned(),
            format!("{:x}", Sha256::digest(&world_bytes)),
        );
        let database = std::str::from_utf8(&database_bytes)
            .map_err(|_| invalid("non-text candidate database"))?;
        if database
            .lines()
            .filter_map(|line| line.strip_prefix("f:"))
            .any(|flags| flags.chars().any(|flag| flag != 'S'))
        {
            return Err(invalid("candidate database has broken or unknown flags"));
        }
        let packages = parse_database(PackageManager::Apk, database).map_err(invalid)?;
        drop(database_bytes);
        let world_text =
            std::str::from_utf8(&world_bytes).map_err(|_| invalid("non-text candidate world"))?;
        let mut world = BTreeSet::new();
        for line in world_text.lines() {
            if line.is_empty()
                || line.len() > 512
                || line
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
                || !world.insert(line.to_owned())
            {
                return Err(invalid("unsupported or duplicate candidate world entry"));
            }
        }
        Ok(Self {
            packages,
            world,
            hashes,
        })
    }

    pub fn same_state(&self, other: &Self) -> bool {
        self.hashes == other.hashes
    }

    /// Supports only fresh installs with one exact-version world intent. Proves
    /// database identity/world consistency, not package content or script success.
    pub fn assess_install(&self, candidate: &Self, plan: &Plan) -> io::Result<CandidateAssessment> {
        plan.validate().map_err(invalid)?;
        if plan.action != crate::package_preflight::Action::Install
            || plan.changes.is_empty()
            || candidate.packages.len() != self.packages.len() + plan.changes.len()
            || self
                .packages
                .iter()
                .any(|old| !candidate.packages.contains(old))
        {
            return Err(invalid("candidate inventory differs from install plan"));
        }
        for change in &plan.changes {
            if change.action != ChangeAction::Install
                || change.from_version.is_some()
                || self.packages.iter().any(|p| p.name == change.package)
                || !candidate.packages.iter().any(|p| {
                    p.name == change.package
                        && Some(p.version.as_str()) == change.to_version.as_deref()
                })
            {
                return Err(invalid(
                    "candidate package identity differs from install plan",
                ));
            }
        }
        let requested = plan
            .changes
            .iter()
            .find(|change| change.package == plan.package)
            .and_then(|change| change.to_version.as_deref())
            .ok_or_else(|| invalid("missing requested package version"))?;
        let mut expected_world = self.world.clone();
        expected_world.insert(format!("{}={requested}", plan.package));
        if candidate.world != expected_world {
            return Err(invalid("candidate world differs from exact install intent"));
        }
        Ok(CandidateAssessment {
            scope: "candidateApkStateOnly",
            can_execute: false,
            packages_before: self.packages.len(),
            packages_after: candidate.packages.len(),
            installed_changes: plan.changes.len(),
            existing_packages_unchanged: true,
            world_matches_intent: true,
            state_hashes: candidate.hashes.clone(),
        })
    }

    /// Observe removal of one explicit world package and its solved dependency
    /// removals. Only bare or exact-version target atoms are supported; tagged,
    /// ranged, virtual or conflicting requests need a separately verified policy.
    /// This does not prove removed files, hook outcomes or service recovery.
    pub fn assess_removal(
        &self,
        candidate: &Self,
        plan: &Plan,
    ) -> io::Result<CandidateRemovalAssessment> {
        plan.validate().map_err(invalid)?;
        if plan.action != crate::package_preflight::Action::Remove
            || candidate.packages.len().checked_add(plan.changes.len()) != Some(self.packages.len())
            || !plan
                .changes
                .iter()
                .any(|change| change.package == plan.package)
        {
            return Err(invalid("candidate inventory differs from removal plan"));
        }
        for change in &plan.changes {
            if change.action != ChangeAction::Remove
                || !self.packages.iter().any(|p| {
                    p.name == change.package
                        && Some(p.version.as_str()) == change.from_version.as_deref()
                })
                || candidate.packages.iter().any(|p| p.name == change.package)
            {
                return Err(invalid(
                    "candidate package identity differs from removal plan",
                ));
            }
        }
        // With exact counts and every removed identity checked, requiring all
        // survivors to equal their original metadata also rejects extra packages.
        if candidate
            .packages
            .iter()
            .any(|p| !self.packages.contains(p))
        {
            return Err(invalid("removal changed an unplanned package"));
        }
        let requested = self
            .packages
            .iter()
            .find(|p| p.name == plan.package)
            .ok_or_else(|| invalid("missing removal target"))?;
        let exact = format!("{}={}", requested.name, requested.version);
        let mut expected_world = self.world.clone();
        let targets: Vec<_> = self
            .world
            .iter()
            .filter(|atom| {
                // APK constraint/tag delimiters are deliberately not interpreted as
                // versions here. Reject unsupported forms for this target instead.
                atom.trim_start_matches('!')
                    .split(['@', '=', '<', '>', '~'])
                    .next()
                    == Some(plan.package.as_str())
            })
            .collect();
        if targets.len() != 1 || (targets[0] != &plan.package && targets[0] != &exact) {
            return Err(invalid("unsupported removal world intent"));
        }
        expected_world.remove(targets[0]);
        if candidate.world != expected_world {
            return Err(invalid("candidate world differs from removal intent"));
        }
        Ok(CandidateRemovalAssessment {
            scope: "candidateApkStateOnly",
            can_execute: false,
            packages_before: self.packages.len(),
            packages_after: candidate.packages.len(),
            removed_changes: plan.changes.len(),
            remaining_packages_unchanged: true,
            world_matches_intent: true,
            state_hashes: candidate.hashes.clone(),
        })
    }

    /// Observe a solved upgrade with one exact-version requested world intent.
    /// Dependency installs/removals/version changes must all appear in the plan.
    /// Version ordering and artifact authenticity belong to trusted preflight;
    /// this checks exact identities and never grants execution authority.
    pub fn assess_upgrade(
        &self,
        candidate: &Self,
        plan: &Plan,
    ) -> io::Result<CandidateUpgradeAssessment> {
        plan.validate().map_err(invalid)?;
        let requested = plan
            .changes
            .iter()
            .find(|c| c.package == plan.package)
            .ok_or_else(|| invalid("upgrade target missing from plan"))?;
        if plan.action != crate::package_preflight::Action::Upgrade
            || requested.action != ChangeAction::Upgrade
        {
            return Err(invalid("unsupported requested upgrade action"));
        }
        let old: BTreeMap<_, _> = self.packages.iter().map(|p| (p.name.as_str(), p)).collect();
        let new: BTreeMap<_, _> = candidate
            .packages
            .iter()
            .map(|p| (p.name.as_str(), p))
            .collect();
        if old.len() != self.packages.len() || new.len() != candidate.packages.len() {
            return Err(invalid("ambiguous upgrade package identity"));
        }
        let mut expected_names: BTreeSet<_> = old.keys().copied().collect();
        let mut changed = BTreeSet::new();
        let (mut installed, mut removed, mut upgraded, mut downgraded) = (0, 0, 0, 0);
        for change in &plan.changes {
            let name = change.package.as_str();
            changed.insert(name);
            if old.get(name).map(|p| p.version.as_str()) != change.from_version.as_deref()
                || new.get(name).map(|p| p.version.as_str()) != change.to_version.as_deref()
            {
                return Err(invalid("candidate version differs from upgrade plan"));
            }
            match change.action {
                ChangeAction::Install => {
                    installed += 1;
                    expected_names.insert(name);
                }
                ChangeAction::Remove => {
                    removed += 1;
                    expected_names.remove(name);
                }
                ChangeAction::Upgrade => upgraded += 1,
                ChangeAction::Downgrade => downgraded += 1,
            }
        }
        if expected_names != new.keys().copied().collect()
            || old
                .iter()
                .any(|(name, package)| !changed.contains(name) && new.get(name) != Some(package))
        {
            return Err(invalid("upgrade changed an unplanned package"));
        }
        let exact_before = format!(
            "{}={}",
            plan.package,
            requested.from_version.as_deref().unwrap()
        );
        let targets: Vec<_> = self
            .world
            .iter()
            .filter(|atom| {
                atom.trim_start_matches('!')
                    .split(['@', '=', '<', '>', '~'])
                    .next()
                    == Some(plan.package.as_str())
            })
            .collect();
        if targets.len() != 1 || (targets[0] != &plan.package && targets[0] != &exact_before) {
            return Err(invalid("unsupported upgrade world intent"));
        }
        let mut world = self.world.clone();
        world.remove(targets[0]);
        world.insert(format!(
            "{}={}",
            plan.package,
            requested.to_version.as_deref().unwrap()
        ));
        if world != candidate.world {
            return Err(invalid("candidate world differs from exact upgrade intent"));
        }
        Ok(CandidateUpgradeAssessment {
            scope: "candidateApkStateOnly",
            can_execute: false,
            packages_before: old.len(),
            packages_after: new.len(),
            installed_changes: installed,
            removed_changes: removed,
            upgraded_changes: upgraded,
            downgraded_changes: downgraded,
            unplanned_packages_unchanged: true,
            world_matches_intent: true,
            state_hashes: candidate.hashes.clone(),
        })
    }
}

#[cfg(test)]
#[path = "package_candidate_state_memory_tests.rs"]
mod memory_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "elysium-candidate-state-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            fs::create_dir_all(path.join("lib/apk/db")).unwrap();
            fs::create_dir_all(path.join("etc/apk")).unwrap();
            for (name, _) in FILES {
                fs::write(path.join(name), b"").unwrap();
            }
            fs::write(path.join(FILES[0].0), b"P:base\nV:1\nA:all\n\n").unwrap();
            fs::write(path.join(FILES[3].0), b"base\n").unwrap();
            Self(path)
        }
        fn capture(&self) -> io::Result<CandidateState> {
            CandidateState::capture(&self.0)
        }
        fn installed(&self, text: &str) {
            fs::write(self.0.join(FILES[0].0), text).unwrap();
        }
        fn add(&self) {
            self.installed("P:base\nV:1\nA:all\n\nP:demo\nV:2\nA:all\n\n");
            fs::write(self.0.join(FILES[3].0), b"base\ndemo=2\n").unwrap();
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn plan() -> Plan {
        serde_json::from_value(serde_json::json!({"action":"install","package":"demo","beforeFingerprint":"a".repeat(64),"changes":[{"action":"install","package":"demo","fromVersion":null,"toVersion":"2"}]})).unwrap()
    }

    fn removal_plan() -> Plan {
        serde_json::from_value(serde_json::json!({"action":"remove","package":"demo","beforeFingerprint":"a".repeat(64),"changes":[{"action":"remove","package":"demo","fromVersion":"2","toVersion":null}]})).unwrap()
    }

    fn upgrade_plan() -> Plan {
        serde_json::from_value(serde_json::json!({"action":"upgrade","package":"demo","beforeFingerprint":"a".repeat(64),"changes":[{"action":"upgrade","package":"demo","fromVersion":"2","toVersion":"3"}]})).unwrap()
    }

    #[test]
    fn upgrade_tracks_exact_mixed_dependency_changes_without_authorization() {
        for target in ["demo", "demo=2"] {
            let fixture = Fixture::new();
            fixture.installed("P:base\nV:1\nA:all\n\nP:demo\nV:2\nA:all\n\nP:old-lib\nV:1\nA:all\n\nP:compat\nV:2\nA:all\n");
            fs::write(fixture.0.join(FILES[3].0), format!("base\n{target}\n")).unwrap();
            let before = fixture.capture().unwrap();
            fixture.installed("P:base\nV:1\nA:all\n\nP:demo\nV:3\nA:all\n\nP:new-lib\nV:1\nA:all\n\nP:compat\nV:1\nA:all\n");
            fs::write(fixture.0.join(FILES[3].0), b"base\ndemo=3\n").unwrap();
            let mut plan = upgrade_plan();
            for (action, package, from, to) in [
                (ChangeAction::Install, "new-lib", None, Some("1")),
                (ChangeAction::Remove, "old-lib", Some("1"), None),
                (ChangeAction::Downgrade, "compat", Some("2"), Some("1")),
            ] {
                plan.changes
                    .push(crate::package_transaction::PlannedChange {
                        action,
                        package: package.into(),
                        from_version: from.map(str::to_owned),
                        to_version: to.map(str::to_owned),
                    });
            }
            let report = before
                .assess_upgrade(&fixture.capture().unwrap(), &plan)
                .unwrap();
            assert_eq!(
                (
                    report.upgraded_changes,
                    report.downgraded_changes,
                    report.installed_changes,
                    report.removed_changes
                ),
                (1, 1, 1, 1)
            );
            assert!(report.unplanned_packages_unchanged && report.world_matches_intent);
            assert!(!report.can_execute);
        }
    }

    #[test]
    fn upgrade_rejects_stale_versions_unplanned_changes_and_wrong_intents() {
        let fixture = Fixture::new();
        fixture.add();
        let before = fixture.capture().unwrap();
        fs::write(fixture.0.join(FILES[3].0), b"base\ndemo=3\n").unwrap();
        for database in [
            "P:base\nV:1\nA:all\n\nP:demo\nV:2\nA:all\n",
            "P:base\nV:1\nA:all\n\nP:demo\nV:4\nA:all\n",
            "P:base\nV:9\nA:all\n\nP:demo\nV:3\nA:all\n",
            "P:base\nV:1\nA:all\nD:injected\n\nP:demo\nV:3\nA:all\n",
            "P:demo\nV:3\nA:all\n",
            "P:base\nV:1\nA:all\n\nP:demo\nV:3\nA:all\n\nP:extra\nV:1\nA:all\n",
        ] {
            fixture.installed(database);
            assert!(
                before
                    .assess_upgrade(&fixture.capture().unwrap(), &upgrade_plan())
                    .is_err()
            );
        }
        fixture.installed("P:base\nV:1\nA:all\n\nP:demo\nV:3\nA:all\n");
        let after = fixture.capture().unwrap();
        let mut stale = upgrade_plan();
        stale.changes[0].from_version = Some("1".into());
        let mut missing_target = upgrade_plan();
        missing_target.package = "other".into();
        let mut downgrade = upgrade_plan();
        downgrade.changes[0].action = ChangeAction::Downgrade;
        for plan in [stale, missing_target, downgrade, plan(), removal_plan()] {
            assert!(before.assess_upgrade(&after, &plan).is_err());
        }
    }

    #[test]
    fn upgrade_rejects_world_injection_and_unsupported_pins() {
        let fixture = Fixture::new();
        fixture.add();
        let before = fixture.capture().unwrap();
        fixture.installed("P:base\nV:1\nA:all\n\nP:demo\nV:3\nA:all\n");
        for world in [
            "base\ndemo\n",
            "base\ndemo=2\n",
            "base\ndemo=3\nextra\n",
            "demo=3\n",
            "base\ndemo=3\ndemo=2\n",
        ] {
            fs::write(fixture.0.join(FILES[3].0), world).unwrap();
            assert!(
                before
                    .assess_upgrade(&fixture.capture().unwrap(), &upgrade_plan())
                    .is_err()
            );
        }
        for world in [
            "base\n",
            "base\ndemo@testing\n",
            "base\ndemo>=1\n",
            "base\n!demo\n",
            "base\ndemo=1\n",
            "base\ndemo\ndemo=2\n",
        ] {
            fixture.add();
            fs::write(fixture.0.join(FILES[3].0), world).unwrap();
            let before = fixture.capture().unwrap();
            fixture.installed("P:base\nV:1\nA:all\n\nP:demo\nV:3\nA:all\n");
            fs::write(fixture.0.join(FILES[3].0), b"base\ndemo=3\n").unwrap();
            assert!(
                before
                    .assess_upgrade(&fixture.capture().unwrap(), &upgrade_plan())
                    .is_err()
            );
        }
    }

    #[test]
    fn exact_removal_with_dependencies_is_observation_only() {
        for atom in ["demo", "demo=2"] {
            let fixture = Fixture::new();
            fixture
                .installed("P:base\nV:1\nA:all\n\nP:demo\nV:2\nA:all\n\nP:libdemo\nV:3\nA:all\n");
            fs::write(fixture.0.join(FILES[3].0), format!("base\n{atom}\n")).unwrap();
            let before = fixture.capture().unwrap();
            fixture.installed("P:base\nV:1\nA:all\n");
            fs::write(fixture.0.join(FILES[3].0), b"base\n").unwrap();
            let mut plan = removal_plan();
            plan.changes
                .push(crate::package_transaction::PlannedChange {
                    action: ChangeAction::Remove,
                    package: "libdemo".into(),
                    from_version: Some("3".into()),
                    to_version: None,
                });
            let report = before
                .assess_removal(&fixture.capture().unwrap(), &plan)
                .unwrap();
            assert_eq!(
                (
                    report.packages_before,
                    report.packages_after,
                    report.removed_changes
                ),
                (3, 1, 2)
            );
            assert!(report.remaining_packages_unchanged && report.world_matches_intent);
            assert!(!report.can_execute);
        }
    }

    #[test]
    fn removal_rejects_wrong_version_missing_target_and_mixed_plans() {
        let fixture = Fixture::new();
        fixture.add();
        let before = fixture.capture().unwrap();
        fixture.installed("P:base\nV:1\nA:all\n");
        fs::write(fixture.0.join(FILES[3].0), b"base\n").unwrap();
        let after = fixture.capture().unwrap();
        let mut wrong_version = removal_plan();
        wrong_version.changes[0].from_version = Some("1".into());
        let mut missing_target = removal_plan();
        missing_target.package = "other".into();
        let mut mixed = removal_plan();
        mixed.changes[0].action = ChangeAction::Upgrade;
        mixed.changes[0].to_version = Some("3".into());
        let mut duplicate = removal_plan();
        duplicate.changes.push(duplicate.changes[0].clone());
        for plan in [wrong_version, missing_target, mixed, duplicate, plan()] {
            assert!(before.assess_removal(&after, &plan).is_err());
        }
    }

    #[test]
    fn removal_rejects_retained_extra_and_modified_survivors() {
        let fixture = Fixture::new();
        fixture.add();
        let before = fixture.capture().unwrap();
        fs::write(fixture.0.join(FILES[3].0), b"base\n").unwrap();
        for database in [
            "P:demo\nV:2\nA:all\n",
            "P:extra\nV:1\nA:all\n",
            "P:base\nV:9\nA:all\n",
            "P:base\nV:1\nA:all\nD:injected\n",
            "P:base\nV:1\nA:all\n\nP:demo\nV:2\nA:all\n",
            "P:base\nV:1\nA:all\n\nP:extra\nV:1\nA:all\n",
        ] {
            fixture.installed(database);
            assert!(
                before
                    .assess_removal(&fixture.capture().unwrap(), &removal_plan())
                    .is_err()
            );
        }
    }

    #[test]
    fn removal_rejects_unrelated_world_changes_and_unsupported_target_atoms() {
        let fixture = Fixture::new();
        fixture.add();
        let before = fixture.capture().unwrap();
        fixture.installed("P:base\nV:1\nA:all\n");
        for world in ["", "base\nextra\n", "base=1\n", "base\ndemo=2\n"] {
            fs::write(fixture.0.join(FILES[3].0), world).unwrap();
            assert!(
                before
                    .assess_removal(&fixture.capture().unwrap(), &removal_plan())
                    .is_err()
            );
        }
        for world in [
            "base\n",
            "base\ndemo@testing\n",
            "base\ndemo>=1\n",
            "base\n!demo\n",
            "base\ndemo=1\n",
            "base\ndemo\ndemo=2\n",
        ] {
            fixture.add();
            fs::write(fixture.0.join(FILES[3].0), world).unwrap();
            let before = fixture.capture().unwrap();
            fixture.installed("P:base\nV:1\nA:all\n");
            fs::write(fixture.0.join(FILES[3].0), b"base\n").unwrap();
            assert!(
                before
                    .assess_removal(&fixture.capture().unwrap(), &removal_plan())
                    .is_err()
            );
        }
    }

    #[test]
    fn exact_install_is_observation_only_and_report_cannot_authorize() {
        let fixture = Fixture::new();
        let before = fixture.capture().unwrap();
        assert!(before.same_state(&fixture.capture().unwrap()));
        fixture.add();
        let after = fixture.capture().unwrap();
        assert!(!before.same_state(&after));
        let report = before.assess_install(&after, &plan()).unwrap();
        assert_eq!(
            (
                report.packages_before,
                report.packages_after,
                report.installed_changes
            ),
            (1, 2, 1)
        );
        assert!(!report.can_execute);
    }

    #[test]
    fn rejects_missing_extra_changed_packages_and_world_injection() {
        let fixture = Fixture::new();
        let before = fixture.capture().unwrap();
        assert!(
            before
                .assess_install(&fixture.capture().unwrap(), &plan())
                .is_err()
        );
        fixture.add();
        for database in [
            "P:base\nV:9\nA:all\n\nP:demo\nV:2\nA:all\n",
            "P:base\nV:1\nA:all\n\nP:demo\nV:3\nA:all\n",
            "P:demo\nV:2\nA:all\n",
            "P:base\nV:1\nA:all\n\nP:demo\nV:2\nA:all\n\nP:extra\nV:1\nA:all\n",
        ] {
            fixture.installed(database);
            assert!(
                before
                    .assess_install(&fixture.capture().unwrap(), &plan())
                    .is_err()
            );
        }
        fixture.add();
        fs::write(fixture.0.join(FILES[3].0), b"base\ndemo=2\nextra\n").unwrap();
        assert!(
            before
                .assess_install(&fixture.capture().unwrap(), &plan())
                .is_err()
        );
    }

    #[test]
    fn rejects_broken_flags_but_accepts_digest_format_marker() {
        let fixture = Fixture::new();
        for flags in ["f", "s", "x", "z", "Sf"] {
            fixture.installed(&format!("P:base\nV:1\nA:all\nf:{flags}\n"));
            assert!(fixture.capture().is_err());
        }
        fixture.installed("P:base\nV:1\nA:all\nf:S\n");
        fixture.capture().unwrap();
    }

    #[test]
    fn refuses_linked_state_and_parent_redirection() {
        let fixture = Fixture::new();
        let installed = fixture.0.join(FILES[0].0);
        fs::rename(&installed, fixture.0.join("outside")).unwrap();
        symlink(fixture.0.join("outside"), &installed).unwrap();
        assert!(fixture.capture().is_err());
        fs::remove_file(&installed).unwrap();
        fs::hard_link(fixture.0.join("outside"), &installed).unwrap();
        assert!(fixture.capture().is_err());
        fs::remove_file(&installed).unwrap();
        let fifo = CString::new(installed.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(fixture.capture().is_err());
        fs::remove_file(&installed).unwrap();
        fs::rename(fixture.0.join("outside"), &installed).unwrap();
        fs::rename(fixture.0.join("lib"), fixture.0.join("real-lib")).unwrap();
        symlink("real-lib", fixture.0.join("lib")).unwrap();
        assert!(fixture.capture().is_err());
    }

    #[test]
    fn refuses_oversized_state_duplicate_world_and_writable_objects() {
        let fixture = Fixture::new();
        let world = fixture.0.join(FILES[3].0);
        fs::write(&world, b"base\nbase\n").unwrap();
        assert!(fixture.capture().is_err());
        fs::write(&world, b"base\n").unwrap();
        fs::set_permissions(&world, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(fixture.capture().is_err());
        fs::set_permissions(&world, fs::Permissions::from_mode(0o644)).unwrap();
        File::options()
            .write(true)
            .open(&world)
            .unwrap()
            .set_len((FILES[3].1 + 1) as u64)
            .unwrap();
        assert!(fixture.capture().is_err());
    }
}
