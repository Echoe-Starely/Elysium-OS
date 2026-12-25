//! Original-worker-owned opaque policy. This is preparation, not an exec guard.
#[path = "package_candidate_init_aliases.rs"]
mod init_aliases;
#[path = "package_candidate_init_installed.rs"]
mod init_installed;
pub use init_aliases::Report as InitAliasesReport;
pub(crate) use init_aliases::{
    Child as InitChild, DESTINATION as INIT_DESTINATION, FileReport as InitEntryReport,
};
#[path = "package_candidate_archive_input.rs"]
mod archive_input;
#[path = "package_candidate_effect_classification.rs"]
mod effect_classification;
#[path = "package_candidate_init_targets.rs"]
mod init_targets;
#[path = "package_candidate_payload_scope.rs"]
mod payload_scope;
pub(crate) use effect_classification::Inputs as EffectInputs;
pub(crate) use payload_scope::OrdinarySelection;
pub use payload_scope::Report as TargetPayloadReport;
pub(crate) use payload_scope::allows_ordinary_parent;
pub(crate) use payload_scope::{RpcdFile, rpcd_files};
#[cfg(test)]
#[path = "package_policy_loop_memory_tests.rs"]
mod loop_memory_tests;
#[cfg(test)]
#[path = "package_policy_preparation_memory_tests.rs"]
mod preparation_memory_tests;
#[cfg(test)]
#[path = "package_sparse_metadata_tests.rs"]
mod sparse_memory_tests;
use crate::{
    package_candidate_inputs::{Inputs, open},
    package_candidate_resources::open_directory,
    package_script_policy::{self, CommitHook, Policy, VerifiedScriptFile},
    package_transaction::Plan,
};
pub use init_installed::Report as InstalledInitReport;
pub use init_targets::Report as InitTargetsReport;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io,
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
};

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub baseline_sha256: String,
    pub catalog_sha256: String,
    pub policy_sha256: String,
    pub owner_pid: u32,
    pub root_device: u64,
    pub root_inode: u64,
    pub database_sha256: String,
    pub archive_sha256: String,
    pub triggers_sha256: String,
    pub installed_hooks: usize,
    pub registered_trigger_hooks: usize,
    pub target_hooks: usize,
    pub target_payload: TargetPayloadReport,
    pub commit_hooks: usize,
    pub prepared_target_init: InitTargetsReport,
    pub prepared_installed_init: InstalledInitReport,
    pub init_aliases: InitAliasesReport,
    pub init_aliases_sha256: String,
    pub synchronous_enforcement: bool,
    pub can_execute: bool,
}
pub(crate) struct WorkerPolicy {
    policy: Policy,
    installed_effects: crate::package_installed_scope::EffectIndex,
    target_payload: payload_scope::Scope,
    target_init: init_targets::Targets,
    installed_init: init_installed::Bodies,
    init_aliases: init_aliases::View,
    root: PathBuf,
    pin: File,
    report: Report,
}
fn invalid() -> io::Error {
    io::Error::other("original worker script policy binding differs")
}
#[cfg(test)]
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
// Same canonical Value serializer, with digest output instead of a JSON Vec.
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
fn json_hash(value: &serde_json::Value) -> io::Result<String> {
    let mut sink = JsonDigest(Sha256::new());
    serde_json::to_writer(&mut sink, value)?;
    Ok(format!("{:x}", sink.0.finalize()))
}
fn stamp(m: &std::fs::Metadata) -> (u64, u64, u64, u32, u32, u32, i64, i64, i64, i64) {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.mode(),
        m.uid(),
        m.gid(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
fn read(root: &Path, path: &str, limit: u64) -> io::Result<Vec<u8>> {
    let file = open(root, path)?;
    let before = file.metadata()?;
    if !before.is_file()
        || before.nlink() != 1
        || before.len() > limit
        || before.uid() != unsafe { libc::geteuid() }
        || before.mode() & 0o7022 != 0
    {
        return Err(invalid());
    }
    let volume = open_directory(root)?;
    let layout = crate::package_workspace_mount::output_memory::Layout::open(&volume)?;
    layout.verify_file(&file)?;
    let memory =
        crate::package_workload::memory::preparation::Capture::text(before.len(), layout.copies())?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(before.len() as usize)
        .map_err(|_| io::Error::from_raw_os_error(libc::ENOMEM))?;
    bytes.resize(before.len() as usize, 0);
    file.read_exact_at(&mut bytes, 0)?;
    if stamp(&before) != stamp(&file.metadata()?)
        || stamp(&before) != stamp(&open(root, path)?.metadata()?)
    {
        return Err(invalid());
    }
    layout.verify_file(&file)?;
    memory.after_read()?;
    Ok(bytes)
}
impl WorkerPolicy {
    // Called only within Native::capture's original worker/baseline bracket.
    // Keeping both snapshots in that bracket avoids a second tree-scan chain.
    pub(crate) fn snapshot(
        root: &Path,
        plan: &Plan,
        baseline: &str,
        inputs: &Inputs,
        hooks: Vec<CommitHook>,
    ) -> io::Result<Self> {
        if root == Path::new("/")
            || !root.is_absolute()
            || !crate::package_transaction::fingerprint(baseline)
        {
            return Err(invalid());
        }
        let target_payload = payload_scope::Scope::capture(plan, baseline, inputs)?;
        let target_init = init_targets::Targets::capture(plan, baseline)?;
        let pin = open_directory(root)?;
        package_script_policy::supported_layout(&pin).map_err(io::Error::other)?;
        let database = read(root, "/lib/apk/db/installed", 32 * 1024 * 1024)?;
        let archive = archive_input::Source::open(root)?;
        let triggers = read(root, "/lib/apk/db/triggers", 1024 * 1024)?;
        let installed = package_script_policy::inspect_installed_source(
            plan,
            std::str::from_utf8(&database).map_err(io::Error::other)?,
            archive,
            std::str::from_utf8(&triggers).map_err(io::Error::other)?,
            |source| source.finish().map_err(|_| "invalidScriptArchiveSource"),
        )
        .map_err(io::Error::other)?;
        drop(triggers);
        let installed_effects = crate::package_installed_scope::EffectIndex::capture(
            plan,
            std::str::from_utf8(&database).map_err(io::Error::other)?,
        )?;
        let installed_init = init_installed::Bodies::capture(
            root,
            plan,
            baseline,
            std::str::from_utf8(&database).map_err(io::Error::other)?,
        )?;
        drop(database);
        let init_aliases = init_aliases::View::capture(
            root,
            &plan.digest(),
            baseline,
            &target_init,
            &installed_init,
        )?;
        let policy = Policy::from_targets(
            plan,
            installed,
            package_script_policy::frozen_targets(plan).map_err(io::Error::other)?,
            hooks,
        )
        .map_err(io::Error::other)?;
        let p = policy.report();
        let meta = pin.metadata()?;
        let report = Report {
            scope: "originalWorkerScriptPolicyOnly",
            plan_sha256: plan.digest(),
            baseline_sha256: baseline.into(),
            catalog_sha256: json_hash(&serde_json::from_str(
                package_script_policy::FROZEN_CATALOG,
            )?)?,
            policy_sha256: crate::package_policy_canonical::hash(p)?,
            owner_pid: std::process::id(),
            root_device: meta.dev(),
            root_inode: meta.ino(),
            database_sha256: p.installed.database_sha256.clone(),
            archive_sha256: p.installed.archive_sha256.clone(),
            triggers_sha256: p.installed.triggers_sha256.clone(),
            installed_hooks: p.installed.affected_hooks.len(),
            registered_trigger_hooks: p.installed.trigger_hooks.len(),
            target_hooks: p.target_hooks.len(),
            target_payload: target_payload.report().clone(),
            commit_hooks: p.commit_hooks.len(),
            prepared_target_init: target_init.report().clone(),
            prepared_installed_init: installed_init.report().clone(),
            init_aliases: init_aliases.report().clone(),
            init_aliases_sha256: json_hash(&serde_json::to_value(init_aliases.report())?)?,
            synchronous_enforcement: false,
            can_execute: false,
        };
        let value = Self {
            policy,
            installed_effects,
            target_payload,
            target_init,
            installed_init,
            init_aliases,
            root: root.into(),
            pin,
            report,
        };
        value.validate(root, &plan.digest(), baseline)?;
        Ok(value)
    }
    pub(crate) fn init_apply(
        &self,
        profile: &mut serde_json::Value,
        volume: &Path,
    ) -> io::Result<()> {
        self.init_aliases.apply(profile, volume)
    }
    pub(crate) fn init_child(&self, volume: &Path) -> io::Result<InitChild> {
        self.init_aliases.child(volume)
    }
    pub(crate) fn init_entry(&self, path: &str, action: &str) -> io::Result<InitEntryReport> {
        self.validate(
            &self.root,
            &self.report.plan_sha256,
            &self.report.baseline_sha256,
        )?;
        self.init_aliases.select(path, action)
    }
    pub(crate) fn report(&self) -> &Report {
        &self.report
    }
    pub(crate) fn classify_effects(
        &self,
        root: &Path,
        inputs: EffectInputs<'_>,
    ) -> io::Result<crate::package_backup::EffectClassificationReport> {
        self.validate(root, inputs.before.plan(), inputs.before.digest())?;
        effect_classification::classify(&self.target_payload, &self.installed_effects, inputs)
    }
    pub(crate) fn validate(&self, root: &Path, plan: &str, baseline: &str) -> io::Result<()> {
        self.target_payload.validate(plan, baseline)?;
        self.installed_effects
            .validate(plan, &self.report.database_sha256)?;
        self.target_init.validate(plan, baseline)?;
        self.installed_init.validate(plan, baseline)?;
        self.init_aliases.validate(plan, baseline)?;
        if self.root != root
            || self.report.owner_pid != std::process::id()
            || self.report.plan_sha256 != plan
            || self.policy.report().plan_sha256 != plan
            || self.report.baseline_sha256 != baseline
        {
            return Err(invalid());
        }
        let named = open_directory(root)?.metadata()?;
        let held = self.pin.metadata()?;
        if (named.dev(), named.ino()) != (held.dev(), held.ino())
            || (held.dev(), held.ino()) != (self.report.root_device, self.report.root_inode)
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub(crate) fn check(
        &self,
        root: &Path,
        plan: &str,
        baseline: &str,
        file: &File,
        package: &str,
        kind: &str,
    ) -> io::Result<VerifiedScriptFile> {
        self.validate(root, plan, baseline)?;
        self.policy.check_script_memfd(file, package, kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::fs::{PermissionsExt, symlink},
        },
    };
    #[test]
    fn long_path_policy_and_pax_metadata_prepare_under_data_limit() {
        const TEST: &str = "package_candidate_script_policy::tests::long_path_policy_and_pax_metadata_prepare_under_data_limit";
        const MODE: &str = "ELYSIUM_TEST_BORROWED_POLICY_DATA";
        const EXTRA: u64 = 80 * 1024 * 1024;
        if std::env::var(MODE).as_deref() != Ok("child") {
            let parent = std::env::var_os("ELYSIUM_POLICY_TEST_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let f = Fixture::under(&parent, "borrowed-policy-data");
            let path = f.root.join("lib/apk/db/installed");
            let mut database = std::fs::read(&path).unwrap();
            let directory = format!("{}{}", ("a".repeat(255) + "/").repeat(14), "b".repeat(255));
            database.extend_from_slice(format!("F:{directory}\n").as_bytes());
            for i in 0..16369 {
                database.extend_from_slice(format!("R:{i:05}{}\n", "x".repeat(250)).as_bytes());
            }
            database.extend_from_slice(b"Z:");
            database.resize(32 * 1024 * 1024 - 1, b'z');
            database.push(b'\n');
            let database_sha256 = hash(&database);
            std::fs::write(path, database).unwrap();
            let mut archive = tar::Builder::new(Vec::new());
            let comment = vec![b'x'; 20 * 1024 * 1024];
            archive
                .append_pax_extensions([("comment", comment.as_slice())])
                .unwrap();
            drop(comment);
            let mut header = tar::Header::new_gnu();
            header.set_size(BODY.len() as u64);
            header.set_mode(0o755);
            archive
                .append_data(
                    &mut header,
                    format!("demo-1-r1.X1{}.pre-deinstall", "01".repeat(20)),
                    BODY,
                )
                .unwrap();
            let mut gzip =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            gzip.write_all(&archive.into_inner().unwrap()).unwrap();
            let compressed = gzip.finish().unwrap();
            let archive_sha256 = hash(&compressed);
            std::fs::write(f.root.join("lib/apk/db/scripts.tar.gz"), compressed).unwrap();
            let accepted = f.capture().unwrap();
            assert_eq!(accepted.report().installed_hooks, 1);
            drop(accepted);
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
                .env(MODE, "child")
                .env("ELYSIUM_TEST_BORROWED_POLICY_ROOT", &f.root)
                .env(
                    "ELYSIUM_TEST_BORROWED_POLICY_DATABASE_SHA",
                    &database_sha256,
                )
                .env("ELYSIUM_TEST_BORROWED_POLICY_ARCHIVE_SHA", &archive_sha256)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "status={} stdout={} stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains("test result: ok. 1 passed; 0 failed;"));
            assert!(text.contains("borrowed_policy_data_proof="));
            print!("{text}");
            return;
        }
        let root = PathBuf::from(std::env::var_os("ELYSIUM_TEST_BORROWED_POLICY_ROOT").unwrap());
        let plan: Plan =
            serde_json::from_slice(&std::fs::read(root.join("plan.json")).unwrap()).unwrap();
        let inputs = Inputs::capture(&root, &plan, vec![]).unwrap();
        let baseline = "b".repeat(64);
        let database_sha256 = std::env::var("ELYSIUM_TEST_BORROWED_POLICY_DATABASE_SHA").unwrap();
        let archive_sha256 = std::env::var("ELYSIUM_TEST_BORROWED_POLICY_ARCHIVE_SHA").unwrap();
        let source = File::open(root.join("lib/apk/db/installed")).unwrap();
        let archive = File::open(root.join("lib/apk/db/scripts.tar.gz")).unwrap();
        let before = stamp(&source.metadata().unwrap());
        let archive_before = stamp(&archive.metadata().unwrap());
        let core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let data: u64 = status
            .lines()
            .find_map(|l| l.strip_prefix("VmData:"))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            * 1024;
        drop(status);
        let mut old_data = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let mut old_as = old_data;
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_DATA, &mut old_data) },
            0
        );
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut old_as) }, 0);
        let maximum = data.checked_add(EXTRA).unwrap().min(old_data.rlim_cur);
        let limit = libc::rlimit {
            rlim_cur: maximum,
            rlim_max: old_data.rlim_max,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_DATA, &limit) }, 0);
        let mut impossible = Vec::<u8>::new();
        assert!(impossible.try_reserve_exact(96 * 1024 * 1024).is_err());
        let handles = std::fs::read_dir("/proc/self/fd").unwrap().count();
        let policy = WorkerPolicy::snapshot(&root, &plan, &baseline, &inputs, vec![]).unwrap();
        policy.validate(&root, &plan.digest(), &baseline).unwrap();
        assert_eq!(policy.report().installed_hooks, 1);
        assert_eq!(policy.report().database_sha256, database_sha256);
        assert_eq!(policy.report().archive_sha256, archive_sha256);
        assert!(!policy.report().can_execute);
        drop(policy);
        assert_eq!(std::fs::read_dir("/proc/self/fd").unwrap().count(), handles);
        assert_eq!(stamp(&source.metadata().unwrap()), before);
        assert_eq!(stamp(&archive.metadata().unwrap()), archive_before);
        assert_eq!(
            stamp(&std::fs::metadata(root.join("lib/apk/db/installed")).unwrap()),
            before
        );
        assert_eq!(
            stamp(&std::fs::metadata(root.join("lib/apk/db/scripts.tar.gz")).unwrap()),
            archive_before
        );
        assert_eq!(
            hash(&std::fs::read(root.join("lib/apk/db/installed")).unwrap()),
            database_sha256
        );
        assert_eq!(
            hash(&std::fs::read(root.join("lib/apk/db/scripts.tar.gz")).unwrap()),
            archive_sha256
        );
        let mut current_as = old_as;
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut current_as) },
            0
        );
        assert_eq!(
            (old_as.rlim_cur, old_as.rlim_max),
            (current_as.rlim_cur, current_as.rlim_max)
        );
        println!(
            "borrowed_policy_data_proof={}",
            serde_json::json!({"status":"PASS","scope":"originalWorkerPolicyBorrowedPathDataLimitOnly","databaseBytes":before.2,"databaseSha256":database_sha256,"archiveSha256":archive_sha256,"longPathFiles":16369,"pathBytes":4095,"paxCommentBytes":20971520,"extraDataBytes":EXTRA,"dataLimit":maximum,"largeAllocationRefused":true,"addressSpaceLimitUnchanged":true,"originalWorkerPolicySnapshot":true,"installedHooks":1,"handlesUnchanged":true,"sourceMetadataAndHashesUnchanged":true,"coreDisabled":true,"fixtureExecuted":false,"physicalMemoryPeakMeasured":false,"canExecute":false,"fullTransactionMemoryBudget":false})
        );
    }

    #[test]
    fn canonical_digest_keeps_original_sorted_keys_and_escaped_bytes() {
        for value in [
            serde_json::json!({"z":"quote\" newline\n 中文","a":[0,true,null,{"y":"\\","b":-7}]}),
            serde_json::json!({"payload":"x".repeat(1024*1024),"first":[]}),
        ] {
            assert_eq!(
                json_hash(&value).unwrap(),
                hash(&serde_json::to_vec(&value).unwrap())
            );
        }
    }
    #[test]
    fn metadata_windows_keep_original_outcomes_under_data_limit() {
        const TEST: &str = "package_candidate_script_policy::tests::metadata_windows_keep_original_outcomes_under_data_limit";
        const MODE: &str = "ELYSIUM_TEST_POLICY_METADATA_CHILD";
        if std::env::var(MODE).as_deref() != Ok("child") {
            let parent = std::env::var_os("ELYSIUM_POLICY_TEST_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            for case in ["dense", "large-report", "gnu"] {
                let f = Fixture::under(&parent, &format!("metadata-window-{case}"));
                let database = format!(
                    "P:demo\nV:1-r1\nA:all\nC:X1{}\n\nP:observer\nV:2-r1\nA:all\nC:X1{}\n",
                    "01".repeat(20),
                    "02".repeat(20)
                );
                std::fs::write(f.root.join("lib/apk/db/installed"), database).unwrap();
                let mut tar = tar::Builder::new(Vec::new());
                if case == "gnu" {
                    let name = "x".repeat(20 * 1024 * 1024);
                    let mut header = tar::Header::new_gnu();
                    header.set_size(BODY.len() as u64);
                    header.set_mode(0o755);
                    tar.append_data(&mut header, name, BODY).unwrap();
                } else {
                    for (name, body) in [
                        (
                            format!("demo-1-r1.X1{}.pre-deinstall", "01".repeat(20)),
                            BODY,
                        ),
                        (
                            format!("observer-2-r1.X1{}.trigger", "02".repeat(20)),
                            b"exit 0\n".as_slice(),
                        ),
                    ] {
                        let mut header = tar::Header::new_gnu();
                        header.set_size(body.len() as u64);
                        header.set_mode(0o755);
                        tar.append_data(&mut header, name, body).unwrap();
                    }
                    let prefix = format!("X1{} ", "02".repeat(20));
                    let triggers = if case == "dense" {
                        prefix + "/a ".repeat(300000).trim_end() + "\n"
                    } else {
                        let mut text = prefix;
                        for i in 0..250 {
                            if i > 0 {
                                text.push(' ');
                            }
                            let mut pattern = format!("/observed/{i:03}/");
                            pattern.push_str(&"x".repeat(4090 - pattern.len()));
                            text.push_str(&pattern);
                        }
                        text.push('\n');
                        text
                    };
                    assert!(triggers.len() <= 1024 * 1024);
                    std::fs::write(f.root.join("lib/apk/db/triggers"), triggers).unwrap();
                }
                let mut gzip =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                gzip.write_all(&tar.into_inner().unwrap()).unwrap();
                std::fs::write(
                    f.root.join("lib/apk/db/scripts.tar.gz"),
                    gzip.finish().unwrap(),
                )
                .unwrap();
                let original = f.capture();
                match case {
                    "dense" => assert_eq!(original.err().unwrap().to_string(), "tooManyTriggers"),
                    "gnu" => {
                        assert_eq!(original.err().unwrap().to_string(), "invalidScriptIdentity")
                    }
                    _ => {
                        let policy = original.unwrap();
                        assert_eq!(policy.report().registered_trigger_hooks, 1);
                    }
                }
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
                    .env(MODE, "child")
                    .env("ELYSIUM_TEST_POLICY_METADATA_CASE", case)
                    .env("ELYSIUM_TEST_POLICY_METADATA_ROOT", &f.root)
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "case={case} status={} stdout={} stderr={}",
                    output.status,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                let text = String::from_utf8(output.stdout).unwrap();
                assert!(text.contains("metadata_window_data_proof="));
                assert!(text.contains("test result: ok. 1 passed; 0 failed;"));
                print!("{text}");
            }
            return;
        }
        let case = std::env::var("ELYSIUM_TEST_POLICY_METADATA_CASE").unwrap();
        let root = PathBuf::from(std::env::var_os("ELYSIUM_TEST_POLICY_METADATA_ROOT").unwrap());
        let plan: Plan =
            serde_json::from_slice(&std::fs::read(root.join("plan.json")).unwrap()).unwrap();
        let inputs = Inputs::capture(&root, &plan, Vec::new()).unwrap();
        let baseline = "b".repeat(64);
        let paths = [
            root.join("lib/apk/db/installed"),
            root.join("lib/apk/db/scripts.tar.gz"),
            root.join("lib/apk/db/triggers"),
        ];
        let before: Vec<_> = paths
            .iter()
            .map(|p| {
                (
                    stamp(&std::fs::metadata(p).unwrap()),
                    hash(&std::fs::read(p).unwrap()),
                )
            })
            .collect();
        let core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
        let mut prior_data = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let mut prior_as = prior_data;
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_DATA, &mut prior_data) },
            0
        );
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut prior_as) },
            0
        );
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let data = status
            .lines()
            .find_map(|l| l.strip_prefix("VmData:"))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            * 1024;
        drop(status);
        let extra = if case == "gnu" {
            40 * 1024 * 1024
        } else {
            4 * 1024 * 1024
        };
        let maximum = (data + extra).min(prior_data.rlim_cur);
        let limit = libc::rlimit {
            rlim_cur: maximum,
            rlim_max: prior_data.rlim_max,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_DATA, &limit) }, 0);
        let mut impossible = Vec::<u8>::new();
        assert!(
            impossible
                .try_reserve_exact(if case == "gnu" {
                    48 * 1024 * 1024
                } else {
                    8 * 1024 * 1024
                })
                .is_err()
        );
        let handles = std::fs::read_dir("/proc/self/fd").unwrap().count();
        let result = WorkerPolicy::snapshot(&root, &plan, &baseline, &inputs, Vec::new());
        let accepted = result.is_ok();
        let error = result.as_ref().err().map(ToString::to_string);
        match case.as_str() {
            "dense" => assert_eq!(error.as_deref(), Some("tooManyTriggers")),
            "gnu" => assert_eq!(error.as_deref(), Some("invalidScriptIdentity")),
            _ => assert!(accepted),
        }
        // Only the original snapshot above is measured under DATA. Restore it
        // before constructing the legacy whole-JSON reference for byte equality.
        assert_eq!(
            unsafe { libc::setrlimit(libc::RLIMIT_DATA, &prior_data) },
            0
        );
        let mut canonical_exact = false;
        if let Ok(policy) = &result {
            policy.validate(&root, &plan.digest(), &baseline).unwrap();
            assert_eq!(policy.report().registered_trigger_hooks, 1);
            assert_eq!(policy.report().installed_hooks, 1);
            assert!(!policy.report().can_execute);
            assert_eq!(
                policy.report().catalog_sha256,
                hash(
                    &serde_json::to_vec(
                        &serde_json::from_str::<serde_json::Value>(
                            package_script_policy::FROZEN_CATALOG
                        )
                        .unwrap()
                    )
                    .unwrap()
                )
            );
            assert_eq!(
                policy.report().policy_sha256,
                hash(
                    &serde_json::to_vec(&serde_json::to_value(policy.policy.report()).unwrap())
                        .unwrap()
                )
            );
            assert_eq!(
                policy.report().init_aliases_sha256,
                hash(
                    &serde_json::to_vec(
                        &serde_json::to_value(policy.init_aliases.report()).unwrap()
                    )
                    .unwrap()
                )
            );
            canonical_exact = true;
        }
        drop(result);
        assert_eq!(std::fs::read_dir("/proc/self/fd").unwrap().count(), handles);
        let after: Vec<_> = paths
            .iter()
            .map(|p| {
                (
                    stamp(&std::fs::metadata(p).unwrap()),
                    hash(&std::fs::read(p).unwrap()),
                )
            })
            .collect();
        assert_eq!(before, after);
        let mut current_as = prior_as;
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut current_as) },
            0
        );
        assert_eq!(
            (prior_as.rlim_cur, prior_as.rlim_max),
            (current_as.rlim_cur, current_as.rlim_max)
        );
        println!(
            "metadata_window_data_proof={}",
            serde_json::json!({"status":"PASS","scope":"originalWorkerPolicyMetadataWindowDataOnly","case":case,"accepted":accepted,"error":error,"extraDataBytes":extra,"dataLimit":maximum,"largeAllocationRefused":true,"originalWorkerPolicySnapshot":true,"canonicalBindingBytesPreserved":canonical_exact,"dataLimitRestoredAfterSnapshot":true,"sourceMetadataAndHashesUnchanged":true,"sourceFiles":before.iter().map(|(s,h)|serde_json::json!({"bytes":s.2,"sha256":h})).collect::<Vec<_>>(),"handlesUnchanged":true,"addressSpaceLimitUnchanged":true,"coreDisabled":true,"fixtureExecuted":false,"physicalPeakMeasured":false,"fullTransactionMemoryBudget":false,"canExecute":false})
        );
    }

    const BODY: &[u8] = b"#!/bin/sh\necho old\n";
    pub(super) struct Fixture {
        pub(super) root: PathBuf,
        plan: Plan,
        inputs: Inputs,
    }
    impl Fixture {
        fn new(label: &str) -> Self {
            Self::under(&std::env::temp_dir(), label)
        }
        pub(super) fn under(parent: &Path, label: &str) -> Self {
            let root = parent.join(format!(
                "elysium-worker-policy-{label}-{}",
                std::process::id()
            ));
            std::fs::create_dir(&root).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::create_dir_all(root.join("lib/apk/db")).unwrap();
            let plan: Plan = serde_json::from_value(serde_json::json!({"action":"remove","package":"demo","beforeFingerprint":"a".repeat(64),"changes":[{"action":"remove","package":"demo","fromVersion":"1-r1","toVersion":null}]})).unwrap();
            std::fs::write(root.join("plan.json"), serde_json::to_vec(&plan).unwrap()).unwrap();
            std::fs::write(
                root.join("lib/apk/db/installed"),
                format!("P:demo\nV:1-r1\nA:all\nC:X1{}\n", "01".repeat(20)),
            )
            .unwrap();
            std::fs::write(root.join("lib/apk/db/triggers"), b"").unwrap();
            let mut tar = tar::Builder::new(vec![]);
            let mut header = tar::Header::new_gnu();
            header.set_size(BODY.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            tar.append_data(
                &mut header,
                format!("demo-1-r1.X1{}.pre-deinstall", "01".repeat(20)),
                BODY,
            )
            .unwrap();
            let mut gzip = flate2::write::GzEncoder::new(vec![], flate2::Compression::default());
            gzip.write_all(&tar.into_inner().unwrap()).unwrap();
            std::fs::write(
                root.join("lib/apk/db/scripts.tar.gz"),
                gzip.finish().unwrap(),
            )
            .unwrap();
            let inputs = Inputs::capture(&root, &plan, vec![]).unwrap();
            Self { root, plan, inputs }
        }
        pub(super) fn capture(&self) -> io::Result<WorkerPolicy> {
            WorkerPolicy::snapshot(
                &self.root,
                &self.plan,
                &"b".repeat(64),
                &self.inputs,
                vec![],
            )
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.root).unwrap();
        }
    }
    #[test]
    fn large_sources_prepare_without_a_whole_compressed_archive_copy() {
        const TEST: &str = "package_candidate_script_policy::tests::large_sources_prepare_without_a_whole_compressed_archive_copy";
        const MODE: &str = "ELYSIUM_TEST_POLICY_SOURCE_MEMORY";
        const DATABASE: usize = 32 * 1024 * 1024;
        const EXTRA: u64 = 38 * 1024 * 1024;
        if std::env::var(MODE).as_deref() != Ok("child") {
            let parent = std::env::var_os("ELYSIUM_POLICY_TEST_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let f = Fixture::under(&parent, "source-memory");
            let path = f.root.join("lib/apk/db/installed");
            let mut database = std::fs::read(&path).unwrap();
            database.extend_from_slice(b"Z:");
            let observer = format!("\n\nP:observer\nV:1-r1\nA:all\nC:X1{}\n", "02".repeat(20));
            database.resize(DATABASE - observer.len(), b'a');
            database.extend_from_slice(observer.as_bytes());
            std::fs::write(&path, &database).unwrap();
            drop(database);
            let path = f.root.join("lib/apk/db/scripts.tar.gz");
            let gzip = flate2::write::GzEncoder::new(
                File::create(&path).unwrap(),
                flate2::Compression::none(),
            );
            let mut archive = tar::Builder::new(gzip);
            let body = vec![b'#'; 1024 * 1024];
            for (package, checksum) in [("demo", "01"), ("observer", "02")] {
                for hook in [
                    "pre-install",
                    "post-install",
                    "pre-upgrade",
                    "post-upgrade",
                    "pre-deinstall",
                    "post-deinstall",
                    "trigger",
                ] {
                    let mut header = tar::Header::new_gnu();
                    header.set_size(body.len() as u64);
                    header.set_mode(0o755);
                    archive
                        .append_data(
                            &mut header,
                            format!("{package}-1-r1.X1{}.{hook}", checksum.repeat(20)),
                            body.as_slice(),
                        )
                        .unwrap();
                }
            }
            archive.into_inner().unwrap().finish().unwrap();
            drop(body);
            let bytes = std::fs::metadata(&path).unwrap().len();
            assert!(bytes > 14 * 1024 * 1024 && bytes <= 16 * 1024 * 1024);
            let original = f.capture().unwrap(); // Prove this input is legal before imposing a limit.
            let expected = serde_json::to_value(original.report()).unwrap();
            assert_eq!(expected["installedHooks"], 7);
            let database_sha = expected["databaseSha256"].as_str().unwrap().to_owned();
            let archive_sha = expected["archiveSha256"].as_str().unwrap().to_owned();
            drop(original);
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
                .env(MODE, "child")
                .env("ELYSIUM_TEST_POLICY_SOURCE_ROOT", &f.root)
                .env("ELYSIUM_TEST_POLICY_DATABASE_SHA", database_sha)
                .env("ELYSIUM_TEST_POLICY_ARCHIVE_SHA", archive_sha)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "status={} stdout={} stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains("test result: ok. 1 passed; 0 failed;"));
            assert!(text.contains("policy_source_memory_proof="));
            print!("{text}");
            return;
        }
        let root = PathBuf::from(std::env::var_os("ELYSIUM_TEST_POLICY_SOURCE_ROOT").unwrap());
        let plan: Plan =
            serde_json::from_slice(&std::fs::read(root.join("plan.json")).unwrap()).unwrap();
        let inputs = Inputs::capture(&root, &plan, vec![]).unwrap();
        let database_sha = std::env::var("ELYSIUM_TEST_POLICY_DATABASE_SHA").unwrap();
        let archive_sha = std::env::var("ELYSIUM_TEST_POLICY_ARCHIVE_SHA").unwrap();
        let archive_bytes = std::fs::metadata(root.join("lib/apk/db/scripts.tar.gz"))
            .unwrap()
            .len();
        let baseline = "b".repeat(64);
        let core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
        let stat = std::fs::read_to_string("/proc/self/statm").unwrap();
        let pages: u64 = stat.split_whitespace().next().unwrap().parse().unwrap();
        let maximum = pages * unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64 + EXTRA;
        drop(stat);
        let limit = libc::rlimit {
            rlim_cur: maximum,
            rlim_max: maximum,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
        let mut impossible = Vec::<u8>::new();
        assert!(
            impossible
                .try_reserve_exact(DATABASE + archive_bytes as usize)
                .is_err()
        );
        let policy = WorkerPolicy::snapshot(&root, &plan, &baseline, &inputs, vec![]).unwrap();
        assert_eq!(policy.report().database_sha256, database_sha);
        assert_eq!(policy.report().archive_sha256, archive_sha);
        assert_eq!(policy.report().installed_hooks, 7);
        assert!(!policy.report().can_execute);
        policy.validate(&root, &plan.digest(), &baseline).unwrap();
        println!(
            "policy_source_memory_proof={}",
            serde_json::json!({"status":"PASS","scope":"originalWorkerPolicySourcesOnly","databaseBytes":DATABASE,"compressedBytes":archive_bytes,"extraAddressSpace":EXTRA,"addressSpaceLimit":maximum,"combinedSourceAllocationRefused":true,"databaseSha256":database_sha,"archiveSha256":archive_sha,"installedHooks":7,"originalWorkerPolicySnapshot":true,"processSurvived":true,"coreDisabled":true,"fullTransactionMemoryBudget":false})
        );
    }
    #[test]
    fn original_policy_database_heap_refusal_returns_without_aborting() {
        const TEST: &str = "package_candidate_script_policy::tests::original_policy_database_heap_refusal_returns_without_aborting";
        const MODE: &str = "ELYSIUM_TEST_POLICY_DATABASE_MEMORY";
        const DATABASE: usize = 32 * 1024 * 1024;
        if std::env::var(MODE).as_deref() != Ok("child") {
            let parent = std::env::var_os("ELYSIUM_POLICY_TEST_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let f = Fixture::under(&parent, "database-refusal");
            let path = f.root.join("lib/apk/db/installed");
            let mut database = std::fs::read(&path).unwrap();
            database.extend_from_slice(b"Z:");
            database.resize(DATABASE - 1, b'a');
            database.push(b'\n');
            let expected = hash(&database);
            std::fs::write(&path, &database).unwrap();
            drop(database);
            let original = f.capture().unwrap();
            assert_eq!(original.report().database_sha256, expected);
            assert_eq!(original.report().installed_hooks, 1);
            drop(original);
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
                .env(MODE, "child")
                .env("ELYSIUM_TEST_POLICY_DATABASE_ROOT", &f.root)
                .env("ELYSIUM_TEST_POLICY_DATABASE_EXPECTED_SHA", &expected)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "status={} stdout={} stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains("test result: ok. 1 passed; 0 failed;"));
            assert!(text.contains("policy_database_heap_refusal_proof="));
            print!("{text}");
            return;
        }
        let root = PathBuf::from(std::env::var_os("ELYSIUM_TEST_POLICY_DATABASE_ROOT").unwrap());
        let plan: Plan =
            serde_json::from_slice(&std::fs::read(root.join("plan.json")).unwrap()).unwrap();
        let inputs = Inputs::capture(&root, &plan, vec![]).unwrap();
        let expected = std::env::var("ELYSIUM_TEST_POLICY_DATABASE_EXPECTED_SHA").unwrap();
        let source = File::open(root.join("lib/apk/db/installed")).unwrap();
        let source_stamp = stamp(&source.metadata().unwrap());
        let baseline = "b".repeat(64);
        let core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
        let stat = std::fs::read_to_string("/proc/self/statm").unwrap();
        let pages: u64 = stat.split_whitespace().next().unwrap().parse().unwrap();
        let maximum = pages * unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64 + 4 * 1024 * 1024;
        drop(stat);
        let limit = libc::rlimit {
            rlim_cur: maximum,
            rlim_max: maximum,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
        let mut impossible = Vec::<u8>::new();
        assert!(impossible.try_reserve_exact(DATABASE).is_err());
        let handles_before = std::fs::read_dir("/proc/self/fd").unwrap().count();
        let result = WorkerPolicy::snapshot(&root, &plan, &baseline, &inputs, vec![]);
        let error = match result {
            Err(e) => e,
            Ok(_) => panic!("Expected allocation refusal"),
        };
        assert_eq!(error.raw_os_error(), Some(libc::ENOMEM));
        let handles_after = std::fs::read_dir("/proc/self/fd").unwrap().count();
        assert_eq!(handles_before, handles_after);
        assert_eq!(stamp(&source.metadata().unwrap()), source_stamp);
        println!(
            "policy_database_heap_refusal_proof={}",
            serde_json::json!({
                "status":"PASS","scope":"originalWorkerPolicyDatabaseAllocationOnly",
                "databaseBytes":DATABASE,"databaseSha256":expected,"extraAddressSpace":4194304u64,
                "addressSpaceLimit":maximum,"wholeDatabaseAllocationRefused":true,"errno":libc::ENOMEM,
                "originalWorkerPolicySnapshot":true,"processSurvived":true,"handlesUnchanged":true,
                "sourceMetadataUnchanged":true,"coreDisabled":true,"canExecute":false,
                "fullTransactionMemoryBudget":false
            })
        );
    }
    #[test]
    fn short_database_records_prepare_without_per_line_heap_arrays() {
        const TEST: &str = "package_candidate_script_policy::tests::short_database_records_prepare_without_per_line_heap_arrays";
        const MODE: &str = "ELYSIUM_TEST_POLICY_RECORD_MEMORY";
        const DATABASE: usize = 1024 * 1024;
        const EXTRA: u64 = 4 * 1024 * 1024;
        const ARRAY: usize = 8 * 1024 * 1024;
        let core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
        if std::env::var(MODE).as_deref() != Ok("child") {
            let parent = std::env::var_os("ELYSIUM_POLICY_TEST_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let f = Fixture::under(&parent, "record-memory");
            let path = f.root.join("lib/apk/db/installed");
            let mut database = std::fs::read(&path).unwrap();
            while database.len() + 6 <= DATABASE {
                database.extend_from_slice(b"Z:\n");
            }
            database.extend_from_slice(b"Z:");
            database.resize(DATABASE - 1, b'a');
            database.push(b'\n');
            let lines = std::str::from_utf8(&database).unwrap().lines().count();
            assert!(lines > 300_000);
            let expected = hash(&database);
            std::fs::write(&path, &database).unwrap();
            drop(database);
            let original = f.capture().unwrap(); // Actual policy accepts the input before the limit.
            assert_eq!(original.report().database_sha256, expected);
            assert_eq!(original.report().installed_hooks, 1);
            let archive_sha = original.report().archive_sha256.clone();
            drop(original);
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
                .env(MODE, "child")
                .env("ELYSIUM_TEST_POLICY_RECORD_ROOT", &f.root)
                .env("ELYSIUM_TEST_POLICY_RECORD_SHA", &expected)
                .env("ELYSIUM_TEST_POLICY_RECORD_ARCHIVE_SHA", &archive_sha)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "status={} stdout={} stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains("test result: ok. 1 passed; 0 failed;"));
            assert!(text.contains("policy_record_memory_proof="));
            print!("{text}");
            return;
        }
        let root = PathBuf::from(std::env::var_os("ELYSIUM_TEST_POLICY_RECORD_ROOT").unwrap());
        let plan: Plan =
            serde_json::from_slice(&std::fs::read(root.join("plan.json")).unwrap()).unwrap();
        let inputs = Inputs::capture(&root, &plan, vec![]).unwrap();
        let expected = std::env::var("ELYSIUM_TEST_POLICY_RECORD_SHA").unwrap();
        let archive_sha = std::env::var("ELYSIUM_TEST_POLICY_RECORD_ARCHIVE_SHA").unwrap();
        let source = File::open(root.join("lib/apk/db/installed")).unwrap();
        let before = stamp(&source.metadata().unwrap());
        assert_eq!(source.metadata().unwrap().len(), DATABASE as u64);
        let baseline = "b".repeat(64);
        let stat = std::fs::read_to_string("/proc/self/statm").unwrap();
        let pages: u64 = stat.split_whitespace().next().unwrap().parse().unwrap();
        let maximum = pages * unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64 + EXTRA;
        drop(stat);
        let limit = libc::rlimit {
            rlim_cur: maximum,
            rlim_max: maximum,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
        let mut possible = Vec::<u8>::new();
        possible.try_reserve_exact(DATABASE).unwrap();
        drop(possible);
        let mut impossible = Vec::<u8>::new();
        assert!(impossible.try_reserve_exact(ARRAY).is_err());
        let handles = std::fs::read_dir("/proc/self/fd").unwrap().count();
        let policy = WorkerPolicy::snapshot(&root, &plan, &baseline, &inputs, vec![]).unwrap();
        assert_eq!(policy.report().database_sha256, expected);
        assert_eq!(policy.report().archive_sha256, archive_sha);
        assert_eq!(policy.report().installed_hooks, 1);
        assert!(!policy.report().can_execute);
        policy.validate(&root, &plan.digest(), &baseline).unwrap();
        drop(policy);
        assert_eq!(std::fs::read_dir("/proc/self/fd").unwrap().count(), handles);
        assert_eq!(stamp(&source.metadata().unwrap()), before);
        assert_eq!(
            stamp(&std::fs::metadata(root.join("lib/apk/db/installed")).unwrap()),
            before
        );
        println!(
            "policy_record_memory_proof={}",
            serde_json::json!({
                "status":"PASS", "scope":"originalWorkerPolicyRecordMetadataOnly",
                "databaseBytes":DATABASE,"databaseSha256":expected,"archiveSha256":archive_sha,
                "extraAddressSpace":EXTRA,"addressSpaceLimit":maximum,"refusedArrayBytes":ARRAY,
                "databaseAllocationPossible":true,"referenceArrayAllocationRefused":true,
                "originalWorkerPolicySnapshot":true,"installedHooks":1,"processSurvived":true,
                "handlesUnchanged":true,"sourceMetadataUnchanged":true,"coreDisabled":true,
                "canExecute":false,"fullTransactionMemoryBudget":false
            })
        );
    }
    #[test]
    fn inventory_metadata_is_validated_without_retaining_unused_lists() {
        const TEST: &str = "package_candidate_script_policy::tests::inventory_metadata_is_validated_without_retaining_unused_lists";
        const MODE: &str = "ELYSIUM_TEST_INVENTORY_PROJECTION";
        const DATABASE: usize = 1024 * 1024;
        const PACKAGES: usize = 257;
        const RELATIONS: usize = 512;
        const EXTRA: u64 = 4 * 1024 * 1024;
        let core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
        if std::env::var(MODE).as_deref() != Ok("child") {
            let parent = std::env::var_os("ELYSIUM_POLICY_TEST_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let f = Fixture::under(&parent, "inventory-projection");
            let path = f.root.join("lib/apk/db/installed");
            let mut database = std::fs::read(&path).unwrap();
            let declarations = (0..RELATIONS)
                .map(|i| format!("lib{i:03}"))
                .collect::<Vec<_>>()
                .join(" ");
            for i in (0..PACKAGES - 1).rev() {
                database.extend_from_slice(
                    format!(
                        "\nP:observer-{i:04}\nV:1-r1\nA:all\nC:X1{:040x}\nD:{declarations}\n",
                        i + 1
                    )
                    .as_bytes(),
                );
            }
            assert!(database.len() < DATABASE - 3);
            database.extend_from_slice(b"Z:");
            database.resize(DATABASE - 1, b'a');
            database.push(b'\n');
            let expected = hash(&database);
            std::fs::write(&path, &database).unwrap();
            drop(database);
            drop(declarations);
            let original = f.capture().unwrap();
            assert_eq!(original.report().database_sha256, expected);
            assert_eq!(original.report().installed_hooks, 1);
            drop(original);
            println!(
                "inventory_projection_parent_accepted={}",
                serde_json::json!({
                    "databaseSha256":expected,"databaseBytes":DATABASE,"packages":PACKAGES,
                    "relationsPerObserver":RELATIONS,"installedHooks":1,"canExecute":false
                })
            );
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
                .env(MODE, "child")
                .env("ELYSIUM_TEST_INVENTORY_PROJECTION_ROOT", &f.root)
                .env("ELYSIUM_TEST_INVENTORY_PROJECTION_SHA", &expected)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "status={} stdout={} stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains("test result: ok. 1 passed; 0 failed;"));
            assert!(text.contains("inventory_projection_memory_proof="));
            print!("{text}");
            return;
        }
        let root =
            PathBuf::from(std::env::var_os("ELYSIUM_TEST_INVENTORY_PROJECTION_ROOT").unwrap());
        let plan: Plan =
            serde_json::from_slice(&std::fs::read(root.join("plan.json")).unwrap()).unwrap();
        let inputs = Inputs::capture(&root, &plan, vec![]).unwrap();
        let expected = std::env::var("ELYSIUM_TEST_INVENTORY_PROJECTION_SHA").unwrap();
        let source = File::open(root.join("lib/apk/db/installed")).unwrap();
        let before = stamp(&source.metadata().unwrap());
        assert_eq!(source.metadata().unwrap().len(), DATABASE as u64);
        let baseline = "b".repeat(64);
        let stat = std::fs::read_to_string("/proc/self/statm").unwrap();
        let pages: u64 = stat.split_whitespace().next().unwrap().parse().unwrap();
        let maximum = pages * unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64 + EXTRA;
        drop(stat);
        let limit = libc::rlimit {
            rlim_cur: maximum,
            rlim_max: maximum,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
        let mut possible = Vec::<u8>::new();
        possible.try_reserve_exact(DATABASE).unwrap();
        drop(possible);
        let mut impossible = Vec::<u8>::new();
        assert!(impossible.try_reserve_exact(8 * 1024 * 1024).is_err());
        let handles = std::fs::read_dir("/proc/self/fd").unwrap().count();
        let policy = WorkerPolicy::snapshot(&root, &plan, &baseline, &inputs, vec![]).unwrap();
        assert_eq!(policy.report().database_sha256, expected);
        assert_eq!(policy.report().installed_hooks, 1);
        assert!(!policy.report().can_execute);
        policy.validate(&root, &plan.digest(), &baseline).unwrap();
        drop(policy);
        assert_eq!(std::fs::read_dir("/proc/self/fd").unwrap().count(), handles);
        assert_eq!(stamp(&source.metadata().unwrap()), before);
        assert_eq!(
            stamp(&std::fs::metadata(root.join("lib/apk/db/installed")).unwrap()),
            before
        );
        println!(
            "inventory_projection_memory_proof={}",
            serde_json::json!({
                "status":"PASS","scope":"originalWorkerPolicyValidatedInventoryIdentitiesOnly",
                "databaseBytes":DATABASE,"databaseSha256":expected,"packages":PACKAGES,
                "relationsPerObserver":RELATIONS,"extraAddressSpace":EXTRA,"addressSpaceLimit":maximum,
                "databaseAllocationPossible":true,"eightMiBAllocationRefused":true,
                "originalWorkerPolicySnapshot":true,"installedHooks":1,"processSurvived":true,
                "handlesUnchanged":true,"sourceMetadataUnchanged":true,"coreDisabled":true,
                "metadataValidationRetained":true,"canExecute":false,"fullTransactionMemoryBudget":false
            })
        );
    }

    fn script(body: &[u8]) -> File {
        script_seals(body, 63)
    }
    fn script_seals(body: &[u8], seals: i32) -> File {
        let fd = unsafe {
            libc::memfd_create(
                c"lib/apk/exec/demo-1-r1.pre-deinstall".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING | libc::MFD_EXEC,
            )
        };
        assert!(fd >= 0);
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(body).unwrap();
        assert_eq!(unsafe { libc::fchmod(fd, 0o755) }, 0);
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) }, 0);
        file
    }
    fn script_command(file: &File) -> (std::process::Command, i32) {
        use std::os::unix::process::CommandExt;
        let held = file.try_clone().unwrap();
        let fd = held.as_raw_fd();
        let mut command = std::process::Command::new(format!("/proc/self/fd/{fd}"));
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(held.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        (command, fd)
    }
    #[test]
    fn exec_stop_checks_retained_policy_before_running_approved_script() {
        let f = Fixture::new("exec-allow");
        let policy = f.capture().unwrap();
        let file = script(BODY);
        let (command, fd) = script_command(&file);
        let mut checks = 0;
        let output = crate::package_command::capture_guarded(
            command,
            1024,
            std::time::Duration::from_secs(3),
            false,
            |event| {
                let actual = File::open(format!("/proc/{}/fd/{fd}", event.pid()))?;
                assert_eq!(
                    (actual.metadata()?.dev(), actual.metadata()?.ino()),
                    (file.metadata()?.dev(), file.metadata()?.ino())
                );
                let interpreter = std::fs::metadata("/bin/sh")?;
                assert_eq!(
                    (
                        event.executable().metadata()?.dev(),
                        event.executable().metadata()?.ino()
                    ),
                    (interpreter.dev(), interpreter.ino())
                );
                let proof = policy.check(
                    &f.root,
                    &f.plan.digest(),
                    &"b".repeat(64),
                    &actual,
                    "demo",
                    "pre-deinstall",
                )?;
                assert_eq!(proof.expected.sha256, hash(BODY));
                assert!(!proof.can_execute);
                checks += 1;
                Ok(())
            },
        )
        .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"old\n");
        assert_eq!(checks, 1);
    }
    #[test]
    fn exec_stop_rejects_wrong_body_weak_seals_or_identity_before_side_effects() {
        let f = Fixture::new("exec-deny");
        let policy = f.capture().unwrap();
        let marker = f.root.join("forbidden");
        for mode in ["body", "seals", "identity"] {
            let bad = format!("#!/bin/sh\nprintf bad > '{}'\n", marker.display());
            let file = if mode == "body" {
                script(bad.as_bytes())
            } else if mode == "seals" {
                script_seals(BODY, 15)
            } else {
                script(BODY)
            };
            let (command, fd) = script_command(&file);
            let mut checks = 0;
            let error = crate::package_command::capture_guarded(
                command,
                1024,
                std::time::Duration::from_secs(3),
                false,
                |event| {
                    checks += 1;
                    assert!(!marker.exists());
                    let actual = File::open(format!("/proc/{}/fd/{fd}", event.pid()))?;
                    policy.check(
                        &f.root,
                        &f.plan.digest(),
                        &"b".repeat(64),
                        &actual,
                        if mode == "identity" { "other" } else { "demo" },
                        "pre-deinstall",
                    )?;
                    Ok(())
                },
            )
            .unwrap_err();
            assert!(
                matches!(error.failure, crate::package_command::Failure::Io(_)),
                "{mode}"
            );
            assert_eq!(checks, 1);
            assert!(error.stdout.is_empty() && error.stderr.is_empty());
            assert!(!marker.exists());
        }
    }
    #[test]
    fn retained_policy_checks_original_body_without_learning_mutated_database() {
        let f = Fixture::new("retained");
        let p = f.capture().unwrap();
        let file = script(BODY);
        let check = p
            .check(
                &f.root,
                &f.plan.digest(),
                &"b".repeat(64),
                &file,
                "demo",
                "pre-deinstall",
            )
            .unwrap();
        assert_eq!(check.expected.sha256, hash(BODY));
        assert!(!check.can_execute);
        assert_eq!(
            p.report.policy_sha256,
            hash(&serde_json::to_vec(&serde_json::to_value(p.policy.report()).unwrap()).unwrap())
        );
        assert_eq!(p.report.installed_hooks, 1);
        assert_eq!(p.report.target_hooks, 0);
        assert!(!p.report.synchronous_enforcement);
        std::fs::write(
            f.root.join("lib/apk/db/scripts.tar.gz"),
            b"changed by candidate",
        )
        .unwrap();
        assert!(
            p.check(
                &f.root,
                &f.plan.digest(),
                &"b".repeat(64),
                &file,
                "demo",
                "pre-deinstall"
            )
            .is_ok()
        );
        assert!(
            p.check(
                &f.root,
                &f.plan.digest(),
                &"b".repeat(64),
                &script(b"#!/bin/sh\necho new\n"),
                "demo",
                "pre-deinstall"
            )
            .is_err()
        );
        assert!(f.capture().is_err());
        assert_eq!(
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) },
            63
        );
    }
    #[test]
    fn wrong_owner_plan_baseline_or_root_refuses_before_body_inspection() {
        let f = Fixture::new("binding");
        let mut p = f.capture().unwrap();
        let file = script(BODY);
        assert!(
            p.check(
                &f.root,
                &"c".repeat(64),
                &"b".repeat(64),
                &file,
                "demo",
                "pre-deinstall"
            )
            .is_err()
        );
        assert!(
            p.check(
                &f.root,
                &f.plan.digest(),
                &"c".repeat(64),
                &file,
                "demo",
                "pre-deinstall"
            )
            .is_err()
        );
        assert!(
            p.check(
                &f.root.join("missing"),
                &f.plan.digest(),
                &"b".repeat(64),
                &file,
                "demo",
                "pre-deinstall"
            )
            .is_err()
        );
        p.report.owner_pid = p.report.owner_pid.wrapping_add(1);
        assert!(
            p.check(
                &f.root,
                &f.plan.digest(),
                &"b".repeat(64),
                &file,
                "demo",
                "pre-deinstall"
            )
            .is_err()
        );
    }
    #[test]
    fn replacing_root_at_same_path_refuses_even_with_identical_policy_inputs() {
        let f = Fixture::new("replacement");
        let p = f.capture().unwrap();
        let old = f.root.with_extension("held");
        std::fs::rename(&f.root, &old).unwrap();
        std::fs::create_dir(&f.root).unwrap();
        assert!(
            p.validate(&f.root, &f.plan.digest(), &"b".repeat(64))
                .is_err()
        );
        std::fs::remove_dir(&f.root).unwrap();
        std::fs::rename(old, &f.root).unwrap();
        assert!(
            p.validate(&f.root, &f.plan.digest(), &"b".repeat(64))
                .is_ok()
        );
    }
    #[test]
    fn shadow_layout_symlink_and_hardlinked_database_refuse() {
        let f = Fixture::new("layout");
        let shadow = f.root.join("lib/apk/db/scripts.tar");
        symlink("missing", &shadow).unwrap();
        assert!(f.capture().is_err());
        std::fs::remove_file(shadow).unwrap();
        let database = f.root.join("lib/apk/db/installed");
        let alias = f.root.join("database-alias");
        std::fs::hard_link(&database, &alias).unwrap();
        assert!(f.capture().is_err());
        std::fs::remove_file(&alias).unwrap();
        std::fs::rename(&database, &alias).unwrap();
        symlink(&alias, &database).unwrap();
        assert!(f.capture().is_err());
    }
    #[test]
    fn missing_or_forged_sealed_artifacts_cannot_supply_catalog_expectations() {
        let f = Fixture::new("artifacts");
        let plan: Plan = serde_json::from_value(serde_json::json!({"action":"upgrade","package":"rpcd","beforeFingerprint":"a".repeat(64),"changes":[{"action":"upgrade","package":"rpcd","fromVersion":"2026.06.04~28faf640-r1","toVersion":"2026.07.19~e37ed9d8-r1"}]})).unwrap();
        std::fs::write(f.root.join("plan.json"), serde_json::to_vec(&plan).unwrap()).unwrap();
        let missing = Inputs::capture(&f.root, &plan, vec![]).unwrap();
        assert!(
            WorkerPolicy::snapshot(&f.root, &plan, &"b".repeat(64), &missing, vec![])
                .err()
                .unwrap()
                .to_string()
                .contains("missing from sealed inputs")
        );
        let artifact = crate::package_artifacts::artifacts_for(&plan)
            .unwrap()
            .remove(0);
        std::fs::create_dir(f.root.join("packages")).unwrap();
        std::fs::write(f.root.join("packages").join(&artifact.filename), b"fake").unwrap();
        let forged = Inputs::capture(
            &f.root,
            &plan,
            vec![crate::package_candidate_inputs::Spec {
                destination: format!("/packages/{}", artifact.filename),
                bytes: 4,
                sha256: hash(b"fake"),
            }],
        )
        .unwrap();
        assert!(forged.verify_frozen_artifacts(&plan).is_err());
    }
    #[test]
    fn deep_installed_paths_refuse_before_unbounded_parent_allocation() {
        const TEST: &str = "package_candidate_script_policy::tests::deep_installed_paths_refuse_before_unbounded_parent_allocation";
        const MODE: &str = "ELYSIUM_TEST_INSTALLED_PATH_BUDGET";
        const EXTRA: u64 = 96 * 1024 * 1024;
        let core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
        if std::env::var(MODE).as_deref() != Ok("child") {
            let parent = std::env::var_os("ELYSIUM_POLICY_TEST_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let f = Fixture::under(&parent, "installed-path-budget");
            let path = f.root.join("lib/apk/db/installed");
            let mut database = std::fs::read(&path).unwrap();
            for i in 0..96 {
                let directory = format!("d{i:03}/{}z", "a/".repeat(2040));
                assert_eq!(directory.len(), 4086);
                database.extend_from_slice(format!("F:{directory}\nR:f\n").as_bytes());
            }
            let expected = hash(&database);
            let bytes = database.len();
            std::fs::write(&path, &database).unwrap();
            drop(database);
            let error = f
                .capture()
                .err()
                .expect("oversized installed scope must refuse");
            assert_eq!(error.to_string(), "tooManyInstalledPaths");
            drop(error);
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
                .env(MODE, "child")
                .env("ELYSIUM_TEST_PATH_BUDGET_ROOT", &f.root)
                .env("ELYSIUM_TEST_PATH_BUDGET_SHA", &expected)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "status={} stdout={} stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains("test result: ok. 1 passed; 0 failed;"));
            assert!(text.contains("installed_path_budget_proof="));
            assert_eq!(bytes, 392993);
            print!("{text}");
            return;
        }
        let root = PathBuf::from(std::env::var_os("ELYSIUM_TEST_PATH_BUDGET_ROOT").unwrap());
        let plan: Plan =
            serde_json::from_slice(&std::fs::read(root.join("plan.json")).unwrap()).unwrap();
        let inputs = Inputs::capture(&root, &plan, vec![]).unwrap();
        let expected = std::env::var("ELYSIUM_TEST_PATH_BUDGET_SHA").unwrap();
        let source = File::open(root.join("lib/apk/db/installed")).unwrap();
        let before = stamp(&source.metadata().unwrap());
        assert_eq!(source.metadata().unwrap().len(), 392993);
        let baseline = "b".repeat(64);
        let stat = std::fs::read_to_string("/proc/self/statm").unwrap();
        let pages: u64 = stat.split_whitespace().next().unwrap().parse().unwrap();
        let maximum = pages * unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64 + EXTRA;
        drop(stat);
        let limit = libc::rlimit {
            rlim_cur: maximum,
            rlim_max: maximum,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
        let mut impossible = Vec::<u8>::new();
        assert!(impossible.try_reserve_exact(128 * 1024 * 1024).is_err());
        let handles = std::fs::read_dir("/proc/self/fd").unwrap().count();
        let error = WorkerPolicy::snapshot(&root, &plan, &baseline, &inputs, vec![])
            .err()
            .expect("oversized installed scope must refuse");
        assert_eq!(error.to_string(), "tooManyInstalledPaths");
        drop(error);
        assert_eq!(std::fs::read_dir("/proc/self/fd").unwrap().count(), handles);
        assert_eq!(stamp(&source.metadata().unwrap()), before);
        assert_eq!(
            stamp(&std::fs::metadata(root.join("lib/apk/db/installed")).unwrap()),
            before
        );
        let database = std::fs::read(root.join("lib/apk/db/installed")).unwrap();
        assert_eq!(hash(&database), expected);
        println!(
            "installed_path_budget_proof={}",
            serde_json::json!({
                "status":"PASS", "scope":"originalWorkerPolicyInstalledPathCountRefusalOnly",
                "databaseBytes":database.len(), "databaseSha256":expected, "directoriesInSource":96,
                "extraAddressSpace":EXTRA, "addressSpaceLimit":maximum,
                "oneTwentyEightMiBAllocationRefused":true, "error":"tooManyInstalledPaths",
                "originalWorkerPolicySnapshot":true, "processSurvived":true,
                "handlesUnchanged":true, "sourceMetadataUnchanged":true, "sourceBytesUnchanged":true,
                "coreDisabled":true, "canExecute":false, "fullTransactionMemoryBudget":false
            })
        );
    }
    #[test]
    fn long_installed_paths_prepare_without_spare_capacity_or_merge_copies() {
        const TEST: &str = "package_candidate_script_policy::tests::long_installed_paths_prepare_without_spare_capacity_or_merge_copies";
        const MODE: &str = "ELYSIUM_TEST_PATH_CONSTRUCTION";
        const FILES: usize = 16369;
        const DATABASE: usize = 4227109;
        const EXTRA: u64 = 96 * 1024 * 1024;
        let core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
        if std::env::var(MODE).as_deref() != Ok("child") {
            let parent = std::env::var_os("ELYSIUM_POLICY_TEST_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let f = Fixture::under(&parent, "path-construction");
            let path = f.root.join("lib/apk/db/installed");
            let mut database = std::fs::read(&path).unwrap();
            let directory = format!("{}{}", ("a".repeat(255) + "/").repeat(14), "b".repeat(255));
            assert_eq!(directory.len(), 3839);
            database.extend_from_slice(format!("F:{directory}\n").as_bytes());
            for i in 0..FILES {
                let name = format!("{i:05}{}", "x".repeat(250));
                assert_eq!(name.len(), 255);
                database.extend_from_slice(format!("R:{name}\n").as_bytes());
            }
            assert_eq!(database.len(), DATABASE);
            let expected = hash(&database);
            std::fs::write(&path, &database).unwrap();
            drop(database);
            drop(directory);
            let original = f.capture().unwrap();
            assert_eq!(original.report().database_sha256, expected);
            assert_eq!(original.report().installed_hooks, 1);
            drop(original);
            println!(
                "path_construction_parent_accepted={}",
                serde_json::json!({
                    "databaseBytes":DATABASE, "databaseSha256":expected, "files":FILES,
                    "directories":15, "pathBytes":4095, "installedHooks":1, "canExecute":false
                })
            );
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
                .env(MODE, "child")
                .env("ELYSIUM_TEST_PATH_CONSTRUCTION_ROOT", &f.root)
                .env("ELYSIUM_TEST_PATH_CONSTRUCTION_SHA", &expected)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "status={} stdout={} stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains("test result: ok. 1 passed; 0 failed;"));
            assert!(text.contains("path_construction_memory_proof="));
            print!("{text}");
            return;
        }
        let root = PathBuf::from(std::env::var_os("ELYSIUM_TEST_PATH_CONSTRUCTION_ROOT").unwrap());
        let plan: Plan =
            serde_json::from_slice(&std::fs::read(root.join("plan.json")).unwrap()).unwrap();
        let inputs = Inputs::capture(&root, &plan, vec![]).unwrap();
        let expected = std::env::var("ELYSIUM_TEST_PATH_CONSTRUCTION_SHA").unwrap();
        let source = File::open(root.join("lib/apk/db/installed")).unwrap();
        let before = stamp(&source.metadata().unwrap());
        assert_eq!(source.metadata().unwrap().len(), DATABASE as u64);
        let baseline = "b".repeat(64);
        let stat = std::fs::read_to_string("/proc/self/statm").unwrap();
        let pages: u64 = stat.split_whitespace().next().unwrap().parse().unwrap();
        let maximum = pages * unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64 + EXTRA;
        drop(stat);
        let limit = libc::rlimit {
            rlim_cur: maximum,
            rlim_max: maximum,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
        let mut impossible = Vec::<u8>::new();
        assert!(impossible.try_reserve_exact(128 * 1024 * 1024).is_err());
        let handles = std::fs::read_dir("/proc/self/fd").unwrap().count();
        let policy = WorkerPolicy::snapshot(&root, &plan, &baseline, &inputs, vec![]).unwrap();
        assert_eq!(policy.report().database_sha256, expected);
        assert_eq!(policy.report().installed_hooks, 1);
        assert!(!policy.report().can_execute);
        policy.validate(&root, &plan.digest(), &baseline).unwrap();
        drop(policy);
        assert_eq!(std::fs::read_dir("/proc/self/fd").unwrap().count(), handles);
        assert_eq!(stamp(&source.metadata().unwrap()), before);
        assert_eq!(
            stamp(&std::fs::metadata(root.join("lib/apk/db/installed")).unwrap()),
            before
        );
        let database = std::fs::read(root.join("lib/apk/db/installed")).unwrap();
        assert_eq!(hash(&database), expected);
        println!(
            "path_construction_memory_proof={}",
            serde_json::json!({
                "status":"PASS", "scope":"originalWorkerPolicyOwnedPathConstructionOnly",
                "databaseBytes":DATABASE, "databaseSha256":expected, "files":FILES, "directories":15,
                "pathBytes":4095, "extraAddressSpace":EXTRA, "addressSpaceLimit":maximum,
                "oneTwentyEightMiBAllocationRefused":true, "originalWorkerPolicySnapshot":true,
                "installedHooks":1, "processSurvived":true, "handlesUnchanged":true,
                "sourceMetadataUnchanged":true, "sourceBytesUnchanged":true,
                "coreDisabled":true, "canExecute":false, "fullTransactionMemoryBudget":false
            })
        );
    }
}
