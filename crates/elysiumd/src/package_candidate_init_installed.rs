//! Installed init body preparation from the original baseline and APK ownership.
//! Not a vendor authenticity assertion, executable publication, or exec authority.
use crate::{package_candidate_inputs::open, package_installed_scope, package_transaction::Plan};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io,
    os::unix::fs::{FileExt, MetadataExt},
    path::Path,
};
const MAX_BODY: usize = 65536;
const MAX_TOTAL: usize = 256 * 1024;
const MAX_FILES: usize = 16;
const MAX_OWNERSHIP_PATHS: usize = 1024;
fn invalid() -> io::Error {
    io::Error::other("installed init body preparation differs")
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryReport {
    pub package: String,
    pub version: String,
    pub path: String,
    pub mode: u32,
    pub installed_checksum: String,
    pub bytes: usize,
    pub sha256: String,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub baseline_sha256: String,
    pub database_sha256: String,
    pub selected_sha256: String,
    pub files: Vec<EntryReport>,
    pub total_bytes: usize,
    pub snapshots_published: bool,
    pub execution_uses_snapshots: bool,
    pub can_execute: bool,
}
struct Owned {
    package: String,
    version: String,
    path: String,
    mode: u32,
    checksum: String,
}
fn checksum(value: &str) -> io::Result<Vec<u8>> {
    let bytes = if let Some(text) = value.strip_prefix("Q1") {
        if text.len() != 28 {
            return Err(invalid());
        }
        let mut decoded = [0u8; 21];
        let length = STANDARD
            .decode_slice(text, &mut decoded)
            .map_err(|_| invalid())?;
        if length != 20 {
            return Err(invalid());
        }
        decoded[..length].to_vec()
    } else if let Some(text) = value.strip_prefix("X1") {
        if text.len() != 40 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        (0..20)
            .map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).map_err(|_| invalid()))
            .collect::<io::Result<Vec<_>>>()?
    } else {
        return Err(invalid());
    };
    if bytes.len() != 20 {
        return Err(invalid());
    }
    Ok(bytes)
}

fn owned(plan: &Plan, database: &str) -> io::Result<Vec<Owned>> {
    if database.len() > 32 * 1024 * 1024 {
        return Err(invalid());
    }
    let scope =
        package_installed_scope::validate_scope(plan, database).map_err(io::Error::other)?;
    let selected: BTreeSet<_> = scope.packages.iter().map(|p| p.name.as_str()).collect();
    let mut all = BTreeMap::new();
    let mut result = Vec::new();
    for record in package_installed_scope::records(database, |line| line.trim().is_empty()) {
        let name = record
            .lines()
            .find_map(|l| l.strip_prefix("P:"))
            .ok_or_else(invalid)?;
        let version = record
            .lines()
            .find_map(|l| l.strip_prefix("V:"))
            .ok_or_else(invalid)?;
        let affected = selected.contains(name);
        let mut flags = record.lines().filter_map(|line| line.strip_prefix("f:"));
        let supported_flags = flags.next() == Some("S") && flags.next().is_none();
        let mut sha256_160 = false;
        let mut directory = "";
        let mut current: Option<usize> = None;
        for line in record.lines() {
            if line == "f:S" {
                sha256_160 = true;
            } else if let Some(parent) = line.strip_prefix("F:") {
                directory = parent;
                current = None;
            } else if let Some(file) = line.strip_prefix("R:") {
                current = None;
                if directory == "etc/init.d"
                    || (directory == "lib/mwan3" && ["common.sh", "mwan3.sh"].contains(&file))
                {
                    if file.is_empty()
                        || file.len() > 64
                        || !file.as_bytes()[0].is_ascii_alphanumeric()
                        || !file
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                    {
                        return Err(invalid());
                    }
                    let path = format!("/{directory}/{file}");
                    if all.insert(path.clone(), name).is_some() || all.len() > MAX_OWNERSHIP_PATHS {
                        return Err(invalid());
                    }
                    if affected {
                        if !supported_flags {
                            return Err(invalid());
                        }
                        current = Some(result.len());
                        result.push(Owned {
                            package: name.into(),
                            version: version.into(),
                            mode: super::init_targets::reviewed_mode(name, version, &path)
                                .ok_or_else(invalid)?,
                            path,
                            checksum: String::new(),
                        });
                        if result.len() > MAX_FILES {
                            return Err(invalid());
                        }
                    }
                } else if affected && directory.starts_with("etc/init.d/") {
                    return Err(invalid());
                }
            } else if let Some(value) = line.strip_prefix("Z:")
                && let Some(i) = current
            {
                if !sha256_160 || !result[i].checksum.is_empty() {
                    return Err(invalid());
                }
                checksum(value)?;
                result[i].checksum = value.into();
            }
        }
    }
    if result.iter().any(|e| e.checksum.is_empty()) {
        return Err(invalid());
    }
    let expected = scope
        .init_paths()
        .into_iter()
        .map(|p| format!("/{p}"))
        .collect::<BTreeSet<_>>();
    if expected != result.iter().map(|e| e.path.clone()).collect() {
        return Err(invalid());
    }
    Ok(result)
}
pub(crate) struct Bodies {
    owner: u32,
    entries: Vec<File>,
    report: Report,
}
impl Bodies {
    // Called only inside the original WorkerPolicy/native baseline bracket.
    // The original supported installed layout and policy checks precede this.
    pub(crate) fn capture(
        root: &Path,
        plan: &Plan,
        baseline: &str,
        database: &str,
    ) -> io::Result<Self> {
        if root == Path::new("/")
            || !root.is_absolute()
            || !crate::package_transaction::fingerprint(baseline)
        {
            return Err(invalid());
        }
        let mut files = Vec::new();
        let mut entries = Vec::new();
        let mut total = 0;
        for entry in owned(plan, database)? {
            let file = open(root, &entry.path)?;
            let before = file.metadata()?;
            if !before.is_file()
                || before.nlink() != 1
                || before.uid() != unsafe { libc::geteuid() }
                || before.gid() != unsafe { libc::getegid() }
                || before.mode() & 0o7777 != entry.mode
                || before.len() == 0
                || before.len() > MAX_BODY as u64
            {
                return Err(invalid());
            }
            total += before.len() as usize;
            if total > MAX_TOTAL {
                return Err(invalid());
            }
            let mut body = vec![0; before.len() as usize];
            file.read_exact_at(&mut body, 0)?;
            if super::stamp(&before) != super::stamp(&file.metadata()?)
                || super::stamp(&before) != super::stamp(&open(root, &entry.path)?.metadata()?)
                || !body.starts_with(super::init_targets::header(entry.mode))
                || body.contains(&0)
                || std::str::from_utf8(&body).is_err()
                || Sha256::digest(&body)[..20] != checksum(&entry.checksum)?
            {
                return Err(invalid());
            }
            entries.push(super::init_targets::seal_body(&body)?);
            files.push(EntryReport {
                package: entry.package,
                version: entry.version,
                path: entry.path,
                mode: entry.mode,
                installed_checksum: entry.checksum,
                bytes: body.len(),
                sha256: digest(&body),
            });
        }
        let report = Report {
            scope: "sealedBaselineOwnedInstalledInitAndFixedLibrariesPreparationOnly",
            plan_sha256: plan.digest(),
            baseline_sha256: baseline.into(),
            database_sha256: digest(database.as_bytes()),
            selected_sha256: digest(&serde_json::to_vec(&serde_json::to_value(&files)?)?),
            files,
            total_bytes: total,
            snapshots_published: false,
            execution_uses_snapshots: false,
            can_execute: false,
        };
        let value = Self {
            owner: std::process::id(),
            entries,
            report,
        };
        value.validate(&plan.digest(), baseline)?;
        Ok(value)
    }
    pub(super) fn items(&self) -> impl Iterator<Item = (&File, &EntryReport)> {
        self.entries.iter().zip(&self.report.files)
    }
    pub(crate) fn report(&self) -> &Report {
        &self.report
    }
    pub(crate) fn validate(&self, plan: &str, baseline: &str) -> io::Result<()> {
        if self.owner != std::process::id()
            || self.report.plan_sha256 != plan
            || self.report.baseline_sha256 != baseline
            || self.entries.len() != self.report.files.len()
            || self.report.snapshots_published
            || self.report.execution_uses_snapshots
            || self.report.can_execute
        {
            return Err(invalid());
        }
        for (file, expected) in self.entries.iter().zip(&self.report.files) {
            super::init_targets::validate_sealed(file, expected.bytes)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write,
        os::unix::fs::{PermissionsExt, symlink},
        path::PathBuf,
    };
    const BODY: &[u8] = b"#!/bin/sh /etc/rc.common\n\nSTART=19\n";
    struct Fixture {
        root: PathBuf,
        plan: Plan,
        database: String,
    }
    impl Fixture {
        fn new(label: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "elysium-installed-init-{label}-{}",
                std::process::id()
            ));
            std::fs::create_dir(&root).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::create_dir_all(root.join("etc/init.d")).unwrap();
            let path = root.join("etc/init.d/demo");
            let mut file = File::options()
                .write(true)
                .create_new(true)
                .open(&path)
                .unwrap();
            file.write_all(BODY).unwrap();
            file.set_permissions(std::fs::Permissions::from_mode(0o755))
                .unwrap();
            let plan=serde_json::from_value(serde_json::json!({"action":"remove","package":"demo","beforeFingerprint":"a".repeat(64),"changes":[{"action":"remove","package":"demo","fromVersion":"1-r1","toVersion":null}]})).unwrap();
            let checksum = STANDARD.encode(&Sha256::digest(BODY)[..20]);
            let database = format!(
                "P:demo\nV:1-r1\nA:all\nC:X1{}\nf:S\nF:etc/init.d\nR:demo\nZ:Q1{checksum}\n",
                "01".repeat(20)
            );
            Self {
                root,
                plan,
                database,
            }
        }
        fn capture(&self) -> io::Result<Bodies> {
            Bodies::capture(&self.root, &self.plan, &"b".repeat(64), &self.database)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.root).unwrap();
        }
    }
    #[test]
    fn installed_init_ownership_requires_exact_version_digest_and_unique_flat_path() {
        let f = Fixture::new("ownership");
        assert_eq!(owned(&f.plan, &f.database).unwrap().len(), 1);
        for case in 0..12 {
            let mut db = f.database.clone();
            match case {
                0 => db = db.replace("V:1-r1", "V:2-r1"),
                1 => db = db.replace("f:S\n", ""),
                2 => db = db.replace("f:S", "f:Ss"),
                3 => db = db.replace("Z:Q1", "Z:Q2"),
                4 => {
                    db = db
                        .lines()
                        .filter(|l| !l.starts_with("Z:"))
                        .collect::<Vec<_>>()
                        .join("\n")
                }
                5 => {
                    let z = db
                        .lines()
                        .find(|l| l.starts_with("Z:"))
                        .unwrap()
                        .to_string();
                    db += &(z + "\n");
                }
                6 => {
                    db += &format!(
                        "\nP:other\nV:2-r1\nA:all\nC:X1{}\nf:S\nF:etc/init.d\nR:demo\n",
                        "02".repeat(20)
                    )
                }
                7 => db = db.replace("R:demo", "R:../demo"),
                8 => db = db.replace("F:etc/init.d", "F:etc/init.d/nested"),
                9 => db = db.replace("R:demo", "R:.hidden"),
                10 => {
                    db += &format!(
                        "\nP:other\nV:2-r1\nA:all\nC:X1{}\nf:S\nF:etc/init.d\n",
                        "02".repeat(20)
                    );
                    for i in 0..MAX_OWNERSHIP_PATHS {
                        db += &format!("R:other{i}\n");
                    }
                }
                _ => {
                    db = db.replace("f:S\n", "");
                    db += "f:S\n";
                }
            }
            assert!(owned(&f.plan, &db).is_err(), "case {case}");
        }
        let q = f
            .database
            .lines()
            .find_map(|l| l.strip_prefix("Z:"))
            .unwrap();
        assert_eq!(checksum(q).unwrap(), Sha256::digest(BODY)[..20]);
        assert_eq!(
            checksum(&format!("X1{}", &digest(BODY)[..40])).unwrap(),
            Sha256::digest(BODY)[..20]
        );
    }
    #[test]
    fn installed_init_capture_rejects_changed_bytes_links_and_unsafe_metadata() {
        for case in 0..11 {
            let mut f = Fixture::new(&format!("refuse-{case}"));
            let path = f.root.join("etc/init.d/demo");
            match case {
                0 => std::fs::write(&path, b"#!/bin/sh /etc/rc.common\nprintf changed\n").unwrap(),
                1 => {
                    std::fs::remove_file(&path).unwrap();
                    symlink("/etc/passwd", &path).unwrap();
                }
                2 => std::fs::hard_link(&path, f.root.join("other-link")).unwrap(),
                3 => {
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o777)).unwrap()
                }
                4 => std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o4755))
                    .unwrap(),
                5 => std::fs::write(&path, vec![b'x'; MAX_BODY + 1]).unwrap(),
                6 => std::fs::remove_file(&path).unwrap(),
                7 => {
                    std::fs::rename(f.root.join("etc/init.d"), f.root.join("etc/actual")).unwrap();
                    symlink("actual", f.root.join("etc/init.d")).unwrap();
                }
                _ => {
                    let body = match case {
                        8 => b"#!/bin/sh /etc/rc.common\n\0".as_slice(),
                        9 => b"#!/bin/sh /etc/rc.common\n\xff".as_slice(),
                        _ => b"#!/bin/sh\nprintf other\n".as_slice(),
                    };
                    std::fs::write(&path, body).unwrap();
                    let old = f
                        .database
                        .lines()
                        .find(|l| l.starts_with("Z:"))
                        .unwrap()
                        .to_string();
                    f.database = f.database.replace(
                        &old,
                        &format!("Z:Q1{}", STANDARD.encode(&Sha256::digest(body)[..20])),
                    );
                }
            }
            assert!(f.capture().is_err(), "case {case}");
        }
    }
    #[test]
    fn installed_init_seals_survive_source_mutation_and_bind_process_plan_baseline() {
        let f = Fixture::new("sealed");
        let mut bodies = f.capture().unwrap();
        assert_eq!(bodies.report.files[0].package, "demo");
        assert_eq!(bodies.report.files[0].version, "1-r1");
        assert_eq!(bodies.report.database_sha256, digest(f.database.as_bytes()));
        let file = &bodies.entries[0];
        let mut bytes = vec![0; BODY.len()];
        file.read_exact_at(&mut bytes, 0).unwrap();
        assert_eq!(bytes, BODY);
        assert!(file.write_at(b"changed", 0).is_err() && file.set_len(0).is_err());
        std::fs::write(f.root.join("etc/init.d/demo"), b"replaced after seal").unwrap();
        bodies.validate(&f.plan.digest(), &"b".repeat(64)).unwrap();
        file.read_exact_at(&mut bytes, 0).unwrap();
        assert_eq!(bytes, BODY);
        assert!(bodies.validate(&"c".repeat(64), &"b".repeat(64)).is_err());
        assert!(bodies.validate(&f.plan.digest(), &"c".repeat(64)).is_err());
        bodies.owner = bodies.owner.wrapping_add(1);
        assert!(bodies.validate(&f.plan.digest(), &"b".repeat(64)).is_err());
    }
    #[test]
    fn installed_reviewed_libraries_require_owned_checksum_mode_and_fixed_package_version() {
        let mut f = Fixture::new("mwan3-libraries");
        f.plan = serde_json::from_value(serde_json::json!({"action":"remove","package":"mwan3","beforeFingerprint":"a".repeat(64),"changes":[{"action":"remove","package":"mwan3","fromVersion":"2.12.0-r3","toVersion":null}]})).unwrap();
        f.database = format!(
            "P:mwan3\nV:2.12.0-r3\nA:all\nC:X1{}\nf:S\n",
            "01".repeat(20)
        );
        for path in [
            "/etc/init.d/mwan3",
            "/lib/mwan3/mwan3.sh",
            "/lib/mwan3/common.sh",
        ] {
            let body =
                super::super::init_targets::reviewed_body("mwan3", "2.12.0-r3", path).unwrap();
            let file = f.root.join(path.trim_start_matches('/'));
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, &body).unwrap();
            let mode =
                super::super::init_targets::reviewed_mode("mwan3", "2.12.0-r3", path).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            let (parent, name) = path.trim_start_matches('/').rsplit_once('/').unwrap();
            if !f.database.contains(&format!("F:{parent}\n")) {
                f.database += &format!("F:{parent}\n");
            }
            f.database += &format!(
                "R:{name}\nZ:Q1{}\n",
                STANDARD.encode(&Sha256::digest(&body)[..20])
            );
        }
        assert_eq!(f.capture().unwrap().report.files.len(), 3);
        let old = f.database.clone();
        f.database += &format!(
            "\nP:other\nV:1-r1\nA:all\nC:X1{}\nf:S\nF:lib/mwan3\nR:common.sh\n",
            "02".repeat(20)
        );
        assert!(f.capture().is_err());
        f.database = old;
        std::fs::set_permissions(
            f.root.join("lib/mwan3/common.sh"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        assert!(f.capture().is_err());
        f.database = f.database.replace("V:2.12.0-r3", "V:2.12.1-r1");
        assert!(owned(&f.plan, &f.database).is_err());
    }
    #[test]
    fn packages_without_owned_init_files_prepare_nothing_and_do_not_read_target_paths() {
        let mut f = Fixture::new("empty");
        f.database = f
            .database
            .lines()
            .filter(|l| !l.starts_with("F:") && !l.starts_with("R:") && !l.starts_with("Z:"))
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::remove_file(f.root.join("etc/init.d/demo")).unwrap();
        let bodies = f.capture().unwrap();
        assert!(bodies.entries.is_empty() && bodies.report.files.is_empty());
        assert_eq!(bodies.report.total_bytes, 0);
    }
    #[test]
    fn installed_init_checksum_stack_decode_preserves_original_values_and_errors() {
        fn normalized(value: io::Result<Vec<u8>>) -> Result<Vec<u8>, (io::ErrorKind, String)> {
            value.map_err(|e| (e.kind(), e.to_string()))
        }
        fn reference(value: &str) -> io::Result<Vec<u8>> {
            assert!(value.len() <= 512);
            let bytes = if let Some(text) = value.strip_prefix("Q1") {
                STANDARD.decode(text).map_err(|_| invalid())?
            } else if let Some(text) = value.strip_prefix("X1") {
                if text.len() != 40 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(invalid());
                }
                (0..20)
                    .map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).map_err(|_| invalid()))
                    .collect::<io::Result<Vec<_>>>()?
            } else {
                return Err(invalid());
            };
            if bytes.len() != 20 {
                return Err(invalid());
            }
            Ok(bytes)
        }
        let mut seed = 1u64;
        let mut cases = 0usize;
        let mut check = |value: &str| {
            assert_eq!(normalized(checksum(value)), normalized(reference(value)));
            cases += 1;
        };
        for _ in 0..1024 {
            let mut bytes = [0u8; 20];
            for byte in &mut bytes {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                *byte = (seed >> 32) as u8;
            }
            check(&("Q1".to_owned() + &STANDARD.encode(bytes)));
            check(
                &("X1".to_owned() + &bytes.iter().map(|b| format!("{b:02X}")).collect::<String>()),
            );
        }
        for size in 0..=256 {
            check(&("Q1".to_owned() + &STANDARD.encode(vec![7; size])));
        }
        let base = STANDARD.encode([1u8; 20]);
        for index in 0..28 {
            for byte in 0..=127u8 {
                let mut bytes = base.as_bytes().to_vec();
                bytes[index] = byte;
                check(&("Q1".to_owned() + std::str::from_utf8(&bytes).unwrap()));
            }
        }
        for size in 0..=128 {
            for suffix in ["", "=", "==", "===", " ", "\n", "!"] {
                check(&("Q1".to_owned() + &"A".repeat(size) + suffix));
            }
        }
        for value in [
            "",
            "X1",
            "Q1",
            "Q1世界",
            "x1dead",
            "X1世界",
            "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            check(value);
        }
        assert_eq!(cases, 6800);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn installed_init_checksum_rejects_large_encoding_under_data_limit() {
        const TEST: &str = "package_candidate_script_policy::init_installed::tests::installed_init_checksum_rejects_large_encoding_under_data_limit";
        const MODE: &str = "ELYSIUM_TEST_INIT_CHECKSUM_CHILD";
        if std::env::var(MODE).as_deref() != Ok("1") {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
                .env(MODE, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains("test result: ok. 1 passed; 0 failed;"));
            assert_eq!(text.matches("init_checksum_data_proof=").count(), 1);
            print!("{text}");
            return;
        }
        let input = "Q1".to_owned() + &"A".repeat(8 * 1024 * 1024);
        let before = digest(input.as_bytes());
        let handles = std::fs::read_dir("/proc/self/fd").unwrap().count();
        let core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
        let mut old = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let mut old_as = old;
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_DATA, &mut old) }, 0);
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut old_as) }, 0);
        let data = std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|s| s.strip_prefix("VmData:"))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            * 1024;
        let maximum = (data + 4 * 1024 * 1024).min(old.rlim_cur);
        let limit = libc::rlimit {
            rlim_cur: maximum,
            rlim_max: old.rlim_max,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_DATA, &limit) }, 0);
        let mut impossible = Vec::<u8>::new();
        assert!(impossible.try_reserve_exact(8 * 1024 * 1024).is_err());
        let error = checksum(&input).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert_eq!(error.to_string(), "installed init body preparation differs");
        drop(error);
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_DATA, &old) }, 0);
        let mut end_as = old_as;
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut end_as) }, 0);
        assert_eq!(old_as.rlim_cur, end_as.rlim_cur);
        assert_eq!(old_as.rlim_max, end_as.rlim_max);
        assert_eq!(before, digest(input.as_bytes()));
        assert_eq!(handles, std::fs::read_dir("/proc/self/fd").unwrap().count());
        println!(
            "init_checksum_data_proof={}",
            serde_json::json!({"status":"PASS","scope":"installedInitChecksumDataOnly","inputBytes":input.len(),"inputSha256":before,"extraDataBytes":4194304,"dataLimit":maximum,"largeAllocationRefused":true,"originalError":"installed init body preparation differs","sourceHashAndLengthUnchanged":true,"handlesUnchanged":true,"coreDisabled":true,"dataLimitRestored":true,"addressSpaceLimitUnchanged":true,"fixtureExecuted":false,"physicalMemoryMeasured":false,"fullTransactionMemoryBudget":false,"canExecute":false})
        );
    }
}
