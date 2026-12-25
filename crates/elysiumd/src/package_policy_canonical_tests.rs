//! Compare the borrowed stream with the original Value serialization.
use super::*;
use sha2::{Digest, Sha256};
fn report(n: usize) -> Report {
    let values = [
        "",
        "中文é💬",
        "quote\"\\\n\r\t\u{0}",
        "abc/xyz",
        "\u{2028}\u{2029}",
    ];
    let text = |i: usize| values[(n + i) % values.len()].repeat((n + i) % 7 + 1);
    let hook = |i| Hook {
        package: text(i),
        version: text(i + 1),
        origin: "installed\n\"",
        hook: text(i + 2),
        bytes: if n.is_multiple_of(2) { usize::MAX } else { n },
        sha256: text(i + 3),
    };
    let trigger = |i| Trigger {
        package: text(i),
        version: text(i + 2),
        patterns: (0..n % 13).map(text).collect(),
        outside_plan: n.is_multiple_of(2),
    };
    Report {
        plan_sha256: text(0),
        installed: InstalledInventory {
            installed_packages: n,
            archive_entries: usize::MAX,
            unique_hooks: n % 17,
            identical_duplicate_entries: 0,
            affected_hooks: (0..n % 4).map(hook).collect(),
            trigger_candidates: (0..n % 6).map(trigger).collect(),
            trigger_hooks: (0..n % 3).map(hook).collect(),
            database_sha256: text(1),
            archive_sha256: text(2),
            triggers_sha256: text(3),
        },
        target_hooks: (0..n % 5).map(hook).collect(),
        target_triggers: (0..n % 4).map(trigger).collect(),
        commit_hooks: (0..n % 5)
            .map(|i| CommitHook {
                path: text(i),
                mode: if n.is_multiple_of(2) { u32::MAX } else { 0o755 },
                bytes: usize::MAX,
                sha256: text(i + 1),
            })
            .collect(),
        trigger_selection: "candidate\n\"",
        required_recovery: "恢复",
        blockers: if n.is_multiple_of(2) {
            vec!["", "a\n\"", "中文"]
        } else {
            vec![]
        },
        can_execute: n.is_multiple_of(2),
    }
}

#[test]
fn canonical_policy_report_preserves_original_bytes_and_digest() {
    for n in 0..2048 {
        let report = report(n);
        let original = serde_json::to_vec(&serde_json::to_value(&report).unwrap()).unwrap();
        let mut streamed = Vec::new();
        write(&mut streamed, &report).unwrap();
        assert_eq!(streamed, original, "report seed {n}");
        assert_eq!(
            hash(&report).unwrap(),
            format!("{:x}", Sha256::digest(&original))
        );
    }
}
#[test]
fn canonical_policy_serialization_returns_writer_failure() {
    struct Refuse;
    impl io::Write for Refuse {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "canonical-output-refused",
            ))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    assert!(
        write(Refuse, &report(17))
            .unwrap_err()
            .to_string()
            .contains("canonical-output-refused")
    );
}
#[cfg(target_os = "linux")]
#[test]
fn canonical_policy_hash_large_report_under_data_limit() {
    const TEST: &str =
        "package_policy_canonical::tests::canonical_policy_hash_large_report_under_data_limit";
    const MODE: &str = "ELYSIUM_TEST_CANONICAL_POLICY_CHILD";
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
        assert_eq!(text.matches("policy_canonical_data_proof=").count(), 1);
        print!("{text}");
        return;
    }
    let mut report = report(17);
    report.installed.trigger_candidates = (0..8192)
        .map(|i| Trigger {
            package: format!("p{i:05}{}", "x".repeat(250)),
            version: "v".repeat(256),
            patterns: (0..32).map(|j| format!("/{i}/{j}")).collect(),
            outside_plan: true,
        })
        .collect();
    let expected = hash(&report).unwrap();
    assert_eq!(
        expected,
        "28e7bf62af93d7a1ee9f4dc92571db33721b8ab7a47a1e9d02e37cff77f1c9d2"
    );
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
        .find_map(|line| line.strip_prefix("VmData:"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse::<u64>()
        .unwrap()
        * 1024;
    let maximum = (data + 4194304).min(old.rlim_cur);
    let limit = libc::rlimit {
        rlim_cur: maximum,
        rlim_max: old.rlim_max,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_DATA, &limit) }, 0);
    let mut impossible = Vec::<u8>::new();
    assert!(impossible.try_reserve_exact(8 * 1024 * 1024).is_err());
    let actual = hash(&report).unwrap();
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_DATA, &old) }, 0);
    let mut end_as = old_as;
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut end_as) }, 0);
    assert_eq!(
        (old_as.rlim_cur, old_as.rlim_max),
        (end_as.rlim_cur, end_as.rlim_max)
    );
    assert_eq!(expected, actual);
    assert_eq!(expected, hash(&report).unwrap());
    assert_eq!(handles, std::fs::read_dir("/proc/self/fd").unwrap().count());
    println!(
        "policy_canonical_data_proof={}",
        serde_json::json!({
            "status":"PASS","scope":"canonicalPolicyHashOnly","owners":8192,"patterns":262144,
            "canonicalSha256":actual,"extraDataBytes":4194304,"largeAllocationRefused":true,
            "reportDigestUnchanged":true,"handlesUnchanged":true,"coreDisabled":true,
            "dataLimitRestored":true,"addressSpaceLimitUnchanged":true,"fixtureExecuted":false,
            "physicalMemoryMeasured":false,"fullTransactionMemoryBudget":false,"canExecute":false
        })
    );
}
