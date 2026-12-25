//! Original path limits and the local request cost of expanding owned targets.
use super::*;
use std::{os::unix::process::ExitStatusExt, time::Instant};

fn original(targets: BTreeSet<String>) -> Result<BTreeSet<String>> {
    if targets.len() > 16384 {
        return Err("backupTooLarge");
    }
    let mut budget = PathBudget::default();
    for target in &targets {
        if !valid(target) {
            return Err("unsafeBackupPath");
        }
        budget.charge(target)?;
    }
    let mut all = targets.clone();
    for target in targets {
        let mut part = target.as_str();
        while let Some((parent, _)) = part.rsplit_once('/') {
            if !all.contains(parent) {
                if all.len() >= 16384 {
                    return Err("backupTooLarge");
                }
                budget.charge(parent)?;
                all.insert(parent.into());
            }
            part = parent;
        }
    }
    Ok(all)
}
fn large() -> BTreeSet<String> {
    let prefix = vec!["a".repeat(255); 12].join("/");
    (0..2048).map(|n| format!("{prefix}/f{n:06}")).collect()
}
fn digest_paths(paths: &BTreeSet<String>) -> String {
    let mut h = Sha256::new();
    h.update(b"ownedBackupPathExpansion-v1\0");
    for path in paths {
        h.update((path.len() as u64).to_le_bytes());
        h.update(path.as_bytes());
    }
    format!("{:x}", h.finalize())
}
fn pointers<'a>(paths: impl Iterator<Item = &'a String>) -> String {
    let mut h = Sha256::new();
    for path in paths {
        h.update((path.as_ptr() as usize).to_le_bytes());
        h.update(path.len().to_le_bytes());
    }
    format!("{:x}", h.finalize())
}

#[test]
fn owned_parent_expansion_preserves_limits_and_fits_without_a_full_path_copy() {
    const TEST: &str = "package_backup::path_expansion_tests::owned_parent_expansion_preserves_limits_and_fits_without_a_full_path_copy";
    const ENV: &str = "ELYSIUM_TEST_OWNED_PATH_EXPANSION";
    let mode = std::env::var(ENV).unwrap_or_default();
    if !matches!(mode.as_str(), "original" | "owned") {
        let mut cases = vec![BTreeSet::new()];
        for n in 0..128 {
            let mut paths = BTreeSet::new();
            for i in 0..n {
                paths.insert(format!("p{}/d{}/f{i}", i % 11, i % 7));
                if i % 3 == 0 {
                    paths.insert(format!("p{}", i % 11));
                }
                if i % 5 == 0 {
                    paths.insert(format!("p{}/d{}", i % 11, i % 7));
                }
            }
            paths.extend(["a-b/child", "a/child", "a", "中/文/é"].map(str::to_owned));
            cases.push(paths);
        }
        for path in ["", "/a", "a//b", "a/../b", "a\\b", "a/\n", "a/."] {
            cases.push([path.to_owned()].into());
        }
        cases.push((0..16384).map(|n| format!("f{n:05}")).collect());
        cases.push((0..16384).map(|n| format!("parent/f{n:05}")).collect());
        cases.push((0..16385).map(|n| format!("f{n:05}")).collect());
        let prefix = vec!["b".repeat(255); 12].join("/");
        cases.push((0..3000).map(|n| format!("{prefix}/f{n:06}")).collect());
        let equivalent_cases = cases.len();
        for paths in cases {
            let expected = original(paths.clone());
            assert_eq!(expanded_targets(paths.clone()), expected);
            let borrowed = expanded_targets_borrowed(&paths)
                .map(|all| all.into_iter().map(str::to_owned).collect::<BTreeSet<_>>());
            assert_eq!(borrowed, expected);
        }
        let reference = original(large()).unwrap();
        assert_eq!(reference.len(), 2060);
        let expected_digest = digest_paths(&reference);
        drop(reference);
        let run = |mode| {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
                .env(ENV, mode)
                .output()
                .unwrap()
        };
        let legacy = run("original");
        assert_eq!(legacy.status.signal(), Some(libc::SIGABRT));
        let legacy_stdout = String::from_utf8(legacy.stdout).unwrap();
        let legacy_stderr = String::from_utf8(legacy.stderr).unwrap();
        assert!(legacy_stdout.contains("original_expansion_under_limit"));
        assert!(legacy_stderr.len() < 4096 && legacy_stderr.contains("memory allocation of"));
        let owned = run("owned");
        assert!(
            owned.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&owned.stdout),
            String::from_utf8_lossy(&owned.stderr)
        );
        let stdout = String::from_utf8(owned.stdout).unwrap();
        let matches: Vec<_> = stdout
            .lines()
            .filter_map(|l| l.split_once("owned_path_expansion_child=").map(|(_, p)| p))
            .collect();
        assert_eq!(matches.len(), 1);
        let child: serde_json::Value = serde_json::from_str(matches[0]).unwrap();
        assert_eq!(child["expandedPathsSha256"], expected_digest);
        assert_eq!(child["originalPathStringsReused"], true);
        println!(
            "owned_path_expansion_proof={}",
            serde_json::json!({"status":"PASS","scope":"ownedBackupPathExpansionRequestOnly","equivalentCases":equivalent_cases,"paths":2048,"expandedPaths":2060,"rawPathBytes":6305792,"maxManifestBytes":MAX_MANIFEST,"maxPaths":16384,"extraAddressSpace":1048576,"originalCloneAborted":true,"originalCloneAllocationFailureSha256":digest(legacy_stderr.as_bytes()),"ownedExpansionCompleted":true,"originalPathStringsReused":true,"expandedPathsSha256":expected_digest,"coreDisabled":true,"fullTransactionMemoryBudget":false,"physicalMemoryBoundMeasured":false,"canExecute":false,"child":child})
        );
        return;
    }
    let core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
    let paths = large();
    assert_eq!(paths.iter().map(String::len).sum::<usize>(), 6305792);
    let original_pointers = pointers(paths.iter());
    let pages: u64 = std::fs::read_to_string("/proc/self/statm")
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    assert!(page > 0);
    let maximum = pages
        .checked_mul(page as u64)
        .unwrap()
        .checked_add(1048576)
        .unwrap();
    let limit = libc::rlimit {
        rlim_cur: maximum,
        rlim_max: maximum,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
    let started = Instant::now();
    if mode == "original" {
        println!("original_expansion_under_limit");
        let _ = original(paths).unwrap();
        panic!("full clone unexpectedly fitted the original request budget");
    }
    let expanded = expanded_targets(paths).unwrap();
    let elapsed = started.elapsed();
    assert_eq!(expanded.len(), 2060);
    assert_eq!(
        pointers(
            expanded
                .iter()
                .filter(|p| p.rsplit('/').next().unwrap().starts_with('f'))
        ),
        original_pointers
    );
    println!(
        "owned_path_expansion_child={}",
        serde_json::json!({"expandedPathsSha256":digest_paths(&expanded),"originalPathStringsReused":true,"addressSpaceLimit":maximum,"extraAddressSpace":1048576,"elapsedMicros":elapsed.as_micros()})
    );
}
