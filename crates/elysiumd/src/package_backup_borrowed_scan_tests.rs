//! Original full source verification with borrowed intermediate path strings.
use super::*;
use std::{
    fs, io,
    os::unix::{fs::symlink, process::ExitStatusExt},
};

fn legacy(root: &File, entries: &[Entry], memory: SourceMemory) -> Result<()> {
    let paths: BTreeSet<String> = entries.iter().map(|e| e.path.clone()).collect();
    if scan_source(
        root,
        paths.iter().map(String::as_str),
        Retention::Discard,
        memory,
    )?
    .0 != entries
    {
        return Err("backupSourceChanged");
    }
    Ok(())
}
struct DigestWriter(Sha256);
impl io::Write for DigestWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn entries_hash(entries: &[Entry]) -> String {
    let mut writer = DigestWriter(Sha256::new());
    serde_json::to_writer(&mut writer, entries).unwrap();
    format!("{:x}", writer.0.finalize())
}
fn targets() -> BTreeSet<String> {
    let prefix = vec!["a".repeat(255); 12].join("/");
    expanded_targets((0..2048).map(|n| format!("{prefix}/f{n:06}")).collect()).unwrap()
}
fn input_pointers(entries: &[Entry]) -> String {
    let mut h = Sha256::new();
    for entry in entries {
        h.update((entry.path.as_ptr() as usize).to_le_bytes());
        h.update(entry.path.len().to_le_bytes());
    }
    format!("{:x}", h.finalize())
}
#[test]
fn full_source_verification_preserves_order_errors_and_fits_without_cloned_path_text() {
    const TEST: &str = "package_backup::borrowed_scan_tests::full_source_verification_preserves_order_errors_and_fits_without_cloned_path_text";
    const MARKER: &str = "ELYSIUM_TEST_BORROWED_SCAN_PATHS";
    const SOURCE: &str = "ELYSIUM_TEST_BORROWED_SCAN_ROOT";
    let mode = std::env::var(MARKER).unwrap_or_default();
    if !matches!(mode.as_str(), "legacy" | "borrowed") {
        let f = tests::Fixture::new();
        let source = f.0.join("source");
        fs::create_dir(source.join("d")).unwrap();
        fs::write(source.join("d/中文"), b"body").unwrap();
        fs::hard_link(source.join("d/中文"), source.join("hard")).unwrap();
        symlink("d/中文", source.join("link")).unwrap();
        let root = File::open(&source).unwrap();
        let paths: BTreeSet<String> = ["d", "d/中文", "hard", "link", "missing"]
            .map(str::to_owned)
            .into();
        let (entries, discarded) = scan_source(
            &root,
            paths.iter().map(String::as_str),
            Retention::Discard,
            SourceMemory::Recovery,
        )
        .unwrap();
        assert!(discarded.is_empty());
        let original = entries_hash(&entries);
        let mut equivalents = 0;
        for n in 0..64 {
            let mut sample = entries.clone();
            if n % 4 == 1 {
                sample.reverse()
            }
            if n % 4 == 2 {
                sample.rotate_left(n % entries.len())
            }
            if n % 4 == 3 {
                sample.push(sample[0].clone())
            }
            if n % 8 >= 4 {
                sample[0].path = format!("missing{n}")
            }
            for memory in [SourceMemory::Preparation, SourceMemory::Recovery] {
                assert_eq!(
                    verify_scan_source(&root, &sample, memory),
                    legacy(&root, &sample, memory)
                );
                equivalents += 1;
            }
        }
        assert_eq!(entries_hash(&entries), original);
        // A known mismatch must not hide a later source-scan error. Changed
        // hardlink groups still use their freshly observed canonical object.
        let mut mismatched = entries.clone();
        mismatched[0].object = Object::Missing;
        let fifo = CString::new(source.join("z-fifo").as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        mismatched.push(Entry {
            path: "z-fifo".into(),
            object: Object::Missing,
        });
        for memory in [SourceMemory::Preparation, SourceMemory::Recovery] {
            let old = legacy(&root, &mismatched, memory);
            assert_eq!(old, Err("unsupportedBackupObject"));
            assert_eq!(verify_scan_source(&root, &mismatched, memory), old);
        }
        fs::remove_file(source.join("z-fifo")).unwrap();
        fs::write(source.join("d/中文"), b"changed").unwrap();
        assert_eq!(
            legacy(&root, &entries, SourceMemory::Recovery),
            Err("backupSourceChanged")
        );
        assert_eq!(
            verify_scan_source(&root, &entries, SourceMemory::Recovery),
            Err("backupSourceChanged")
        );
        fs::remove_file(source.join("link")).unwrap();
        symlink("missing", source.join("link")).unwrap();
        assert_eq!(
            verify_scan_source(&root, &entries, SourceMemory::Recovery),
            legacy(&root, &entries, SourceMemory::Recovery)
        );
        let deep = source.join(vec!["a".repeat(255); 12].join("/"));
        fs::create_dir_all(&deep).unwrap();
        for n in 0..2048 {
            fs::write(deep.join(format!("f{n:06}")), b"x").unwrap()
        }
        let run = |mode| {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
                .env(MARKER, mode)
                .env(SOURCE, &source)
                .output()
                .unwrap()
        };
        let old = run("legacy");
        assert_eq!(
            old.status.signal(),
            Some(libc::SIGABRT),
            "{}",
            String::from_utf8_lossy(&old.stdout)
        );
        assert!(String::from_utf8_lossy(&old.stdout).contains("legacy_verification_under_limit"));
        let stderr = String::from_utf8(old.stderr).unwrap();
        assert!(stderr.len() < 4096 && stderr.contains("memory allocation of"));
        let new = run("borrowed");
        assert!(
            new.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&new.stdout),
            String::from_utf8_lossy(&new.stderr)
        );
        let stdout = String::from_utf8(new.stdout).unwrap();
        let child: Vec<_> = stdout
            .lines()
            .filter_map(|l| l.split_once("borrowed_scan_child=").map(|(_, s)| s))
            .collect();
        assert_eq!(child.len(), 1);
        let child: serde_json::Value = serde_json::from_str(child[0]).unwrap();
        println!(
            "borrowed_scan_paths_proof={}",
            serde_json::json!({"status":"PASS","scope":"fullSourceVerificationIntermediatePathsOnly","equivalentCases":equivalents,"actualFilesystem":true,"files":2048,"expandedPaths":2060,"maxManifestBytes":MAX_MANIFEST,"maxPaths":16384,"extraAddressSpace":10485760,"legacyClonedVerificationAborted":true,"legacyAllocationFailureSha256":digest(stderr.as_bytes()),"borrowedFullVerificationCompleted":true,"originalOrderAndDedupPreserved":true,"sourceMutationRefused":true,"originalEntriesUnchanged":true,"coreDisabled":true,"fullTransactionMemoryBudget":false,"physicalMemoryBoundMeasured":false,"canExecute":false,"child":child})
        );
        return;
    }
    let core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
    let root = File::open(std::env::var_os(SOURCE).unwrap()).unwrap();
    let paths = targets();
    assert_eq!(paths.len(), 2060);
    let (entries, discarded) = scan_source(
        &root,
        paths.iter().map(String::as_str),
        Retention::Discard,
        SourceMemory::Recovery,
    )
    .unwrap();
    assert!(discarded.is_empty());
    assert_eq!(entries.len(), 2060);
    let original_hash = entries_hash(&entries);
    let original_pointers = input_pointers(&entries);
    let raw_path_bytes: usize = entries.iter().map(|e| e.path.len()).sum();
    let manifest = Manifest {
        schema_version: 5,
        plan_sha256: "a".repeat(64),
        entries,
    };
    manifest_budget::check(&manifest).unwrap();
    // Both branches retain the same original target set and original entries.
    // Do not donate an earlier discarded path copy to the legacy allocation.
    let entries = &manifest.entries;
    let borrowed: BTreeSet<&str> = entries.iter().map(|e| e.path.as_str()).collect();
    assert!(
        borrowed
            .iter()
            .zip(entries)
            .all(|(p, e)| p.as_ptr() == e.path.as_ptr())
    );
    drop(borrowed);
    let pages: u64 = fs::read_to_string("/proc/self/statm")
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    assert!(page > 0);
    let mut original_limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_AS, original_limit.as_mut_ptr()) },
        0
    );
    let original_limit = unsafe { original_limit.assume_init() };
    let maximum = pages
        .checked_mul(page as u64)
        .unwrap()
        .checked_add(10485760)
        .unwrap();
    let limit = libc::rlimit {
        rlim_cur: maximum,
        rlim_max: original_limit.rlim_max,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
    if mode == "legacy" {
        println!("legacy_verification_under_limit");
        legacy(&root, entries, SourceMemory::Recovery).unwrap();
        panic!("legacy full cloned verification unexpectedly fitted local allowance");
    }
    verify_scan_source(&root, entries, SourceMemory::Recovery).unwrap();
    assert_eq!(entries_hash(entries), original_hash);
    assert_eq!(input_pointers(entries), original_pointers);
    assert_eq!(paths.len(), entries.len());
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_AS, &original_limit) },
        0
    );
    println!(
        "borrowed_scan_child={}",
        serde_json::json!({"expandedPaths":entries.len(),"rawPathBytes":raw_path_bytes,"entriesSha256":original_hash,"originalStringPointersPreserved":true,"originalTargetsRetained":true,"newEntriesStillIndependentlyScanned":true,"completeVerificationEntryGraphRetained":false,"scanErrorPrecedencePreserved":true,"addressSpaceLimit":maximum,"extraAddressSpace":10485760})
    );
}
