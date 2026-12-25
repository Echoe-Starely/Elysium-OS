//! Discard source body read requests, not a physical RAM or full transaction bound.
use super::*;
use std::{
    fs,
    io::{Seek, SeekFrom},
    os::unix::fs::symlink,
};

fn old_scan(root: &File, paths: &BTreeSet<String>, memory: SourceMemory) -> Result<Vec<Entry>> {
    scan_source(
        root,
        paths.iter().map(String::as_str),
        Retention::Retain,
        memory,
    )
    .map(|v| v.0)
}
#[test]
fn discard_source_stream_preserves_exact_bytes_limits_and_original_memory_admission() {
    const TEST: &str = "package_backup::discard_stream_tests::discard_source_stream_preserves_exact_bytes_limits_and_original_memory_admission";
    const MODE: &str = "ELYSIUM_TEST_DISCARD_SOURCE_STREAM";
    const ROOT: &str = "ELYSIUM_TEST_DISCARD_SOURCE_ROOT";
    if std::env::var(MODE).as_deref() != Ok("limited") {
        let f = tests::Fixture::new();
        let source = f.0.join("source");
        let root = File::open(&source).unwrap();
        let file = source.join("stream");
        let mut cases = 0;
        for bytes in [0, 1, 8191, 8192, 8193, MAX_FILE] {
            let created = File::create(&file).unwrap();
            created.set_len(bytes).unwrap();
            drop(created);
            for expected in [bytes, bytes.saturating_add(1), bytes.saturating_sub(1)] {
                let mut input = File::open(&file).unwrap();
                let old = read_fixed(&mut input, expected, "testSourceChanged").map(|v| digest(&v));
                let old_position = input.stream_position().unwrap();
                input.seek(SeekFrom::Start(0)).unwrap();
                let current = read_digest(&mut input, expected, "testSourceChanged");
                assert_eq!(current, old);
                assert_eq!(input.stream_position().unwrap(), old_position);
                cases += 1;
            }
            let paths: BTreeSet<String> = ["stream".to_owned()].into();
            assert_eq!(
                scan_source(
                    &root,
                    paths.iter().map(String::as_str),
                    Retention::Discard,
                    SourceMemory::Recovery
                )
                .unwrap()
                .0,
                old_scan(&root, &paths, SourceMemory::Recovery).unwrap()
            );
        }
        fs::create_dir(source.join("d")).unwrap();
        fs::write(source.join("d/中文"), b"binary\0bytes").unwrap();
        fs::hard_link(source.join("d/中文"), source.join("hard")).unwrap();
        symlink("d/中文", source.join("link")).unwrap();
        let paths: BTreeSet<String> = ["d", "d/中文", "hard", "link", "missing"]
            .map(str::to_owned)
            .into();
        for memory in [SourceMemory::Preparation, SourceMemory::Recovery] {
            let (actual, discarded) = scan_source(
                &root,
                paths.iter().map(String::as_str),
                Retention::Discard,
                memory,
            )
            .unwrap();
            assert_eq!(actual, old_scan(&root, &paths, memory).unwrap());
            assert!(discarded.is_empty() && discarded.capacity() == 0);
        }
        let mut limit_paths = BTreeSet::new();
        for n in 0..4 {
            let name = format!("large{n}");
            File::create(source.join(&name))
                .unwrap()
                .set_len(MAX_FILE)
                .unwrap();
            limit_paths.insert(name);
        }
        for retention in [Retention::Retain, Retention::Discard] {
            let (entries, payloads) = scan_source(
                &root,
                limit_paths.iter().map(String::as_str),
                retention,
                SourceMemory::Recovery,
            )
            .unwrap();
            assert_eq!(entries.len(), 4);
            if matches!(retention, Retention::Discard) {
                assert!(payloads.is_empty())
            } else {
                assert_eq!(
                    payloads.iter().map(Vec::len).sum::<usize>() as u64,
                    MAX_TOTAL
                )
            }
        }
        File::create(source.join("one-more"))
            .unwrap()
            .set_len(1)
            .unwrap();
        limit_paths.insert("one-more".into());
        for retention in [Retention::Retain, Retention::Discard] {
            assert!(matches!(
                scan_source(
                    &root,
                    limit_paths.iter().map(String::as_str),
                    retention,
                    SourceMemory::Recovery
                ),
                Err("backupTooLarge")
            ));
        }
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
            .env(MODE, "limited")
            .env(ROOT, &source)
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        let output = String::from_utf8(child.stdout).unwrap();
        let proofs: Vec<_> = output
            .lines()
            .filter_map(|l| l.split_once("discard_source_stream_child=").map(|(_, s)| s))
            .collect();
        assert_eq!(proofs.len(), 1);
        let child: serde_json::Value = serde_json::from_str(proofs[0]).unwrap();
        println!(
            "discard_source_stream_proof={}",
            serde_json::json!({"status":"PASS","scope":"discardBackupSourceBodyReadOnly","readerEquivalenceCases":cases,"maximumFileBytes":MAX_FILE,"maximumTotalBytes":MAX_TOTAL,"exactTotalAcceptedBothModes":true,"oneByteOverTotalRefusedBothModes":true,"hardlinkAndSymlinkEntriesUnchanged":true,"sameReadCursorAndEofErrors":true,"preparationAdmissionUnchanged":true,"recoveryAdmissionNotAdded":true,"retainedCaptureStillOwnsBody":true,"child":child,"physicalPeakMeasured":false,"fullTransactionMemoryBudget":false,"canExecute":false})
        );
        return;
    }
    let core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
    let source = std::path::PathBuf::from(std::env::var_os(ROOT).unwrap());
    let root = File::open(&source).unwrap();
    let mut file = File::open(source.join("stream")).unwrap();
    let original = file.metadata().unwrap();
    assert_eq!(original.len(), MAX_FILE);
    let expected = read_digest(&mut file, MAX_FILE, "backupSourceChanged").unwrap();
    let count = || fs::read_dir("/proc/self/fd").unwrap().count();
    let handles = count();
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
        .checked_add(1048576)
        .unwrap();
    let limit = libc::rlimit {
        rlim_cur: maximum,
        rlim_max: original_limit.rlim_max,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
    file.seek(SeekFrom::Start(0)).unwrap();
    assert!(matches!(
        read_fixed(&mut file, MAX_FILE, "backupSourceChanged"),
        Err("backupIoFailed")
    ));
    assert_eq!(file.stream_position().unwrap(), 0);
    let paths: BTreeSet<String> = ["stream".to_owned()].into();
    let (entries, discarded) = scan_source(
        &root,
        paths.iter().map(String::as_str),
        Retention::Discard,
        SourceMemory::Recovery,
    )
    .unwrap();
    assert!(discarded.is_empty() && discarded.capacity() == 0);
    assert!(
        matches!(&entries[0].object,Object::File{bytes,sha256,..} if *bytes==MAX_FILE && sha256==&expected)
    );
    assert_eq!(handles, count());
    let after = file.metadata().unwrap();
    assert_eq!(attrs(&original), attrs(&after));
    assert_eq!(
        (
            original.dev(),
            original.ino(),
            original.len(),
            original.ctime(),
            original.ctime_nsec()
        ),
        (
            after.dev(),
            after.ino(),
            after.len(),
            after.ctime(),
            after.ctime_nsec()
        )
    );
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_AS, &original_limit) },
        0
    );
    println!(
        "discard_source_stream_child={}",
        serde_json::json!({"fileBytes":MAX_FILE,"sha256":expected,"extraAddressSpace":1048576,"addressSpaceLimit":maximum,"originalCompleteAllocationControlledError":"backupIoFailed","streamedFullSourceScanCompleted":true,"sourceMetadataUnchanged":true,"handlesUnchanged":true,"discardedPayloadCapacity":discarded.capacity(),"coreDisabled":true})
    );
}
