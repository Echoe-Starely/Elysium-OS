//! Private persisted backup verification, not a full RAM or physical peak claim.
use super::*;
use std::{
    fs,
    io::{Seek, SeekFrom},
    os::unix::fs::{PermissionsExt, symlink},
};

fn compare_private(dir: &File, filename: &str, limit: u64) -> Result<(u64, String)> {
    let original =
        read_private(dir, filename, limit).map(|data| (data.len() as u64, digest(&data)));
    let streamed = private_digest(dir, filename, limit);
    assert_eq!(streamed, original);
    streamed
}

#[test]
fn content_limit_preserves_link_layout_budget_and_reconstruction() {
    let f = tests::Fixture::new();
    let source = f.0.join("layout-source");
    fs::create_dir(&source).unwrap();
    fs::set_permissions(&source, fs::Permissions::from_mode(0o700)).unwrap();
    let mut selected = BTreeSet::new();
    for i in 0..4 {
        let name = format!("f{i:02}");
        File::create(source.join(&name))
            .unwrap()
            .set_len(MAX_FILE)
            .unwrap();
        selected.insert(name);
    }
    fs::hard_link(source.join("f00"), source.join("z-hard")).unwrap();
    symlink("f00", source.join("z-link")).unwrap();
    selected.insert("z-hard".into());
    selected.insert("z-link".into());
    let root = File::open(&source).unwrap();
    let before: Vec<_> = selected
        .iter()
        .map(|name| {
            let metadata = fs::symlink_metadata(source.join(name)).unwrap();
            (
                metadata.dev(),
                metadata.ino(),
                metadata.nlink(),
                metadata.len(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            )
        })
        .collect();
    let storage = File::open(&f.0).unwrap();
    let unit = volume(&storage).unwrap().unit;
    let budget = Backup::assess_candidates(&root, &f.0, "a".repeat(64), selected.clone()).unwrap();
    assert_eq!((budget.files, budget.symlinks, budget.hardlinks), (4, 1, 1));
    assert_eq!(budget.content_bytes, MAX_TOTAL);
    assert_eq!(budget.link_target_bytes, 3);
    assert_eq!(
        budget.backup_bytes,
        MAX_TOTAL + 3 * unit + crate::package_backup_budget::MANIFEST_RESERVE
    );
    assert_eq!(budget.restore_bytes, MAX_TOTAL + 3 * unit);
    assert_eq!((budget.backup_inodes, budget.restore_inodes), (8, 7));
    assert!(budget.known_budget_fits && !budget.can_execute);
    let backup = Backup::capture(
        &root,
        &f.0.join("layout-backup"),
        "a".repeat(64),
        selected.clone(),
    )
    .unwrap();
    let receipt = backup.verified_receipt().unwrap();
    assert_eq!(receipt.content_bytes, MAX_TOTAL);
    let destination = f.0.join("layout-restored");
    let rebuilt = backup.reconstruct(&destination).unwrap();
    assert_eq!(rebuilt.manifest_sha256, receipt.manifest_sha256);
    assert_eq!(rebuilt.content_bytes, MAX_TOTAL);
    assert!(!rebuilt.can_execute);
    assert_eq!(
        fs::metadata(destination.join("f00")).unwrap().ino(),
        fs::metadata(destination.join("z-hard")).unwrap().ino()
    );
    assert_eq!(
        fs::read_link(destination.join("z-link")).unwrap(),
        Path::new("f00")
    );
    let after: Vec<_> = selected
        .iter()
        .map(|name| {
            let metadata = fs::symlink_metadata(source.join(name)).unwrap();
            (
                metadata.dev(),
                metadata.ino(),
                metadata.nlink(),
                metadata.len(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            )
        })
        .collect();
    assert_eq!(before, after);
    File::create(source.join("extra"))
        .unwrap()
        .set_len(1)
        .unwrap();
    selected.insert("extra".into());
    let rejected = f.0.join("layout-rejected");
    assert_eq!(
        Backup::capture(&root, &rejected, "a".repeat(64), selected).err(),
        Some("backupTooLarge")
    );
    assert!(!rejected.exists());
    println!(
        "backup_layout_content_proof={}",
        serde_json::json!({"status":"PASS","scope":"regularContentSeparateFromLinkAllocation","regularBodyBytes":MAX_TOTAL,"singleFileLimit":MAX_FILE,"hardlinks":1,"symlinks":1,"linkTargetBytes":3,"backupInodes":8,"restoreInodes":7,"linkAllocationReservesPreserved":true,"sourceIdentitiesUnchanged":true,"reconstructionCompleted":true,"overTotalRejectedBeforeDestination":true,"canExecute":false,"physicalMemoryMeasured":false,"fullTransactionMemoryBudget":false})
    );
}
fn private_identity(file: &File) -> (u64, u64, u64, i64, i64, Attributes) {
    let m = file.metadata().unwrap();
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.ctime(),
        m.ctime_nsec(),
        attrs(&m),
    )
}
fn refused_before_destination(backup: &Backup, destination: &Path, error: &'static str) {
    for retention in [Retention::Retain, Retention::Discard] {
        assert_eq!(backup.verified_payloads(retention).err(), Some(error));
    }
    assert_eq!(backup.reconstruct(destination).err(), Some(error));
    assert!(!destination.exists());
}

#[test]
fn private_backup_stream_preserves_trusted_hashes_errors_and_restore_before_writes() {
    const TEST: &str = "package_backup::private_stream_tests::private_backup_stream_preserves_trusted_hashes_errors_and_restore_before_writes";
    const MODE: &str = "ELYSIUM_TEST_PRIVATE_BACKUP_STREAM";
    const ROOT: &str = "ELYSIUM_TEST_PRIVATE_BACKUP_ROOT";
    const HASH: &str = "ELYSIUM_TEST_PRIVATE_BACKUP_HASH";
    const PLAN: &str = "ELYSIUM_TEST_PRIVATE_BACKUP_PLAN";
    if std::env::var(MODE).as_deref() != Ok("limited") {
        let f = tests::Fixture::new();
        let root = File::open(&f.0).unwrap();
        let path = f.0.join("private");
        let mut lengths = 0;
        for bytes in [0, 1, 8191, 8192, 8193, MAX_FILE] {
            let file = File::create(&path).unwrap();
            file.set_len(bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            drop(file);
            for limit in [bytes, bytes.saturating_add(1), bytes.saturating_sub(1)] {
                let result = compare_private(&root, "private", limit);
                if bytes > limit {
                    assert_eq!(result, Err("unsafeBackupFile"));
                } else {
                    assert_eq!(result.unwrap().0, bytes);
                }
                lengths += 1;
            }
        }
        let mut metadata_cases = 0;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            compare_private(&root, "private", MAX_FILE),
            Err("unsafeBackupFile")
        );
        metadata_cases += 1;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::hard_link(&path, f.0.join("alias")).unwrap();
        assert_eq!(
            compare_private(&root, "private", MAX_FILE),
            Err("unsafeBackupFile")
        );
        metadata_cases += 1;
        fs::remove_file(f.0.join("alias")).unwrap();
        symlink("private", f.0.join("link")).unwrap();
        assert_eq!(
            compare_private(&root, "link", MAX_FILE),
            Err("backupIoFailed")
        );
        metadata_cases += 1;
        fs::create_dir(f.0.join("directory")).unwrap();
        assert_eq!(
            compare_private(&root, "directory", MAX_FILE),
            Err("unsafeBackupFile")
        );
        metadata_cases += 1;
        assert_eq!(
            unsafe {
                libc::mkfifo(
                    name(f.0.join("fifo").to_str().unwrap()).unwrap().as_ptr(),
                    0o600,
                )
            },
            0
        );
        assert_eq!(
            compare_private(&root, "fifo", MAX_FILE),
            Err("unsafeBackupFile")
        );
        metadata_cases += 1;
        assert_eq!(
            compare_private(&root, "absent", MAX_FILE),
            Err("backupIoFailed")
        );
        metadata_cases += 1;
        assert_eq!(
            compare_private(&root, "nul\0name", MAX_FILE),
            Err("unsafeBackupPath")
        );
        metadata_cases += 1;
        // Official gates require this root-only case, while ordinary developers
        // can run the remaining coverage without changing file ownership.
        let owner_exercised = unsafe { libc::geteuid() } == 0;
        if owner_exercised {
            let held = File::open(&path).unwrap();
            assert_eq!(unsafe { libc::fchown(held.as_raw_fd(), 65534, !0) }, 0);
            assert_eq!(
                compare_private(&root, "private", MAX_FILE),
                Err("unsafeBackupFile")
            );
            assert_eq!(unsafe { libc::fchown(held.as_raw_fd(), 0, !0) }, 0);
            metadata_cases += 1;
        }
        fs::remove_file(&path).unwrap();

        fs::write(f.0.join("source/zlast"), b"last body").unwrap();
        let backup = f.capture("small", &["etc/config", "zlast"]).unwrap();
        let manifest_path = f.0.join("small/manifest.json");
        let raw = fs::read(&manifest_path).unwrap();
        fs::write(&manifest_path, b"{}\n").unwrap();
        refused_before_destination(&backup, &f.0.join("bad-manifest"), "backupManifestMismatch");
        fs::write(&manifest_path, raw).unwrap();
        let index = backup
            .manifest
            .entries
            .iter()
            .position(|e| e.path == "zlast")
            .unwrap();
        let payload = f.0.join(format!("small/{index:05}.bin"));
        for (n, bytes, error) in [
            (0, b"wrongbody".as_slice(), "backupContentMismatch"),
            (1, b"x".as_slice(), "backupContentMismatch"),
            (2, b"last body!".as_slice(), "unsafeBackupFile"),
        ] {
            fs::write(&payload, bytes).unwrap();
            refused_before_destination(&backup, &f.0.join(format!("bad-body-{n}")), error);
        }
        fs::write(&payload, b"last body").unwrap();
        // Opening a second owner while the original Backup still holds flock
        // must refuse. Release it explicitly before exercising real reopens.
        let lock_errno = directory(&f.0.join("small"), false)
            .unwrap_err()
            .raw_os_error();
        assert_eq!(lock_errno, Some(libc::EWOULDBLOCK));
        assert_eq!(
            Backup::open(&f.0.join("small"), &backup.digest, &"a".repeat(64)).err(),
            Some("unsafeBackupDirectory")
        );
        let Backup {
            directory: held_directory,
            mut manifest,
            ..
        } = backup;
        drop(held_directory);
        let mut schemas = vec![];
        let mut final_digest = String::new();
        for schema in 1..=5 {
            manifest.schema_version = schema;
            let raw = serde_json::to_vec(&manifest).unwrap();
            fs::write(&manifest_path, &raw).unwrap();
            final_digest = digest(&raw);
            let reopened =
                Backup::open(&f.0.join("small"), &final_digest, &"a".repeat(64)).unwrap();
            assert_eq!(reopened.manifest.schema_version, schema);
            assert_eq!(
                reopened.verified_receipt().unwrap().manifest_sha256,
                final_digest
            );
            assert!(
                reopened
                    .verified_payloads(Retention::Discard)
                    .unwrap()
                    .is_empty()
            );
            schemas.push(schema);
        }
        let backup = Backup::open(&f.0.join("small"), &final_digest, &"a".repeat(64)).unwrap();
        backup.reconstruct(&f.0.join("small-restored")).unwrap();
        assert_eq!(
            fs::read(f.0.join("small-restored/etc/config")).unwrap(),
            b"original\0bytes"
        );
        assert_eq!(
            fs::read(f.0.join("small-restored/zlast")).unwrap(),
            b"last body"
        );

        File::create(f.0.join("source/payload"))
            .unwrap()
            .set_len(MAX_FILE)
            .unwrap();
        let large = f.capture("large", &["payload"]).unwrap();
        let receipt = large.receipt();
        drop(large);
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
            .env(MODE, "limited")
            .env(ROOT, &f.0)
            .env(HASH, receipt.manifest_sha256)
            .env(PLAN, receipt.plan_sha256)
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
            .filter_map(|l| l.split_once("private_backup_stream_child=").map(|(_, s)| s))
            .collect();
        assert_eq!(proofs.len(), 1);
        let child: serde_json::Value = serde_json::from_str(proofs[0]).unwrap();
        println!(
            "private_backup_stream_proof={}",
            serde_json::json!({
                "status":"PASS","scope":"persistedBackupDiscardVerificationOnly",
                "privateLengthEquivalenceCases":lengths,"privateMetadataRefusalCases":metadata_cases,
                "legacySchemasReopened":schemas,"corruptionCasesBeforeDestination":4,
                "trustedManifestHashRechecked":true,"retainedBodiesVerifiedBeforeWrites":true,"privateOwnerRefusalExercised":owner_exercised,"heldDirectoryLockRefusalPreserved":true,"heldDirectoryLockErrno":lock_errno,
                "maximumFileBytes":MAX_FILE,"maximumTotalBytes":MAX_TOTAL,"maximumManifestBytes":MAX_MANIFEST,
                "manifestParseStillOwnsBoundedRaw":true,"recoveryAdmissionNotAdded":true,
                "child":child,"physicalPeakMeasured":false,"fullTransactionMemoryBudget":false,"canExecute":false
            })
        );
        return;
    }
    let core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
    let base = std::path::PathBuf::from(std::env::var_os(ROOT).unwrap());
    let backup_path = base.join("large");
    let expected_manifest = std::env::var(HASH).unwrap();
    let plan = std::env::var(PLAN).unwrap();
    // An unlocked reference FD is sufficient for the old private reader;
    // Backup::open below must acquire the real exclusive directory lock itself.
    let dir = File::open(&backup_path).unwrap();
    let mut file = File::open(backup_path.join("00000.bin")).unwrap();
    let manifest_file = File::open(backup_path.join("manifest.json")).unwrap();
    let source = File::open(base.join("source/payload")).unwrap();
    let identities = [
        private_identity(&file),
        private_identity(&manifest_file),
        private_identity(&source),
    ];
    let expected = read_digest(&mut file, MAX_FILE, "backupChanged").unwrap();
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
    assert!(matches!(
        read_private(&dir, "00000.bin", MAX_FILE),
        Err("backupIoFailed")
    ));
    let reopened = Backup::open(&backup_path, &expected_manifest, &plan).unwrap();
    let receipt = reopened.verified_receipt().unwrap();
    assert_eq!((receipt.content_bytes, receipt.files), (MAX_FILE, 1));
    assert_eq!(receipt.manifest_sha256, expected_manifest);
    let discarded = reopened.verified_payloads(Retention::Discard).unwrap();
    assert!(discarded.is_empty() && discarded.capacity() == 0);
    assert!(
        matches!(&reopened.manifest.entries[0].object, Object::File{bytes,sha256,..} if *bytes==MAX_FILE && sha256==&expected)
    );
    drop(reopened);
    assert_eq!(handles, count());
    assert_eq!(
        identities,
        [
            private_identity(&file),
            private_identity(&manifest_file),
            private_identity(&source)
        ]
    );
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_AS, &original_limit) },
        0
    );
    let reopened = Backup::open(&backup_path, &expected_manifest, &plan).unwrap();
    reopened.reconstruct(&base.join("large-restored")).unwrap();
    let restored_root = File::open(base.join("large-restored")).unwrap();
    verify_scan(&restored_root, &reopened.manifest.entries).unwrap();
    let mut restored = File::open(base.join("large-restored/payload")).unwrap();
    assert_eq!(
        read_digest(&mut restored, MAX_FILE, "backupChanged").unwrap(),
        expected
    );
    file.seek(SeekFrom::Start(0)).unwrap();
    assert_eq!(
        read_digest(&mut file, MAX_FILE, "backupChanged").unwrap(),
        expected
    );
    println!(
        "private_backup_stream_child={}",
        serde_json::json!({
            "fileBytes":MAX_FILE,"sha256":expected,"manifestSha256":expected_manifest,
            "extraAddressSpace":1048576,"addressSpaceLimit":maximum,
            "originalCompleteAllocationControlledError":"backupIoFailed",
            "trustedReopenAndVerifiedReceiptCompleted":true,"privateAndSourceMetadataUnchanged":true,
            "handlesUnchanged":true,"discardedPayloadCapacity":discarded.capacity(),
            "restoredAfterOriginalAddressLimit":true,"coreDisabled":true
        })
    );
}

#[test]
fn retained_total_overflow_streams_current_body_in_limited_address_space() {
    const TEST: &str = "package_backup::private_stream_tests::retained_total_overflow_streams_current_body_in_limited_address_space";
    const MODE: &str = "ELYSIUM_TEST_RETAINED_OVERFLOW";
    const ROOT: &str = "ELYSIUM_TEST_RETAINED_OVERFLOW_ROOT";
    if std::env::var(MODE).as_deref() != Ok("limited") {
        let fixture = tests::Fixture::new();
        for i in 0..5 {
            File::create(fixture.0.join(format!("source/f{i}")))
                .unwrap()
                .set_len(MAX_FILE)
                .unwrap();
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
            .env(MODE, "limited")
            .env(ROOT, fixture.0.join("source"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        let proofs: Vec<_> = stdout
            .lines()
            .filter_map(|line| {
                line.split_once("retained_overflow_stream_child=")
                    .map(|(_, body)| body)
            })
            .collect();
        assert_eq!(proofs.len(), 1);
        let child: serde_json::Value = serde_json::from_str(proofs[0]).unwrap();
        println!(
            "retained_overflow_stream_proof={}",
            serde_json::json!({
                "status":"PASS","scope":"retainedAggregateOverflowRequestOnly",
                "maximumFileBytes":MAX_FILE,"maximumTotalBytes":MAX_TOTAL,
                "child":child,"sourceAdmissionNotLowered":true,
                "recoveryAdmissionNotAdded":true,"physicalMemoryMeasured":false,
                "fullTransactionMemoryBudget":false,"canExecute":false
            })
        );
        return;
    }
    let core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
    let root = std::path::PathBuf::from(std::env::var_os(ROOT).unwrap());
    let directory = File::open(&root).unwrap();
    let mut sources: Vec<_> = (0..5)
        .map(|i| File::open(root.join(format!("f{i}"))).unwrap())
        .collect();
    let before: Vec<_> = sources.iter().map(private_identity).collect();
    let selected: BTreeSet<_> = (0..5).map(|i| format!("f{i}")).collect();
    let four: BTreeSet<_> = selected.iter().take(4).cloned().collect();
    let plan = "a".repeat(64);
    let handles = fs::read_dir("/proc/self/fd").unwrap().count();
    let pages: u64 = fs::read_to_string("/proc/self/statm")
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    assert!(page > 0);
    let mut original = std::mem::MaybeUninit::<libc::rlimit>::uninit();
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_AS, original.as_mut_ptr()) },
        0
    );
    let original = unsafe { original.assume_init() };
    let extra = 72 * 1024 * 1024;
    let maximum = pages
        .checked_mul(page as u64)
        .unwrap()
        .checked_add(extra)
        .unwrap();
    let limit = libc::rlimit {
        rlim_cur: maximum,
        rlim_max: original.rlim_max,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
    // Control: the original fixed reader cannot retain all five bodies within
    // this extra address space. It must fail through its checked allocation.
    let reference_error = {
        let mut bodies = Vec::new();
        let mut error = None;
        for source in &mut sources {
            match read_fixed(source, MAX_FILE, "backupSourceChanged") {
                Ok(bytes) => bodies.push(bytes),
                Err(e) => {
                    error = Some(e);
                    break;
                }
            }
        }
        error
    };
    let accepted = collect(&directory, plan.clone(), four, Retention::Retain);
    let accepted_body = accepted
        .as_ref()
        .map(|(_, bodies)| bodies.iter().map(Vec::len).sum::<usize>() as u64)
        .map_err(|error| *error);
    drop(accepted);
    let refused = collect(&directory, plan, selected, Retention::Retain);
    let refused_error = refused.err();
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &original) }, 0);
    assert_eq!(reference_error, Some("backupIoFailed"));
    assert_eq!(accepted_body, Ok(MAX_TOTAL));
    assert_eq!(refused_error, Some("backupTooLarge"));
    assert_eq!(handles, fs::read_dir("/proc/self/fd").unwrap().count());
    assert_eq!(
        before,
        sources.iter().map(private_identity).collect::<Vec<_>>()
    );
    println!(
        "retained_overflow_stream_child={}",
        serde_json::json!({
            "extraAddressSpace":extra,"addressSpaceLimit":maximum,
            "referenceRetainingFiveBodiesError":reference_error,
            "acceptedBodyBytes":MAX_TOTAL,"overflowError":refused_error,
            "originalCollectExecuted":true,"sourceMetadataUnchanged":true,
            "handlesUnchanged":true,"addressLimitRestored":true,"coreDisabled":true
        })
    );
}
