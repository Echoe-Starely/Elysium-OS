//! Actual held-parent byte/inode shortages, before any bundle publication.
use super::*;
use std::{
    collections::BTreeSet,
    os::unix::{fs::PermissionsExt, process::ExitStatusExt},
    time::{SystemTime, UNIX_EPOCH},
};

fn observe(path: &Path) -> crate::package_transaction_budget::Volume {
    crate::package_transaction_budget::observe(&File::open(path).unwrap()).unwrap()
}
fn entries(path: &Path) -> BTreeSet<std::ffi::OsString> {
    fs::read_dir(path)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect()
}
fn stamp(path: &Path) -> (u64, u64, i64, i64, i64, i64) {
    let m = fs::metadata(path).unwrap();
    (
        m.dev(),
        m.ino(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}

#[test]
fn actual_parent_shortages_refuse_before_publication_and_readmit_all_diagnostic_slots() {
    const TEST: &str = "package_candidate_bundle::publication_capacity_tests::actual_parent_shortages_refuse_before_publication_and_readmit_all_diagnostic_slots";
    const MARKER: &str = "ELYSIUM_TEST_BUNDLE_PUBLICATION_CAPACITY";
    if std::env::var(MARKER).as_deref() != Ok("child") {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
            .env(MARKER, "child")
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
            .filter_map(|l| {
                l.split_once("bundle_publication_capacity_proof=")
                    .map(|(_, p)| p)
            })
            .collect();
        assert_eq!(proofs.len(), 1);
        println!("bundle_publication_capacity_proof={}", proofs[0]);
        return;
    }
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNS) }, 0);
    assert_eq!(
        unsafe {
            libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            )
        },
        0
    );
    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    struct Mount(CString);
    impl Drop for Mount {
        fn drop(&mut self) {
            assert_eq!(unsafe { libc::umount2(self.0.as_ptr(), 0) }, 0);
        }
    }
    let base = std::env::var_os("ELYSIUM_BACKUP_TEST_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let root = base.join(format!(
        "elysium-bundle-capacity-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let fixture = Fixture(root);
    let configuration = vec![b'x'; 65536];
    assert!(publication_requirement(0, 4096).is_err());
    assert!(publication_requirement(65537, 4096).is_err());
    for unit in [0, 3, 2097152] {
        assert!(publication_requirement(1, unit).is_err());
    }
    let mut proofs = Vec::new();
    for mode in ["bytes", "inodes"] {
        let path = fixture.0.join(mode);
        fs::create_dir(&path).unwrap();
        let target = CString::new(path.to_str().unwrap()).unwrap();
        let options = if mode == "bytes" {
            c"size=33554432,nr_inodes=1024,mode=0700"
        } else {
            c"size=33554432,nr_inodes=256,mode=0700"
        };
        assert_eq!(
            unsafe {
                libc::mount(
                    c"tmpfs".as_ptr(),
                    target.as_ptr(),
                    c"tmpfs".as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV,
                    options.as_ptr().cast(),
                )
            },
            0
        );
        let mounted = Mount(target);
        let parent = File::open(&path).unwrap();
        let initial = observe(&path);
        let (required, inodes) =
            publication_requirement(configuration.len(), initial.allocation_unit).unwrap();
        assert_eq!(inodes, 134);
        let diagnostics = crate::package_candidate_diagnostics::TOTAL_BYTES as u64;
        assert_eq!(diagnostics, 1081344);
        let mut padding_paths = Vec::new();
        if mode == "bytes" {
            let left =
                diagnostics + crate::package_artifacts::FREE_FLOOR + 8 * initial.allocation_unit;
            assert!(left < required && initial.available_bytes > left);
            let file_path = path.join("padding");
            let file = File::create(&file_path).unwrap();
            let bytes = initial.available_bytes - left;
            assert_eq!(
                unsafe { libc::posix_fallocate(file.as_raw_fd(), 0, bytes as i64) },
                0
            );
            file.sync_all().unwrap();
            drop(file);
            padding_paths.push(file_path);
        } else {
            let mut n = 0;
            while observe(&path).available_inodes > 132 {
                let file_path = path.join(format!("pad{n:04}"));
                drop(File::create(&file_path).unwrap());
                padding_paths.push(file_path);
                n += 1;
                assert!(n < 1024);
            }
        }
        let volume = observe(&path);
        assert!(
            volume.available_bytes >= diagnostics + crate::package_artifacts::FREE_FLOOR
                && volume.available_inodes >= 129
        );
        if mode == "bytes" {
            assert!(volume.available_bytes < required && volume.available_inodes >= inodes);
        } else {
            assert!(volume.available_bytes >= required && volume.available_inodes < inodes);
        }
        let destination = path.join("bundle");
        let before = entries(&path);
        let original = stamp(&path);
        assert_eq!(
            Files::create(&destination, &configuration)
                .err()
                .unwrap()
                .to_string(),
            "insufficient candidate bundle capacity"
        );
        assert!(!destination.exists());
        assert_eq!(entries(&path), before);
        assert_eq!(stamp(&path), original);
        for invalid in [&[][..], &vec![b'x'; 65537][..]] {
            assert_eq!(
                Files::create(&destination, invalid)
                    .err()
                    .unwrap()
                    .to_string(),
                "invalid bundle configuration size"
            );
            assert!(!destination.exists());
            assert_eq!(entries(&path), before);
        }
        for p in padding_paths {
            fs::remove_file(p).unwrap();
        }
        let files = Files::create(&destination, &configuration).unwrap();
        files.validate(&configuration).unwrap();
        assert_eq!(
            fs::read(destination.join("config.json")).unwrap(),
            configuration
        );
        let meta = fs::metadata(destination.join("diagnostics.bin")).unwrap();
        assert_eq!(meta.len(), diagnostics);
        assert!(meta.blocks() * 512 >= diagnostics);
        files.diagnostics.begin().unwrap();
        files
            .diagnostics
            .capture(&Ok(std::process::Output {
                status: std::process::ExitStatus::from_raw(0),
                stdout: b"bounded output".to_vec(),
                stderr: Vec::new(),
            }))
            .unwrap();
        files.diagnostics.stopped().unwrap();
        let report = files.diagnostics.report(&files.dir).unwrap();
        assert_eq!(
            report.phase,
            crate::package_candidate_diagnostics::Phase::PayloadStopped
        );
        assert_eq!(report.stdout, b"bounded output");
        assert!(report.stderr.is_empty());
        assert!(files.diagnostics.begin().is_err());
        files.validate(&configuration).unwrap();
        drop(files);
        assert!(Files::create(&destination, b"replacement").is_err());
        assert_eq!(
            fs::read(destination.join("config.json")).unwrap(),
            configuration
        );
        proofs.push(serde_json::json!({"mode":mode,"allocationUnit":volume.allocation_unit,"availableBytes":volume.available_bytes,"availableInodes":volume.available_inodes,"requiredBytes":required,"requiredInodes":inodes,"configurationBytes":configuration.len(),"diagnosticsBytes":diagnostics,"metadataUnits":8,"newInodes":6,"freeFloorBytes":crate::package_artifacts::FREE_FLOOR,"inodeFloor":128,"legacyDiagnosticOnlyWouldFit":true,"refusedBeforePublication":true,"parentUnchanged":true,"readmittedOriginalPublication":true,"allFourDiagnosticSlotsValidated":true,"diagnosticsPhysicallyAllocated":true,"existingTargetUnchanged":true}));
        drop(parent);
        drop(mounted);
    }
    println!(
        "bundle_publication_capacity_proof={}",
        serde_json::json!({"status":"PASS","scope":"heldBundleParentPublicationCapacityOnly","cases":proofs,"originalConfigurationLimitsPreserved":true,"actualFilesystems":true,"physicalReservation":false,"fullTransactionMemoryBudget":false,"canExecute":false})
    );
}
