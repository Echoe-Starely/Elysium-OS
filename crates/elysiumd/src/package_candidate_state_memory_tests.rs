use super::*;
use std::{
    fs,
    io::Write,
    os::unix::fs::{FileExt, PermissionsExt},
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let parent = std::env::var_os("ELYSIUM_STATE_TEST_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let root = parent.join(format!(
            "elysium-state-memory-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir_all(root.join("lib/apk/db")).unwrap();
        fs::create_dir_all(root.join("etc/apk")).unwrap();
        Self(root)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn fixed_text_and_streamed_hashes_refuse_short_trailing_and_changed_sources() {
    let fixture = Fixture::new();
    let root = File::open(&fixture.0).unwrap();
    let path = fixture.0.join("data");
    for length in [0usize, 1, 8192, 1024 * 1024] {
        let bytes = vec![0x6b; length];
        fs::write(&path, &bytes).unwrap();
        let actual = safe_read(&root, "data", 1024 * 1024).unwrap();
        assert_eq!(actual, bytes);
        assert_eq!(actual.capacity(), length);
        assert_eq!(
            safe_hash(&root, "data", 1024 * 1024).unwrap(),
            format!("{:x}", Sha256::digest(&bytes))
        );
    }
    fs::write(&path, b"abc").unwrap();
    let mut file = File::open(&path).unwrap();
    assert_eq!(
        state_exact(&mut file, &mut [0u8; 4]).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    let mut file = File::open(&path).unwrap();
    state_exact(&mut file, &mut [0u8; 2]).unwrap();
    assert_eq!(
        state_end(&mut file).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    let error = with_state_file(&root, "data", 3, |file, length| {
        let mut bytes = [0u8; 3];
        assert_eq!(length, 3);
        state_exact(file, &mut bytes)?;
        state_end(file)?;
        // Force a distinct timestamp without depending on clock granularity.
        fs::OpenOptions::new()
            .write(true)
            .open(&path)?
            .set_times(fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH))?;
        Ok(bytes)
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        error.to_string(),
        "candidate state changed during observation"
    );
    assert_eq!(fs::read(&path).unwrap(), b"abc");
}

#[test]
fn complete_state_observation_fits_without_retaining_binary_bodies() {
    const TEST: &str = "package_candidate_state::memory_tests::complete_state_observation_fits_without_retaining_binary_bodies";
    const ENV: &str = "ELYSIUM_TEST_STATE_MEMORY";
    if std::env::var(ENV).as_deref() != Ok("bounded") {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
            .env(ENV, "bounded")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert_eq!(stdout.matches("candidate_state_memory_proof=").count(), 1);
        assert!(stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"));
        print!("{stdout}");
        return;
    }
    let fixture = Fixture::new();
    let installed = fixture.0.join(FILES[0].0);
    let header = b"P:base\nV:1\nA:all\n\nP:demo\nV:1\nA:all\nZ:";
    let mut file = File::create(&installed).unwrap();
    file.write_all(header).unwrap();
    let mut remaining = FILES[0].1 - header.len() - 2;
    let buffer = [b'x'; 8192];
    while remaining > 0 {
        let count = remaining.min(buffer.len());
        file.write_all(&buffer[..count]).unwrap();
        remaining -= count;
    }
    file.write_all(b"\n\n").unwrap();
    file.sync_all().unwrap();
    drop(file);
    for (name, length) in [FILES[1], FILES[2]] {
        let mut file = File::create(fixture.0.join(name)).unwrap();
        for _ in 0..length / 8192 {
            file.write_all(&[b'y'; 8192]).unwrap();
        }
        file.sync_all().unwrap();
    }
    fs::write(fixture.0.join(FILES[3].0), b"base\ndemo=1\n").unwrap();
    let pages: u64 = fs::read_to_string("/proc/self/statm")
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    assert!(page > 0);
    let maximum = pages * page as u64 + 40 * 1024 * 1024;
    let core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
    let limit = libc::rlimit {
        rlim_cur: maximum,
        rlim_max: maximum,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
    let mut combined = Vec::<u8>::new();
    assert!(combined.try_reserve_exact(49 * 1024 * 1024).is_err());
    let handles = fs::read_dir("/proc/self/fd").unwrap().count();
    let before = CandidateState::capture(&fixture.0).unwrap();
    let file = fs::OpenOptions::new().write(true).open(&installed).unwrap();
    file.write_all_at(b"2", b"P:base\nV:1\nA:all\n\nP:demo\nV:".len() as u64)
        .unwrap();
    file.sync_all().unwrap();
    drop(file);
    fs::write(fixture.0.join(FILES[3].0), b"base\ndemo=2\n").unwrap();
    let after = CandidateState::capture(&fixture.0).unwrap();
    let plan: Plan = serde_json::from_value(serde_json::json!({"action":"upgrade","package":"demo","beforeFingerprint":"a".repeat(64),"changes":[{"action":"upgrade","package":"demo","fromVersion":"1","toVersion":"2"}]})).unwrap();
    let report = before.assess_upgrade(&after, &plan).unwrap();
    assert_eq!(
        (
            report.packages_before,
            report.packages_after,
            report.upgraded_changes
        ),
        (2, 2, 1)
    );
    assert!(
        report.unplanned_packages_unchanged && report.world_matches_intent && !report.can_execute
    );
    for (name, expected) in [
        (
            FILES[0].0,
            "10f8f92b67938e89e33360c5ee83c4decc9aecf78911dd4c29be4df8008ca8be",
        ),
        (
            FILES[1].0,
            "b667ebbe6ef1aff2d81566dbff8b3b76de952bcd6506c054d807426d20ca0184",
        ),
        (
            FILES[2].0,
            "34bc6ad8178071438d388d4680bc6c236abeb0c88be1cee99a16f921d7d84999",
        ),
        (
            FILES[3].0,
            "4ef24a191cbeb6f36df65197e02fc67d4da9e15e4a77f1b653c03daf616c1eed",
        ),
    ] {
        assert_eq!(after.hashes[name], expected);
    }
    assert_eq!(handles, fs::read_dir("/proc/self/fd").unwrap().count());
    println!(
        "candidate_state_memory_proof={}",
        serde_json::json!({
            "status":"PASS", "scope":"originalCandidateStateOnly", "databaseBytes":FILES[0].1,
            "scriptsBytes":FILES[1].1, "triggerBytes":FILES[2].1, "worldBytes":12,
            "extraAddressSpace":40*1024*1024, "addressSpaceLimit":maximum,
            "combined49MiBAllocationRefused":true, "twoCapturesAndExactUpgradeAssessment":true,
            "fourExpectedHashesMatched":true, "handlesUnchanged":true, "coreDisabled":true,
            "fullTransactionMemoryBudget":false, "canExecute":false
        })
    );
}
