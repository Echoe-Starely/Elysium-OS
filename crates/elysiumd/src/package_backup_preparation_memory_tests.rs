//! Actual ancestor pressure for new backup scans, not identity-only recovery.
use super::*;
use std::{
    io::{BufRead, BufReader},
    os::unix::process::CommandExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
};

const TEST: &str =
    "package_backup::preparation_memory_tests::actual_backup_source_pressure_refuses_and_readmits";
const MODE: &str = "ELYSIUM_BACKUP_PREPARATION_MEMORY_MODE";
const BYTES: usize = 16 * 1024 * 1024;
const LIMIT: u64 = 256 * 1024 * 1024;
const PRESSURE: usize = 192 * 1024 * 1024;
const FLOOR: u64 = 64 * 1024 * 1024;
const REQUIRED: u64 = 96 * 1024 * 1024;

fn number(path: &Path) -> u64 {
    fs_read(path).trim().parse().unwrap()
}
fn fs_read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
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
fn hash_file(file: &File) -> String {
    let mut source = file.try_clone().unwrap();
    use std::io::{Seek, SeekFrom};
    source.seek(SeekFrom::Start(0)).unwrap();
    let mut hash = Sha256::new();
    let mut bytes = [0u8; 8192];
    loop {
        let count = source.read(&mut bytes).unwrap();
        if count == 0 {
            break;
        }
        hash.update(&bytes[..count]);
    }
    format!("{:x}", hash.finalize())
}
fn resident_pages(file: &File) -> usize {
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    let mapping = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            BYTES,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        )
    };
    assert_ne!(mapping, libc::MAP_FAILED);
    let mut pages = vec![0u8; BYTES.div_ceil(page)];
    assert_eq!(
        unsafe { libc::mincore(mapping, BYTES, pages.as_mut_ptr()) },
        0
    );
    assert_eq!(unsafe { libc::munmap(mapping, BYTES) }, 0);
    pages.into_iter().filter(|n| n & 1 != 0).count()
}
fn cold(file: &File) {
    file.sync_all().unwrap();
    assert_eq!(
        unsafe {
            libc::posix_fadvise(
                file.as_raw_fd(),
                0,
                BYTES as libc::off_t,
                libc::POSIX_FADV_DONTNEED,
            )
        },
        0
    );
    assert_eq!(resident_pages(file), 0);
}
fn command(
    mode: &str,
    group: &Path,
    root: &Path,
    sha: &str,
    baseline: &str,
    name: &str,
) -> Command {
    let member = File::options()
        .write(true)
        .open(group.join("cgroup.procs"))
        .unwrap();
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            TEST,
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(MODE, mode)
        .env("ELYSIUM_BACKUP_PREPARATION_ROOT", root)
        .env("ELYSIUM_BACKUP_PREPARATION_SHA", sha)
        .env("ELYSIUM_BACKUP_PREPARATION_BASELINE", baseline)
        .env("ELYSIUM_BACKUP_PREPARATION_GROUP", name);
    unsafe {
        command.pre_exec(move || {
            loop {
                let n = libc::write(member.as_raw_fd(), b"0".as_ptr().cast(), 1);
                if n == 1 {
                    return Ok(());
                }
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        });
    }
    command
}
fn source_probe(
    mode: &str,
    group: &Path,
    root: &Path,
    sha: &str,
    baseline: &str,
    name: &str,
) -> serde_json::Value {
    let output = command(mode, group, root, sha, baseline, name)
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
    let rows: Vec<_> = text
        .lines()
        .filter_map(|s| {
            s.split_once("backup_preparation_source_probe=")
                .map(|(_, v)| v)
        })
        .collect();
    assert_eq!(rows.len(), 1);
    serde_json::from_str(rows[0]).unwrap()
}
fn close_pressure(child: &mut Option<Child>) {
    if let Some(mut value) = child.take() {
        drop(value.stdin.take());
        assert!(value.wait().unwrap().success());
    }
}

#[test]
#[ignore = "requires a disposable OpenWrt guest and its actual memory controller"]
fn actual_backup_source_pressure_refuses_and_readmits() {
    assert_eq!(
        std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref(),
        Ok("disposable-qemu")
    );
    let core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
    if std::env::var(MODE).as_deref() == Ok("pressure") {
        let mut bytes = vec![0u8; PRESSURE];
        for byte in bytes.iter_mut().step_by(4096) {
            *byte = 1;
        }
        println!("backup_preparation_pressure_ready");
        std::io::stdout().flush().unwrap();
        let mut stop = [0];
        assert_eq!(std::io::stdin().read(&mut stop).unwrap(), 0);
        std::hint::black_box(&bytes);
        return;
    }
    if matches!(std::env::var(MODE).as_deref(), Ok("refuse" | "accept")) {
        let refuse = std::env::var(MODE).as_deref() == Ok("refuse");
        let root = PathBuf::from(std::env::var_os("ELYSIUM_BACKUP_PREPARATION_ROOT").unwrap());
        let expected = std::env::var("ELYSIUM_BACKUP_PREPARATION_SHA").unwrap();
        let baseline = std::env::var("ELYSIUM_BACKUP_PREPARATION_BASELINE").unwrap();
        let name = std::env::var("ELYSIUM_BACKUP_PREPARATION_GROUP").unwrap();
        assert!(
            name.starts_with("elysium-backup-prepare-qa-")
                && name.rsplit('-').next().unwrap().parse::<u32>().unwrap() > 1
        );
        let membership = fs_read(Path::new("/proc/self/cgroup"));
        assert_eq!(membership.trim(), format!("0::/{name}/source"));
        let group = Path::new("/sys/fs/cgroup").join(&name);
        assert_eq!(number(&group.join("memory.max")), LIMIT);
        assert_eq!(number(&group.join("memory.swap.max")), 0);
        assert_eq!(fs_read(&group.join("source/memory.max")).trim(), "max");
        let source = File::open(root.join("source/large")).unwrap();
        let before = stamp(&source.metadata().unwrap());
        assert_eq!(source.metadata().unwrap().len(), BYTES as u64);
        assert_eq!(resident_pages(&source), 0);
        let mut address_space = Vec::<u8>::new();
        address_space.try_reserve_exact(BYTES).unwrap();
        drop(address_space);
        let used = number(&group.join("memory.current"));
        let global = fs_read(Path::new("/proc/meminfo"))
            .lines()
            .find_map(|s| s.strip_prefix("MemAvailable:"))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            * 1024;
        assert!(global >= REQUIRED && used < LIMIT);
        if refuse {
            assert!(LIMIT - used < FLOOR);
        } else {
            assert!(LIMIT - used >= REQUIRED);
        }
        let handles = std::fs::read_dir("/proc/self/fd").unwrap().count();
        let destination = root.join(if refuse { "refused" } else { "accepted" });
        let result = Backup::capture(
            &File::open(root.join("source")).unwrap(),
            &destination,
            "a".repeat(64),
            BTreeSet::from(["large".into()]),
        );
        let (captured, error, recovery_without_preparation) = match result {
            Err(error) => {
                assert!(refuse);
                assert_eq!(error, "insufficientBackupPreparationMemory");
                assert!(!destination.exists());
                assert_eq!(resident_pages(&source), 0); // No payload read before refusal.
                let old = Backup::open(&root.join("recovery-baseline"), &baseline, &"a".repeat(64))
                    .unwrap();
                old.verified_receipt().unwrap();
                old.reconstruct(&root.join("pressure-recovery")).unwrap();
                assert_eq!(
                    std::fs::read(root.join("pressure-recovery/etc/config")).unwrap(),
                    b"original\0bytes"
                );
                drop(old);
                (false, Some(error), true)
            }
            Ok(backup) => {
                assert!(!refuse);
                assert_eq!(backup.receipt().content_bytes, BYTES as u64);
                let receipt = backup.verified_receipt().unwrap();
                drop(backup);
                let reopened =
                    Backup::open(&destination, &receipt.manifest_sha256, &receipt.plan_sha256)
                        .unwrap();
                reopened
                    .reconstruct(&root.join("accepted-recovery"))
                    .unwrap();
                assert_eq!(
                    hash_file(&File::open(root.join("accepted-recovery/large")).unwrap()),
                    expected
                );
                drop(reopened);
                (true, None, false)
            }
        };
        assert_eq!(std::fs::read_dir("/proc/self/fd").unwrap().count(), handles);
        assert_eq!(stamp(&source.metadata().unwrap()), before);
        assert_eq!(
            stamp(&std::fs::metadata(root.join("source/large")).unwrap()),
            before
        );
        println!(
            "backup_preparation_source_probe={}",
            serde_json::json!({
                "scope":"actualBackupPreparationSourceOnly", "captured":captured, "error":error,
                "pid":std::process::id(), "membership":membership.trim(), "sourceBytes":BYTES,
                "sourceSha256":expected, "parentMemoryMax":LIMIT, "leafMemoryMax":"max",
                "observedCurrentBytes":used, "globalAvailableBytes":global, "requiredFutureBytes":REQUIRED,
                "operatingFloorBytes":FLOOR, "addressSpaceAllocationPossible":true, "sourceInitiallyCold":true,
                "coldSourceUnreadOnRefusal":refuse, "destinationAbsentOnRefusal":refuse,
                "existingPrivateRecoveryWithoutPreparationAdmission":recovery_without_preparation,
                "handlesUnchanged":true, "sourceMetadataUnchanged":true, "canExecute":false
            })
        );
        return;
    }
    let fixture = tests::Fixture::new();
    let path = fixture.0.join("source/large");
    let mut file = File::create(&path).unwrap();
    let bytes = [b'Z'; 8192];
    let mut hash = Sha256::new();
    for _ in 0..BYTES / bytes.len() {
        file.write_all(&bytes).unwrap();
        hash.update(bytes);
    }
    file.sync_all().unwrap();
    file_flags::apply(&file, 0).unwrap();
    drop(file);
    let expected = format!("{:x}", hash.finalize());
    let normal = fixture.capture("normal", &["large"]).unwrap();
    assert_eq!(normal.receipt().content_bytes, BYTES as u64);
    drop(normal);
    std::fs::remove_dir_all(fixture.0.join("normal")).unwrap(); // Only this fixture's fresh output.
    let tiny = fixture
        .capture("recovery-baseline", &["etc/config"])
        .unwrap();
    let baseline = tiny.receipt().manifest_sha256;
    drop(tiny);
    let source = File::open(&path).unwrap();
    let before = stamp(&source.metadata().unwrap());
    cold(&source);
    let root = Path::new("/sys/fs/cgroup");
    let original_controllers = fs_read(&root.join("cgroup.subtree_control"));
    let had_memory = original_controllers
        .split_whitespace()
        .any(|s| s == "memory");
    let name = format!("elysium-backup-prepare-qa-{}", std::process::id());
    let group = root.join(&name);
    assert!(!group.exists());
    let mut owned = false;
    let mut pressure = None;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !had_memory {
            std::fs::write(root.join("cgroup.subtree_control"), b"+memory").unwrap();
        }
        std::fs::create_dir(&group).unwrap();
        owned = true;
        std::fs::write(group.join("memory.max"), LIMIT.to_string()).unwrap();
        std::fs::write(group.join("memory.swap.max"), b"0").unwrap();
        std::fs::write(group.join("cgroup.subtree_control"), b"+memory").unwrap();
        for leaf in ["pressure", "source"] {
            std::fs::create_dir(group.join(leaf)).unwrap();
        }
        pressure = Some(
            command(
                "pressure",
                &group.join("pressure"),
                &fixture.0,
                &expected,
                &baseline,
                &name,
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
        );
        let mut ready = BufReader::new(pressure.as_mut().unwrap().stdout.take().unwrap());
        loop {
            let mut line = String::new();
            assert_ne!(ready.read_line(&mut line).unwrap(), 0);
            if line.contains("backup_preparation_pressure_ready") {
                break;
            }
        }
        let current = number(&group.join("memory.current"));
        assert!(current >= PRESSURE as u64 && current < LIMIT && LIMIT - current < FLOOR);
        let refused = source_probe(
            "refuse",
            &group.join("source"),
            &fixture.0,
            &expected,
            &baseline,
            &name,
        );
        close_pressure(&mut pressure);
        drop(ready);
        cold(&source);
        let accepted = source_probe(
            "accept",
            &group.join("source"),
            &fixture.0,
            &expected,
            &baseline,
            &name,
        );
        let events = fs_read(&group.join("memory.events"));
        assert!(events.lines().any(|s| s == "oom 0") && events.lines().any(|s| s == "oom_kill 0"));
        assert_eq!(stamp(&source.metadata().unwrap()), before);
        assert_eq!(hash_file(&source), expected);
        for leaf in ["pressure", "source"] {
            assert!(
                fs_read(&group.join(leaf).join("cgroup.procs"))
                    .trim()
                    .is_empty()
            );
        }
        serde_json::json!({
            "status":"PASS", "scope":"actualBackupPreparationMemoryAdmissionOnly", "groupName":name,
            "rootMemoryControllerInitiallyEnabled":had_memory, "sourceBytes":BYTES, "sourceSha256":expected,
            "qaParentMemoryMax":LIMIT, "qaParentSwapMax":0, "leafMemoryMax":"max", "pressureBytes":PRESSURE,
            "observedCurrentBytes":current, "requiredFutureBytes":REQUIRED, "operatingFloorBytes":FLOOR,
            "refused":refused, "accepted":accepted, "sourceBytesUnchanged":true,
            "pressureExitedAndReaped":true, "memoryEventsRaw":events, "productLimitsModified":false,
            "coreDisabled":true, "canExecute":false, "fullTransactionMemoryBudget":false
        })
    }));
    close_pressure(&mut pressure);
    if owned {
        for leaf in ["pressure", "source"] {
            let p = group.join(leaf);
            if p.exists() {
                std::fs::remove_dir(p).unwrap();
            }
        }
        std::fs::remove_dir(&group).unwrap();
    }
    if !had_memory {
        std::fs::write(root.join("cgroup.subtree_control"), b"-memory").unwrap();
    }
    assert_eq!(
        fs_read(&root.join("cgroup.subtree_control")).trim(),
        original_controllers.trim()
    );
    let mut proof = match result {
        Ok(value) => value,
        Err(error) => std::panic::resume_unwind(error),
    };
    proof["temporaryGroupsRemoved"] = true.into();
    proof["rootControllerRestored"] = true.into();
    println!("backup_preparation_memory_proof={proof}");
}
