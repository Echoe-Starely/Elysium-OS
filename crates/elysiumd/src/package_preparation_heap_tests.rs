//! Test-only real-entry allocation failure driver; no production interface.
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, Metadata},
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
fn stamp(m: &Metadata) -> (u64, u64, u64, u64, u32, u32, u32, i64, i64, i64, i64) {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.nlink(),
        m.mode(),
        m.uid(),
        m.gid(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
pub(crate) fn verify<T>(
    test: &'static str,
    scope: &'static str,
    prepare: impl FnOnce(&Path) -> (T, PathBuf, &'static str),
    snapshot: impl Fn(&Path) -> io::Result<(u64, String)>,
) {
    const MODE: &str = "ELYSIUM_TEST_PREPARATION_HEAP_CASE";
    if std::env::var(MODE).as_deref() != Ok(test) {
        let parent = std::env::var_os("ELYSIUM_PREPARATION_HEAP_TEST_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let (_fixture, root, source) = prepare(&parent);
        let mut file = File::open(root.join(source.trim_start_matches('/'))).unwrap();
        let bytes = file.metadata().unwrap().len();
        assert_eq!(bytes, 7 * 1024 * 1024);
        let mut sha = Sha256::new();
        let mut buffer = [0; 8192];
        loop {
            let n = file.read(&mut buffer).unwrap();
            if n == 0 {
                break;
            }
            sha.update(&buffer[..n]);
        }
        let expected = format!("{:x}", sha.finalize());
        let original = snapshot(&root).unwrap(); // Prove legal input before imposing the limit.
        assert_eq!(original, (bytes, expected.clone()));
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([test, "--exact", "--nocapture", "--test-threads=1"])
            .env(MODE, test)
            .env("ELYSIUM_TEST_PREPARATION_HEAP_ROOT", &root)
            .env("ELYSIUM_TEST_PREPARATION_HEAP_SOURCE", source)
            .env("ELYSIUM_TEST_PREPARATION_HEAP_BYTES", bytes.to_string())
            .env("ELYSIUM_TEST_PREPARATION_HEAP_SHA", expected)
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
        assert!(text.contains("preparation_heap_refusal_proof="));
        print!("{text}");
        return;
    }
    let root = PathBuf::from(std::env::var_os("ELYSIUM_TEST_PREPARATION_HEAP_ROOT").unwrap());
    let source = std::env::var("ELYSIUM_TEST_PREPARATION_HEAP_SOURCE").unwrap();
    let bytes: usize = std::env::var("ELYSIUM_TEST_PREPARATION_HEAP_BYTES")
        .unwrap()
        .parse()
        .unwrap();
    let expected = std::env::var("ELYSIUM_TEST_PREPARATION_HEAP_SHA").unwrap();
    let file = File::open(root.join(source.trim_start_matches('/'))).unwrap();
    let before = stamp(&file.metadata().unwrap());
    let core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
    let stat = fs::read_to_string("/proc/self/statm").unwrap();
    let pages: u64 = stat.split_whitespace().next().unwrap().parse().unwrap();
    let maximum = pages * unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64 + 4 * 1024 * 1024;
    drop(stat);
    let limit = libc::rlimit {
        rlim_cur: maximum,
        rlim_max: maximum,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
    let mut impossible = Vec::<u8>::new();
    assert!(impossible.try_reserve_exact(bytes).is_err());
    let handles = fs::read_dir("/proc/self/fd").unwrap().count();
    let error = snapshot(&root).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ENOMEM));
    assert_eq!(fs::read_dir("/proc/self/fd").unwrap().count(), handles);
    assert_eq!(stamp(&file.metadata().unwrap()), before);
    println!(
        "preparation_heap_refusal_proof={}",
        serde_json::json!({
            "status":"PASS","scope":scope,"test":test,"source":source,"sourceBytes":bytes,
            "sourceSha256":expected,"extraAddressSpace":4194304u64,"addressSpaceLimit":maximum,
            "wholeSourceAllocationRefused":true,"errno":libc::ENOMEM,"originalSnapshot":true,
            "processSurvived":true,"handlesUnchanged":true,"sourceMetadataUnchanged":true,
            "coreDisabled":true,"canExecute":false,"fullTransactionMemoryBudget":false
        })
    );
}

// Disposable guest only. This driver invokes an original concrete capture.
pub(crate) fn verify_physical<T>(
    test: &'static str,
    scope: &'static str,
    prepare: impl FnOnce(&Path) -> (T, PathBuf, &'static str),
    snapshot: impl Fn(&Path) -> io::Result<(u64, String)>,
) {
    verify_physical_source::<T, { 7 * 1024 * 1024 }, { 78 * 1024 * 1024 + 8192 }>(
        test, scope, prepare, snapshot,
    );
}
pub(crate) fn verify_streamed_physical<T>(
    test: &'static str,
    scope: &'static str,
    prepare: impl FnOnce(&Path) -> (T, PathBuf, &'static str),
    snapshot: impl Fn(&Path) -> io::Result<(u64, String)>,
) {
    verify_physical_source::<T, { 1024 * 1024 }, { 66 * 1024 * 1024 + 8192 }>(
        test, scope, prepare, snapshot,
    );
}
pub(crate) fn verify_runtime_streamed_physical<T>(
    test: &'static str,
    scope: &'static str,
    prepare: impl FnOnce(&Path) -> (T, PathBuf, &'static str),
    snapshot: impl Fn(&Path) -> io::Result<(u64, String)>,
) {
    assert_eq!(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }, 4096);
    verify_physical_source::<T, { 7 * 1024 * 1024 }, { 78 * 1024 * 1024 + 8192 }>(
        test, scope, prepare, snapshot,
    );
}
fn verify_physical_source<T, const SOURCE: usize, const REQUIRED: u64>(
    test: &'static str,
    scope: &'static str,
    prepare: impl FnOnce(&Path) -> (T, PathBuf, &'static str),
    snapshot: impl Fn(&Path) -> io::Result<(u64, String)>,
) {
    use std::{
        io::{BufRead, BufReader, Write},
        os::{fd::AsRawFd, unix::process::CommandExt},
        process::{Child, Command, Stdio},
    };
    const MODE: &str = "ELYSIUM_TEST_SEALED_SOURCE_PRESSURE";
    const PRESSURE: usize = 192 * 1024 * 1024;
    const LIMIT: u64 = 256 * 1024 * 1024;
    const FLOOR: u64 = 64 * 1024 * 1024;
    fn number(path: &Path) -> u64 {
        fs::read_to_string(path).unwrap().trim().parse().unwrap()
    }
    fn resident<const BYTES: usize>(file: &File) -> usize {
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
    fn cold<const BYTES: usize>(file: &File) {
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
        assert_eq!(resident::<BYTES>(file), 0);
    }
    fn command(
        test: &str,
        mode: &str,
        group: &Path,
        root: &Path,
        source: &str,
        sha: &str,
        name: &str,
    ) -> Command {
        let member = File::options()
            .write(true)
            .open(group.join("cgroup.procs"))
            .unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                test,
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(MODE, mode)
            .env("ELYSIUM_SEALED_PRESSURE_ROOT", root)
            .env("ELYSIUM_SEALED_PRESSURE_SOURCE", source)
            .env("ELYSIUM_SEALED_PRESSURE_SHA", sha)
            .env("ELYSIUM_SEALED_PRESSURE_GROUP", name);
        unsafe {
            command.pre_exec(move || {
                loop {
                    let n = libc::write(member.as_raw_fd(), b"0".as_ptr().cast(), 1);
                    if n == 1 {
                        return Ok(());
                    }
                    let error = io::Error::last_os_error();
                    if error.kind() != io::ErrorKind::Interrupted {
                        return Err(error);
                    }
                }
            });
        }
        command
    }
    fn reap(pressure: &mut Option<Child>) {
        if let Some(mut child) = pressure.take() {
            drop(child.stdin.take());
            assert!(child.wait().unwrap().success());
        }
    }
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
        println!("sealed_source_pressure_ready");
        std::io::stdout().flush().unwrap();
        let mut stop = [0];
        assert_eq!(std::io::stdin().read(&mut stop).unwrap(), 0);
        std::hint::black_box(&bytes);
        return;
    }
    if matches!(std::env::var(MODE).as_deref(), Ok("refuse" | "accept")) {
        let refuse = std::env::var(MODE).as_deref() == Ok("refuse");
        let root = PathBuf::from(std::env::var_os("ELYSIUM_SEALED_PRESSURE_ROOT").unwrap());
        let source = std::env::var("ELYSIUM_SEALED_PRESSURE_SOURCE").unwrap();
        let expected = std::env::var("ELYSIUM_SEALED_PRESSURE_SHA").unwrap();
        let name = std::env::var("ELYSIUM_SEALED_PRESSURE_GROUP").unwrap();
        assert!(
            name.starts_with("elysium-sealed-prepare-qa-")
                && name.rsplit('-').next().unwrap().parse::<u32>().unwrap() > 1
        );
        let group = Path::new("/sys/fs/cgroup").join(&name);
        let membership = fs::read_to_string("/proc/self/cgroup").unwrap();
        assert_eq!(membership.trim(), format!("0::/{name}/source"));
        assert_eq!(number(&group.join("memory.max")), LIMIT);
        assert_eq!(number(&group.join("memory.swap.max")), 0);
        assert_eq!(
            fs::read_to_string(group.join("source/memory.max"))
                .unwrap()
                .trim(),
            "max"
        );
        let file = File::open(root.join(source.trim_start_matches('/'))).unwrap();
        let before = stamp(&file.metadata().unwrap());
        assert_eq!(before.2, SOURCE as u64);
        assert_eq!(resident::<SOURCE>(&file), 0);
        let mut space = Vec::<u8>::new();
        space.try_reserve_exact(SOURCE).unwrap();
        drop(space);
        let current = number(&group.join("memory.current"));
        let global = fs::read_to_string("/proc/meminfo")
            .unwrap()
            .lines()
            .find_map(|s| s.strip_prefix("MemAvailable:"))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            * 1024;
        assert!(global >= REQUIRED && current < LIMIT);
        if refuse {
            assert!(LIMIT - current < FLOOR);
        } else {
            assert!(LIMIT - current >= REQUIRED);
        }
        let handles = fs::read_dir("/proc/self/fd").unwrap().count();
        let (captured, errno) = match snapshot(&root) {
            Ok(value) => {
                assert!(!refuse);
                assert_eq!(value, (SOURCE as u64, expected.clone()));
                (true, None)
            }
            Err(error) => {
                assert!(refuse);
                assert_eq!(error.raw_os_error(), Some(libc::ENOMEM));
                assert_eq!(resident::<SOURCE>(&file), 0);
                (false, error.raw_os_error())
            }
        };
        assert_eq!(fs::read_dir("/proc/self/fd").unwrap().count(), handles);
        assert_eq!(stamp(&file.metadata().unwrap()), before);
        assert_eq!(
            stamp(&fs::metadata(root.join(source.trim_start_matches('/'))).unwrap()),
            before
        );
        println!(
            "sealed_source_admission_probe={}",
            serde_json::json!({
                "scope":scope, "captured":captured, "errno":errno, "source":source, "sourceBytes":SOURCE,
                "sourceSha256":expected, "membership":membership.trim(), "pid":std::process::id(),
                "parentMemoryMax":LIMIT, "leafMemoryMax":"max", "observedCurrentBytes":current,
                "globalAvailableBytes":global, "requiredFutureBytes":REQUIRED, "operatingFloorBytes":FLOOR,
                "addressSpaceAllocationPossible":true, "sourceInitiallyCold":true, "sourceUnreadOnRefusal":refuse,
                "handlesUnchanged":true, "sourceMetadataUnchanged":true, "canExecute":false
            })
        );
        return;
    }
    let parent = std::env::var_os("ELYSIUM_PREPARATION_HEAP_TEST_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let (_fixture, root_path, source_path) = prepare(&parent);
    let mut file = File::open(root_path.join(source_path.trim_start_matches('/'))).unwrap();
    assert_eq!(file.metadata().unwrap().len(), SOURCE as u64);
    let mut hash = Sha256::new();
    let mut buffer = [0; 8192];
    loop {
        let n = file.read(&mut buffer).unwrap();
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    let expected = format!("{:x}", hash.finalize());
    assert_eq!(
        snapshot(&root_path).unwrap(),
        (SOURCE as u64, expected.clone())
    );
    let before = stamp(&file.metadata().unwrap());
    cold::<SOURCE>(&file);
    let cgroup = Path::new("/sys/fs/cgroup");
    let controllers = fs::read_to_string(cgroup.join("cgroup.subtree_control")).unwrap();
    let had_memory = controllers.split_whitespace().any(|s| s == "memory");
    let name = format!("elysium-sealed-prepare-qa-{}", std::process::id());
    let group = cgroup.join(&name);
    assert!(!group.exists());
    let mut owned = false;
    let mut pressure = None;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !had_memory {
            fs::write(cgroup.join("cgroup.subtree_control"), b"+memory").unwrap();
        }
        fs::create_dir(&group).unwrap();
        owned = true;
        fs::write(group.join("memory.max"), LIMIT.to_string()).unwrap();
        fs::write(group.join("memory.swap.max"), b"0").unwrap();
        fs::write(group.join("cgroup.subtree_control"), b"+memory").unwrap();
        for leaf in ["pressure", "source"] {
            fs::create_dir(group.join(leaf)).unwrap();
        }
        pressure = Some(
            command(
                test,
                "pressure",
                &group.join("pressure"),
                &root_path,
                source_path,
                &expected,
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
            if line.contains("sealed_source_pressure_ready") {
                break;
            }
        }
        let current = number(&group.join("memory.current"));
        assert!(current >= PRESSURE as u64 && current < LIMIT && LIMIT - current < FLOOR);
        let mut probes = Vec::new();
        for mode in ["refuse", "accept"] {
            if mode == "accept" {
                reap(&mut pressure);
                cold::<SOURCE>(&file);
            }
            let output = command(
                test,
                mode,
                &group.join("source"),
                &root_path,
                source_path,
                &expected,
                &name,
            )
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
                    s.split_once("sealed_source_admission_probe=")
                        .map(|(_, v)| v)
                })
                .collect();
            assert_eq!(rows.len(), 1);
            probes.push(serde_json::from_str::<serde_json::Value>(rows[0]).unwrap());
        }
        drop(ready);
        let events = fs::read_to_string(group.join("memory.events")).unwrap();
        assert!(events.lines().any(|s| s == "oom 0") && events.lines().any(|s| s == "oom_kill 0"));
        assert_eq!(stamp(&file.metadata().unwrap()), before);
        for leaf in ["pressure", "source"] {
            assert!(
                fs::read_to_string(group.join(leaf).join("cgroup.procs"))
                    .unwrap()
                    .trim()
                    .is_empty()
            );
        }
        serde_json::json!({"status":"PASS","scope":scope,"test":test,"source":source_path,"sourceBytes":SOURCE,
            "sourceSha256":expected,"qaParentMemoryMax":LIMIT,"qaParentSwapMax":0,"leafMemoryMax":"max",
            "pressureBytes":PRESSURE,"requiredFutureBytes":REQUIRED,"operatingFloorBytes":FLOOR,
            "observedCurrentBytes":current,"refused":probes[0],"accepted":probes[1],
            "pressureExitedAndReaped":true,"memoryEventsRaw":events,"coreDisabled":true,
            "productLimitsModified":false,"canExecute":false,"fullTransactionMemoryBudget":false})
    }));
    reap(&mut pressure);
    if owned {
        for leaf in ["pressure", "source"] {
            let p = group.join(leaf);
            if p.exists() {
                fs::remove_dir(p).unwrap();
            }
        }
        fs::remove_dir(&group).unwrap();
    }
    if !had_memory {
        fs::write(cgroup.join("cgroup.subtree_control"), b"-memory").unwrap();
    }
    assert_eq!(
        fs::read_to_string(cgroup.join("cgroup.subtree_control"))
            .unwrap()
            .trim(),
        controllers.trim()
    );
    let mut proof = match result {
        Ok(value) => value,
        Err(error) => std::panic::resume_unwind(error),
    };
    proof["temporaryGroupsRemoved"] = true.into();
    proof["rootControllerRestored"] = true.into();
    println!("sealed_source_admission_proof={proof}");
}

// Test-only concrete-entry DATA observation. The fixture is never executed.
pub(crate) fn verify_streamed_data<T>(
    test: &'static str,
    scope: &'static str,
    expect_capture: bool,
    prepare: impl FnOnce(&Path) -> (T, PathBuf, &'static str),
    snapshot: impl Fn(&Path) -> io::Result<(u64, String)>,
) {
    use std::io::{Seek, SeekFrom};
    const MODE: &str = "ELYSIUM_TEST_TOOL_CAPTURE_DATA";
    const SIZE: usize = 7 * 1024 * 1024;
    if std::env::var(MODE).as_deref() != Ok(test) {
        let (_fixture, root, source) = prepare(&std::env::temp_dir());
        let mut file = File::open(root.join(source.trim_start_matches('/'))).unwrap();
        let mut digest = Sha256::new();
        let mut buffer = [0u8; 8192];
        assert_eq!(file.metadata().unwrap().len(), SIZE as u64);
        loop {
            let n = file.read(&mut buffer).unwrap();
            if n == 0 {
                break;
            }
            digest.update(&buffer[..n]);
        }
        let expected = format!("{:x}", digest.finalize());
        assert_eq!(snapshot(&root).unwrap(), (SIZE as u64, expected.clone()));
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([test, "--exact", "--nocapture", "--test-threads=1"])
            .env(MODE, test)
            .env("ELYSIUM_TEST_TOOL_ROOT", &root)
            .env("ELYSIUM_TEST_TOOL_SOURCE", source)
            .env("ELYSIUM_TEST_TOOL_SHA", expected)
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
        assert!(text.contains("tool_capture_data_proof="));
        print!("{text}");
        return;
    }
    let root = PathBuf::from(std::env::var_os("ELYSIUM_TEST_TOOL_ROOT").unwrap());
    let source = std::env::var("ELYSIUM_TEST_TOOL_SOURCE").unwrap();
    let expected = std::env::var("ELYSIUM_TEST_TOOL_SHA").unwrap();
    let mut file = File::open(root.join(source.trim_start_matches('/'))).unwrap();
    let before = stamp(&file.metadata().unwrap());
    file.seek(SeekFrom::Start(7)).unwrap();
    assert_eq!(
        unsafe {
            libc::setrlimit(
                libc::RLIMIT_CORE,
                &libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                },
            )
        },
        0
    );
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
    let mut as_before = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut as_before) },
        0
    );
    let vm_data: u64 = fs::read_to_string("/proc/self/status")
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
    let maximum = vm_data + 4 * 1024 * 1024;
    assert_eq!(
        unsafe {
            libc::setrlimit(
                libc::RLIMIT_DATA,
                &libc::rlimit {
                    rlim_cur: maximum,
                    rlim_max: maximum,
                },
            )
        },
        0
    );
    let mut impossible = Vec::<u8>::new();
    assert!(impossible.try_reserve_exact(SIZE).is_err());
    let handles = fs::read_dir("/proc/self/fd").unwrap().count();
    let maps = fs::read_to_string("/proc/self/maps")
        .unwrap()
        .lines()
        .count();
    let outcome = snapshot(&root);
    let errno = if expect_capture {
        assert_eq!(outcome.unwrap(), (SIZE as u64, expected.clone()));
        0
    } else {
        let error = outcome.unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOMEM));
        libc::ENOMEM
    };
    assert_eq!(fs::read_dir("/proc/self/fd").unwrap().count(), handles);
    assert_eq!(
        fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .count(),
        maps
    );
    assert_eq!(stamp(&file.metadata().unwrap()), before);
    assert_eq!(file.stream_position().unwrap(), 7);
    let mut as_after = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut as_after) },
        0
    );
    assert_eq!(
        (as_before.rlim_cur, as_before.rlim_max),
        (as_after.rlim_cur, as_after.rlim_max)
    );
    println!(
        "tool_capture_data_proof={}",
        serde_json::json!({
            "status":"PASS","scope":scope,"sourceBytes":SIZE,"sourceSha256":expected,
            "extraDataBytes":4194304,"wholeHeapAllocationRefused":true,"captured":expect_capture,"errno":errno,
            "handlesUnchanged":true,"mappingsUnchanged":true,"sourceMetadataUnchanged":true,
            "observerOffsetUnchanged":true,"addressSpaceLimitUnchanged":true,"coreDisabled":true,
            "fixtureExecuted":false,"physicalMemoryPeakMeasured":false,"fullTransactionMemoryBudget":false
        })
    );
}
