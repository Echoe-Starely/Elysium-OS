//! Disposable-guest-only actual preparation source admission, without execution.
use super::{tests::Fixture, *};
use std::{
    io::{BufRead, BufReader, Read, Write},
    os::{fd::AsRawFd, unix::process::CommandExt},
    process::{Child, Command, Stdio},
};
const TEST: &str = "package_candidate_script_policy::preparation_memory_tests::actual_policy_source_pressure_refuses_and_readmits";
const MODE: &str = "ELYSIUM_POLICY_PREPARATION_MEMORY_MODE";
const DATABASE: usize = 32 * 1024 * 1024;
const LIMIT: u64 = 256 * 1024 * 1024;
const PRESSURE: usize = 128 * 1024 * 1024;
const REQUIRED: u64 = 128 * 1024 * 1024;
fn number(path: &Path) -> u64 {
    std::fs::read_to_string(path)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}
fn command(mode: &str, group: &Path, root: &Path, sha: &str, name: &str) -> Command {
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
        .env("ELYSIUM_POLICY_PREPARATION_ROOT", root)
        .env("ELYSIUM_POLICY_PREPARATION_SHA", sha)
        .env("ELYSIUM_POLICY_PREPARATION_GROUP", name);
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
fn source_probe(mode: &str, group: &Path, root: &Path, sha: &str, name: &str) -> serde_json::Value {
    let output = command(mode, group, root, sha, name).output().unwrap();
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
        .filter_map(|line| {
            line.split_once("policy_preparation_source_probe=")
                .map(|(_, value)| value)
        })
        .collect();
    assert_eq!(rows.len(), 1);
    serde_json::from_str(rows[0]).unwrap()
}
fn close_pressure(child: &mut Option<Child>) {
    if let Some(mut value) = child.take() {
        drop(value.stdin.take());
        value.wait().unwrap();
    }
}
#[test]
#[ignore = "requires a disposable OpenWrt guest and its actual memory controller"]
fn actual_policy_source_pressure_refuses_and_readmits() {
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
        println!("policy_preparation_pressure_ready");
        std::io::stdout().flush().unwrap();
        let mut stop = [0];
        assert_eq!(std::io::stdin().read(&mut stop).unwrap(), 0);
        std::hint::black_box(&bytes);
        return;
    }
    if matches!(std::env::var(MODE).as_deref(), Ok("refuse" | "accept")) {
        let refuse = std::env::var(MODE).as_deref() == Ok("refuse");
        let root = PathBuf::from(std::env::var_os("ELYSIUM_POLICY_PREPARATION_ROOT").unwrap());
        let expected = std::env::var("ELYSIUM_POLICY_PREPARATION_SHA").unwrap();
        let name = std::env::var("ELYSIUM_POLICY_PREPARATION_GROUP").unwrap();
        assert!(
            name.starts_with("elysium-policy-prepare-qa-")
                && name.rsplit('-').next().unwrap().parse::<u32>().unwrap() > 1
        );
        let membership = std::fs::read_to_string("/proc/self/cgroup").unwrap();
        assert_eq!(membership.trim(), format!("0::/{name}/source"));
        let group = Path::new("/sys/fs/cgroup").join(&name);
        assert_eq!(number(&group.join("memory.max")), LIMIT);
        assert_eq!(number(&group.join("memory.swap.max")), 0);
        assert_eq!(
            std::fs::read_to_string(group.join("source/memory.max"))
                .unwrap()
                .trim(),
            "max"
        );
        let plan: Plan =
            serde_json::from_slice(&std::fs::read(root.join("plan.json")).unwrap()).unwrap();
        let inputs = Inputs::capture(&root, &plan, vec![]).unwrap();
        let source = File::open(root.join("lib/apk/db/installed")).unwrap();
        let before = stamp(&source.metadata().unwrap());
        assert_eq!(source.metadata().unwrap().len(), DATABASE as u64);
        let mut available_heap = Vec::<u8>::new();
        available_heap.try_reserve_exact(DATABASE).unwrap(); // Address-space failure is not this case.
        drop(available_heap);
        let used = number(&group.join("memory.current"));
        let global_available = std::fs::read_to_string("/proc/meminfo")
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("MemAvailable:"))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            * 1024;
        assert!(global_available >= REQUIRED);
        assert!(used < LIMIT);
        if refuse {
            assert!(LIMIT - used < REQUIRED);
        } else {
            assert!(LIMIT - used >= REQUIRED);
        }
        let handles = std::fs::read_dir("/proc/self/fd").unwrap().count();
        let result = WorkerPolicy::snapshot(&root, &plan, &"b".repeat(64), &inputs, vec![]);
        let (captured, errno) = match result {
            Ok(value) => {
                assert!(!refuse);
                assert_eq!(value.report().database_sha256, expected);
                drop(value);
                (true, None)
            }
            Err(error) => {
                assert!(refuse);
                assert_eq!(error.raw_os_error(), Some(libc::ENOMEM));
                (false, error.raw_os_error())
            }
        };
        assert_eq!(std::fs::read_dir("/proc/self/fd").unwrap().count(), handles);
        assert_eq!(stamp(&source.metadata().unwrap()), before);
        println!(
            "policy_preparation_source_probe={}",
            serde_json::json!({"scope":"actualPolicyPreparationSourceOnly","captured":captured,"errno":errno,"pid":std::process::id(),"membership":membership.trim(),"databaseBytes":DATABASE,"databaseSha256":expected,"parentMemoryMax":LIMIT,"leafMemoryMax":"max","observedCurrentBytes":used,"globalAvailableBytes":global_available,"requiredFutureBytes":REQUIRED,"addressSpaceAllocationPossible":true,"handlesUnchanged":true,"sourceMetadataUnchanged":true,"canExecute":false})
        );
        return;
    }
    let parent = std::env::var_os("ELYSIUM_POLICY_TEST_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let fixture = Fixture::under(&parent, "preparation-admission");
    let database_path = fixture.root.join("lib/apk/db/installed");
    let mut bytes = std::fs::read(&database_path).unwrap();
    bytes.extend_from_slice(b"Z:");
    bytes.resize(DATABASE - 1, b'a');
    bytes.push(b'\n');
    let expected = hash(&bytes);
    std::fs::write(&database_path, &bytes).unwrap();
    drop(bytes);
    let original = fixture.capture().unwrap();
    assert_eq!(original.report().database_sha256, expected);
    drop(original);
    let root = Path::new("/sys/fs/cgroup");
    let original_controllers =
        std::fs::read_to_string(root.join("cgroup.subtree_control")).unwrap();
    let had_memory = original_controllers
        .split_whitespace()
        .any(|s| s == "memory");
    let name = format!("elysium-policy-prepare-qa-{}", std::process::id());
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
                &fixture.root,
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
            if line.contains("policy_preparation_pressure_ready") {
                break;
            }
        }
        let current = number(&group.join("memory.current"));
        assert!(current >= PRESSURE as u64 && current < LIMIT && LIMIT - current < REQUIRED);
        let refused = source_probe(
            "refuse",
            &group.join("source"),
            &fixture.root,
            &expected,
            &name,
        );
        drop(pressure.as_mut().unwrap().stdin.take());
        assert!(pressure.as_mut().unwrap().wait().unwrap().success());
        pressure = None;
        drop(ready);
        let accepted = source_probe(
            "accept",
            &group.join("source"),
            &fixture.root,
            &expected,
            &name,
        );
        let events = std::fs::read_to_string(group.join("memory.events")).unwrap();
        assert!(events.lines().any(|s| s == "oom 0") && events.lines().any(|s| s == "oom_kill 0"));
        for leaf in ["pressure", "source"] {
            assert!(
                std::fs::read_to_string(group.join(leaf).join("cgroup.procs"))
                    .unwrap()
                    .trim()
                    .is_empty()
            );
        }
        serde_json::json!({"status":"PASS","scope":"actualPolicyPreparationMemoryAdmissionOnly","groupName":name,"rootMemoryControllerInitiallyEnabled":had_memory,"databaseBytes":DATABASE,"databaseSha256":expected,"qaParentMemoryMax":LIMIT,"qaParentSwapMax":0,"leafMemoryMax":"max","pressureBytes":PRESSURE,"observedCurrentBytes":current,"requiredFutureBytes":REQUIRED,"refused":refused,"accepted":accepted,"pressureExitedAndReaped":true,"memoryEventsRaw":events,"productLimitsModified":false,"canExecute":false,"fullTransactionMemoryBudget":false})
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
        std::fs::read_to_string(root.join("cgroup.subtree_control"))
            .unwrap()
            .trim(),
        original_controllers.trim()
    );
    let mut proof = match result {
        Ok(value) => value,
        Err(error) => std::panic::resume_unwind(error),
    };
    proof["temporaryGroupsRemoved"] = true.into();
    proof["rootControllerRestored"] = true.into();
    println!("policy_preparation_memory_proof={proof}");
}
