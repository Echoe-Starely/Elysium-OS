//! Disposable-guest-only cold-loop WorkerPolicy::snapshot observation.
use super::{tests::Fixture, *};
use std::{io::Write, os::unix::fs::PermissionsExt};

const MODE: &str = "ELYSIUM_POLICY_LOOP_MODE";
const DATABASE: usize = 32 * 1024 * 1024;
const FLOOR: u64 = 64 * 1024 * 1024;

fn required_root() -> PathBuf {
    let p = PathBuf::from(std::env::var_os("ELYSIUM_POLICY_LOOP_ROOT").unwrap());
    assert!(p.is_absolute() && p.starts_with("/root/package-policy-loop-probe/"));
    assert_ne!(p, Path::new("/"));
    p
}
fn number(f: &File) -> u64 {
    let mut bytes = [0; 64];
    let n = f.read_at(&mut bytes, 0).unwrap();
    std::str::from_utf8(&bytes[..n])
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}
fn handles() -> usize {
    std::fs::read_dir("/proc/self/fd").unwrap().count()
}
fn expected_hash() -> String {
    let header = format!("P:demo\nV:1-r1\nA:all\nC:X1{}\nZ:", "01".repeat(20));
    let mut h = Sha256::new();
    h.update(header.as_bytes());
    let block = [b'a'; 8192];
    let mut remaining = DATABASE - header.len() - 1;
    while remaining != 0 {
        let count = remaining.min(block.len());
        h.update(&block[..count]);
        remaining -= count;
    }
    h.update(b"\n");
    format!("{:x}", h.finalize())
}
fn hash_source(file: &File) -> String {
    let mut h = Sha256::new();
    let mut offset = 0;
    let mut block = [0; 8192];
    while offset < DATABASE as u64 {
        let count = block.len().min((DATABASE as u64 - offset) as usize);
        file.read_exact_at(&mut block[..count], offset).unwrap();
        h.update(&block[..count]);
        offset += count as u64;
    }
    let mut extra = [0];
    assert_eq!(file.read_at(&mut extra, offset).unwrap(), 0);
    format!("{:x}", h.finalize())
}
#[test]
#[ignore = "requires a disposable OpenWrt guest, an owned loop fixture and memory controller"]
fn actual_policy_snapshot_from_cold_buffered_loop_records_ancestor_floor() {
    assert_eq!(
        std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref(),
        Ok("disposable-qemu")
    );
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
    let root = required_root();
    let mode = std::env::var(MODE).unwrap();
    if mode == "setup" {
        assert!(!root.join("fixture").exists());
        let f = Fixture::under(&root, "cold-loop");
        let database = f.root.join("lib/apk/db/installed");
        let mut bytes = std::fs::read(&database).unwrap();
        bytes.extend_from_slice(b"Z:");
        bytes.resize(DATABASE - 1, b'a');
        bytes.push(b'\n');
        assert_eq!(hash(&bytes), expected_hash());
        let mut output = File::options()
            .write(true)
            .truncate(true)
            .open(&database)
            .unwrap();
        output.write_all(&bytes).unwrap();
        output.sync_all().unwrap();
        drop(output);
        drop(bytes);
        let policy = f.capture().unwrap();
        assert_eq!(policy.report().database_sha256, expected_hash());
        assert!(!policy.report().can_execute);
        drop(policy);
        std::fs::rename(&f.root, root.join("fixture")).unwrap();
        // The C owner deletes this exact private tree after both exec children.
        std::mem::forget(f);
        println!(
            "policy_loop_fixture_prepared={}",
            serde_json::json!({"databaseBytes":DATABASE,"databaseSha256":expected_hash(),"actualSnapshotValidatedBeforeColdEviction":true})
        );
        return;
    }
    if mode == "cleanup" {
        assert!(root.join("fixture").is_dir());
        std::fs::remove_dir_all(root.join("fixture")).unwrap();
        return;
    }
    assert_eq!(mode, "sample");
    let variant = std::env::var("ELYSIUM_POLICY_LOOP_VARIANT").unwrap();
    let group = PathBuf::from(std::env::var_os("ELYSIUM_POLICY_LOOP_PARENT").unwrap());
    assert!(
        group.starts_with("/sys/fs/cgroup")
            && group
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("ely-policy-loop-")
    );
    let membership = std::fs::read_to_string("/proc/self/cgroup").unwrap();
    assert_eq!(
        membership.trim(),
        format!(
            "0::/{}/worker",
            group.file_name().unwrap().to_str().unwrap()
        )
    );
    let maximum = File::open(group.join("memory.max")).unwrap();
    let limit = number(&maximum);
    assert_eq!(
        limit,
        match variant.as_str() {
            "case144" => 144 * 1024 * 1024,
            "case160" => 160 * 1024 * 1024,
            "case384" => 384 * 1024 * 1024,
            _ => panic!("unknown variant"),
        }
    );
    assert_eq!(
        std::fs::read_to_string(group.join("worker/memory.max"))
            .unwrap()
            .trim(),
        "max"
    );
    let peak = File::open(group.join("memory.peak")).unwrap();
    let current = File::open(group.join("memory.current")).unwrap();
    let root = root.join("fixture");
    let held_root = File::open(&root).unwrap();
    let root_metadata = held_root.metadata().unwrap();
    assert_eq!(root_metadata.permissions().mode() & 0o7777, 0o700);
    assert_eq!(libc::major(root_metadata.dev()), 7);
    let plan: Plan =
        serde_json::from_slice(&std::fs::read(root.join("plan.json")).unwrap()).unwrap();
    let inputs = Inputs::capture(&root, &plan, vec![]).unwrap();
    let source = File::open(root.join("lib/apk/db/installed")).unwrap();
    assert_eq!(source.metadata().unwrap().len(), DATABASE as u64);
    let before = stamp(&source.metadata().unwrap());
    let before_handles = handles();
    let peak_before = number(&peak);
    let current_before = number(&current);
    let result = WorkerPolicy::snapshot(&root, &plan, &"b".repeat(64), &inputs, vec![]);
    let peak_after = number(&peak);
    let current_after = number(&current);
    let mut captured = false;
    let mut errno = None;
    let mut error = None;
    let mut receipt_hash = None;
    match result {
        Ok(value) => {
            assert!(!value.report().can_execute);
            receipt_hash = Some(value.report().database_sha256.clone());
            captured = true;
            drop(value);
        }
        Err(value) => {
            errno = value.raw_os_error();
            error = Some(value.to_string());
        }
    }
    assert_eq!(handles(), before_handles);
    assert_eq!(stamp(&source.metadata().unwrap()), before);
    let hash = hash_source(&source);
    assert_eq!(hash, expected_hash());
    if let Some(receipt_hash) = &receipt_hash {
        assert_eq!(*receipt_hash, hash);
    }
    assert_eq!(handles(), before_handles);
    assert_eq!(stamp(&source.metadata().unwrap()), before);
    let events = std::fs::read_to_string(group.join("memory.events")).unwrap();
    for name in ["max", "oom", "oom_kill"] {
        assert!(events.lines().any(|l| l == format!("{name} 0")));
    }
    println!(
        "policy_loop_proof={}",
        serde_json::json!({
            "status":"SAMPLE_CAPTURED_OUTCOME_UNCLASSIFIED","scope":"actualPolicySnapshotFromBufferedLoopOnly",
            "variant":variant,"sourceDevice":root_metadata.dev(),"parentMemoryMax":limit,"leafMemoryMax":"max",
            "databaseBytes":DATABASE,"databaseSha256":hash,"operatingFloorBytes":FLOOR,
            "peakBefore":peak_before,"currentBefore":current_before,"peakAfterSnapshot":peak_after,"currentAfterSnapshot":current_after,
            "minimumObservedParentHeadroom":limit.saturating_sub(peak_after),"parentPeakAboveFloorThreshold":peak_after>limit-FLOOR,
            "snapshotCompleted":captured,"snapshotErrno":errno,"snapshotError":error,"receiptDatabaseSha256":receipt_hash,
            "sourceMetadataUnchanged":true,"handlesUnchanged":true,"memoryEvents":events,"pressureInjected":false,
            "fixedObserverOverheadIncluded":true,"knownPolicySourceLayerAdmissionImplemented":true,
            "fullTransactionMemoryBudget":false,"physicalReservation":false,"canExecute":false
        })
    );
}
