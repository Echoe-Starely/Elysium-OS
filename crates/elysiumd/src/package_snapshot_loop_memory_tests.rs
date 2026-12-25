//! Test-only observation of the private shared source snapshot, never fixture execution.
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Seek, SeekFrom},
    os::unix::fs::{FileExt, MetadataExt},
    path::Path,
};
const BYTES: u64 = 8 * 1024 * 1024;
const FLOOR: u64 = 64 * 1024 * 1024;
fn number(f: &File) -> u64 {
    let mut b = [0; 64];
    let n = f.read_at(&mut b, 0).unwrap();
    std::str::from_utf8(&b[..n])
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}
fn stamp(f: &File) -> (u64, u64, u64, u32, u32, u32, i64, i64, i64, i64) {
    let m = f.metadata().unwrap();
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
fn handles() -> usize {
    fs::read_dir("/proc/self/fd").unwrap().count()
}
fn pattern_hash() -> String {
    let mut block = [0x51u8; 8192];
    block[..64].fill(0);
    block[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    block[16..18].copy_from_slice(&2u16.to_le_bytes());
    block[18..20].copy_from_slice(&62u16.to_le_bytes());
    block[32..40].copy_from_slice(&64u64.to_le_bytes());
    block[54..56].copy_from_slice(&56u16.to_le_bytes());
    block[56..58].copy_from_slice(&1u16.to_le_bytes());
    block[64..120].fill(0);
    block[64..68].copy_from_slice(&1u32.to_le_bytes());
    block[96..104].copy_from_slice(&BYTES.to_le_bytes());
    let mut h = Sha256::new();
    h.update(block);
    for _ in 1..1024 {
        h.update([0x51u8; 8192]);
    }
    format!("{:x}", h.finalize())
}
#[test]
#[ignore = "requires a disposable OpenWrt guest, private loop and memory controller"]
fn private_snapshot_source_cold_loop_observation() {
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu") {
        std::process::exit(2)
    }
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
    let args = [
        "snapshot-probe".to_string(),
        std::env::var("ELYSIUM_SNAPSHOT_VARIANT").unwrap(),
        std::env::var("ELYSIUM_SNAPSHOT_PATH").unwrap(),
        std::env::var("ELYSIUM_SNAPSHOT_GROUP").unwrap(),
        std::env::var("ELYSIUM_SNAPSHOT_PARENT").unwrap(),
    ];
    assert_eq!(args.len(), 5);
    let variant = &args[1];
    let path = Path::new(&args[2]);
    let group = Path::new(&args[3]);
    let parent = Path::new(&args[4]);
    assert!(
        path.starts_with("/root/package-snapshot-loop-probe/")
            && path.file_name().unwrap() == "runtime"
    );
    assert!(
        parent.starts_with("/sys/fs/cgroup")
            && parent
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("ely-snapshot-loop-")
    );
    assert_eq!(group, parent.join("worker"));
    assert_eq!(
        fs::read_to_string("/proc/self/cgroup").unwrap().trim(),
        format!(
            "0::/{}/worker",
            parent.file_name().unwrap().to_str().unwrap()
        )
    );
    let maximum = File::open(parent.join("memory.max")).unwrap();
    let limit = number(&maximum);
    assert_eq!(
        limit,
        match variant.as_str() {
            "case84" => 84 * 1024 * 1024,
            "case88" => 88 * 1024 * 1024,
            "case128" => 128 * 1024 * 1024,
            _ => panic!("unknown variant"),
        }
    );
    assert_eq!(
        fs::read_to_string(group.join("memory.max")).unwrap().trim(),
        "max"
    );
    let peak = File::open(parent.join("memory.peak")).unwrap();
    let current = File::open(parent.join("memory.current")).unwrap();
    let mut source = File::open(path).unwrap();
    assert_eq!(source.metadata().unwrap().len(), BYTES);
    assert_eq!(libc::major(source.metadata().unwrap().dev()), 7);
    source.seek(SeekFrom::Start(31)).unwrap();
    let offset_before = source.stream_position().unwrap();
    let before = stamp(&source);
    let count = handles();
    let expected = pattern_hash();
    let peak_before = number(&peak);
    let current_before = number(&current);
    let result = crate::package_candidate_inputs::seal_source(&source, BYTES);
    let peak_after = number(&peak);
    let current_after = number(&current);
    let mut captured = false;
    let mut errno = None;
    let mut error = None;
    match result {
        Ok((sealed, observed)) => {
            assert_eq!(observed, expected);
            use std::os::fd::AsRawFd;
            assert_eq!(
                unsafe { libc::fcntl(sealed.as_raw_fd(), libc::F_GET_SEALS) },
                libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL
            );
            let mut hash = Sha256::new();
            let mut block = [0; 8192];
            for offset in (0..BYTES).step_by(8192) {
                sealed.read_exact_at(&mut block, offset).unwrap();
                hash.update(block);
            }
            assert_eq!(format!("{:x}", hash.finalize()), expected);
            captured = true;
            drop(sealed)
        }
        Err(value) => {
            errno = value.raw_os_error();
            error = Some(value.to_string());
        }
    }
    assert_eq!(handles(), count);
    assert_eq!(stamp(&source), before);
    assert_eq!(source.stream_position().unwrap(), offset_before);
    let mut hash = Sha256::new();
    let mut block = [0; 8192];
    let mut offset = 0;
    while offset < BYTES {
        source.read_exact_at(&mut block, offset).unwrap();
        hash.update(block);
        offset += block.len() as u64;
    }
    let actual = format!("{:x}", hash.finalize());
    assert_eq!(actual, expected);
    let mut extra = [0];
    assert_eq!(source.read_at(&mut extra, BYTES).unwrap(), 0);
    assert_eq!(handles(), count);
    assert_eq!(stamp(&source), before);
    assert_eq!(source.stream_position().unwrap(), offset_before);
    let events = fs::read_to_string(parent.join("memory.events")).unwrap();
    for n in ["max", "oom", "oom_kill"] {
        assert!(events.lines().any(|l| l == format!("{n} 0")));
    }
    println!(
        "snapshot_loop_proof={}",
        json!({"status":"SAMPLE_CAPTURED_OUTCOME_UNCLASSIFIED","scope":"actualPrivateSnapshotSourceFromBufferedLoopOnly","variant":variant,"sourceDevice":before.0,"parentMemoryMax":limit,"leafMemoryMax":"max","sourceBytes":BYTES,"sourceSha256":actual,"fixtureIsSupportedElfShapeOnly":true,"fixtureExecuted":false,"sealedBytesIndependentlyVerifiedWhenCaptured":true,"isActualNativeCapture":false,"isActualLauncherCapture":false,"operatingFloorBytes":FLOOR,"peakBefore":peak_before,"currentBefore":current_before,"peakAfterCapture":peak_after,"currentAfterCapture":current_after,"minimumObservedParentHeadroom":limit.saturating_sub(peak_after),"parentPeakAboveFloorThreshold":peak_after>limit-FLOOR,"captureCompleted":captured,"captureErrno":errno,"captureError":error,"sourceMetadataUnchanged":true,"sourceOffsetUnchanged":true,"handlesUnchanged":true,"memoryEvents":events,"pressureInjected":false,"fixedObserverOverheadIncluded":true,"knownSharedSnapshotSourceLayerAdmissionImplemented":true,"fullTransactionMemoryBudget":false,"physicalReservation":false,"canExecute":false})
    );
}
