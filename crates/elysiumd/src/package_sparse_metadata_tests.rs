//! Sparse metadata is refused by the actual worker before library expansion.
use super::{Inputs, Plan, WorkerPolicy, stamp, tests::Fixture};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read, io::Write, path::Path, path::PathBuf};

const TEST: &str = "package_candidate_script_policy::sparse_memory_tests::sparse_archive_refuses_under_four_mib_data_limit";
const EXTENSIONS: usize = 60_000;
const BLOCKS: usize = EXTENSIONS * 21;
const DECODED: usize = 512 + EXTENSIONS * 512 + 1024;
const EXTRA: u64 = 4 * 1024 * 1024;

fn file_hash(path: &Path) -> String {
    let mut source = File::open(path).unwrap();
    let mut digest = Sha256::new();
    let mut scratch = [0; 8192];
    loop {
        let count = source.read(&mut scratch).unwrap();
        if count == 0 {
            break;
        }
        digest.update(&scratch[..count]);
    }
    format!("{:x}", digest.finalize())
}
fn limit(resource: u32) -> libc::rlimit {
    let mut value = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(unsafe { libc::getrlimit(resource as _, &mut value) }, 0);
    value
}
fn same_limit(left: libc::rlimit, right: libc::rlimit) -> bool {
    left.rlim_cur == right.rlim_cur && left.rlim_max == right.rlim_max
}

#[test]
fn sparse_archive_refuses_under_four_mib_data_limit() {
    const ROOT: &str = "ELYSIUM_SPARSE_DATA_ROOT";
    if let Some(root) = std::env::var_os(ROOT) {
        let root = PathBuf::from(root);
        let plan: Plan =
            serde_json::from_slice(&std::fs::read(root.join("plan.json")).unwrap()).unwrap();
        let inputs = Inputs::capture(&root, &plan, vec![]).unwrap();
        let paths =
            ["installed", "scripts.tar.gz", "triggers"].map(|n| root.join("lib/apk/db").join(n));
        let before = paths
            .each_ref()
            .map(|p| (stamp(&std::fs::metadata(p).unwrap()), file_hash(p)));
        let compressed_bytes = before[1].0.2;
        assert!(compressed_bytes < 16 * 1024 * 1024);
        let core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
        let address_space = limit(libc::RLIMIT_AS as _);
        let original_data = limit(libc::RLIMIT_DATA as _);
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let data = status
            .lines()
            .find_map(|l| l.strip_prefix("VmData:"))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            * 1024;
        drop(status);
        let imposed = libc::rlimit {
            rlim_cur: (data + EXTRA).min(original_data.rlim_cur),
            rlim_max: original_data.rlim_max,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_DATA, &imposed) }, 0);
        let mut impossible = Vec::<u8>::new();
        assert!(impossible.try_reserve_exact(8 * 1024 * 1024).is_err());
        let handles = std::fs::read_dir("/proc/self/fd").unwrap().count();
        let result = WorkerPolicy::snapshot(&root, &plan, &"b".repeat(64), &inputs, vec![]);
        assert_eq!(
            result.err().unwrap().to_string(),
            "unsupportedScriptArchiveEntry"
        );
        assert_eq!(std::fs::read_dir("/proc/self/fd").unwrap().count(), handles);
        let after = paths
            .each_ref()
            .map(|p| (stamp(&std::fs::metadata(p).unwrap()), file_hash(p)));
        assert_eq!(before, after);
        assert!(same_limit(address_space, limit(libc::RLIMIT_AS as _)));
        assert!(same_limit(imposed, limit(libc::RLIMIT_DATA as _)));
        assert!(same_limit(core, limit(libc::RLIMIT_CORE as _)));
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE) }, 0);
        // Restore only after snapshot and bounded-buffer source/FD checks.
        assert_eq!(
            unsafe { libc::setrlimit(libc::RLIMIT_DATA, &original_data) },
            0
        );
        println!(
            "sparse_policy_data_proof={}",
            serde_json::json!({
                "status":"PASS", "scope":"originalWorkerPolicySparseDataLimitOnly",
                "compressedBytes":compressed_bytes, "decodedBytes":DECODED,
                "archiveSha256":before[1].1, "extendedHeaders":EXTENSIONS,
                "sparseBlocks":BLOCKS, "physicalBodyBytes":0, "logicalBytes":BLOCKS,
                "extraDataBytes":EXTRA, "error":"unsupportedScriptArchiveEntry",
                "largeAllocationRefused":true, "originalWorkerPolicySnapshot":true,
                "sourceMetadataAndHashesUnchanged":true, "handlesUnchanged":true,
                "addressSpaceLimitUnchanged":true, "coreDisabled":true,
                "dataLimitRestoredAfterSnapshotAndSourceChecks":true,
                "fixtureExecuted":false, "physicalPeakMeasured":false,
                "fullTransactionMemoryBudget":false, "canExecute":false
            })
        );
        return;
    }
    let parent = std::env::var_os("ELYSIUM_POLICY_TEST_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let fixture = Fixture::under(&parent, "sparse-data");
    let path = fixture.root.join("lib/apk/db/scripts.tar.gz");
    let mut gzip =
        flate2::write::GzEncoder::new(File::create(path).unwrap(), flate2::Compression::default());
    let mut header = tar::Header::new_gnu();
    header
        .set_path(format!("demo-1-r1.X1{}.pre-deinstall", "01".repeat(20)))
        .unwrap();
    header.set_entry_type(tar::EntryType::new(b'S'));
    header.set_size(0);
    header.set_mode(0o755);
    header.as_gnu_mut().unwrap().set_is_extended(true);
    header.as_gnu_mut().unwrap().set_real_size(BLOCKS as u64);
    header.set_cksum();
    gzip.write_all(header.as_bytes()).unwrap();
    for block in 0..EXTENSIONS {
        let mut extension = tar::GnuExtSparseHeader::new();
        for (index, sparse) in extension.sparse.iter_mut().enumerate() {
            sparse.set_offset((block * 21 + index + 1) as u64);
            sparse.set_length(0);
        }
        extension.set_is_extended(block + 1 < EXTENSIONS);
        gzip.write_all(extension.as_bytes()).unwrap();
    }
    gzip.write_all(&[0; 1024]).unwrap();
    gzip.finish().unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
        .env(ROOT, &fixture.root)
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
    assert_eq!(text.matches("sparse_policy_data_proof=").count(), 1);
    print!("{text}");
}
