//! Canonical publication scratch only; not full producer or physical RAM peak.
use super::*;
use std::{fs, io, os::unix::process::ExitStatusExt};

fn production_missing_targets(count: usize) -> BTreeSet<String> {
    let prefix = (0..14)
        .map(|n| format!("d{n:02}-{}", "a".repeat(208)))
        .collect::<Vec<_>>()
        .join("/");
    (0..count)
        .map(|n| format!("{prefix}/f{n:04}-{}", "b".repeat(194)))
        .collect()
}
struct Sink {
    bytes: Vec<u8>,
    short: usize,
    interrupt: bool,
    zero: bool,
    stop: Option<usize>,
    flush_error: bool,
}
impl Write for Sink {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if self.interrupt {
            self.interrupt = false;
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        if self.zero {
            return Ok(0);
        }
        let left = self
            .stop
            .map_or(usize::MAX, |n| n.saturating_sub(self.bytes.len()));
        if left == 0 {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let count = input.len().min(self.short).min(left);
        self.bytes.extend_from_slice(&input[..count]);
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.flush_error {
            Err(io::Error::from_raw_os_error(libc::EIO))
        } else {
            Ok(())
        }
    }
}
fn sink() -> Sink {
    Sink {
        bytes: vec![],
        short: 37,
        interrupt: true,
        zero: false,
        stop: None,
        flush_error: false,
    }
}
#[test]
fn manifest_publication_stream_keeps_original_bytes_fallocate_sync_and_failures() {
    const TEST: &str = "package_backup::manifest_output_tests::manifest_publication_stream_keeps_original_bytes_fallocate_sync_and_failures";
    const MODE: &str = "ELYSIUM_TEST_MANIFEST_OUTPUT";
    const ROOT: &str = "ELYSIUM_TEST_MANIFEST_OUTPUT_ROOT";
    if let Ok(mode) = std::env::var(MODE) {
        let core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
        let base = std::path::PathBuf::from(std::env::var_os(ROOT).unwrap());
        let root = File::open(base.join("source")).unwrap();
        let (manifest, payloads) = collect(
            &root,
            "a".repeat(64),
            production_missing_targets(2048),
            Retention::Discard,
        )
        .unwrap();
        assert!(payloads.is_empty());
        assert_eq!(manifest.entries.len(), 2062);
        assert!(
            manifest
                .entries
                .iter()
                .all(|e| matches!(e.object, Object::Missing))
        );
        let bytes = manifest_budget::encoded_bytes(&manifest).unwrap();
        assert_eq!(bytes, 6621678);
        let expected = manifest_budget::digest(&manifest).unwrap();
        assert_eq!(
            expected,
            "c9b36b86625f73c0177b9f4a8b223f9b818fd28db6e6093eb225c568eccf398d"
        );
        let destination = directory(&base.join(format!("publish-{mode}")), true).unwrap();
        let expected_directory = attrs(&destination.metadata().unwrap());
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
        if mode == "old" {
            // Original infallible JSON output allocation; parent requires SIGABRT.
            let output = serde_json::to_vec(&manifest).unwrap();
            assert_eq!(output.len() as u64, bytes);
            panic!("Original complete JSON unexpectedly fit under the same allowance");
        }
        assert_eq!(mode, "new");
        assert_eq!(write_manifest(&destination, &manifest).unwrap(), expected);
        destination.sync_all().unwrap();
        assert_eq!(
            private_digest(&destination, "manifest.json", MAX_MANIFEST).unwrap(),
            (bytes, expected.clone())
        );
        assert_eq!(handles, fs::read_dir("/proc/self/fd").unwrap().count());
        let stored = File::open(base.join("publish-new/manifest.json")).unwrap();
        let stored_meta = stored.metadata().unwrap();
        assert_eq!(stored_meta.len(), bytes);
        assert!(stored_meta.blocks() * 512 >= bytes);
        assert_eq!(stored_meta.nlink(), 1);
        assert_eq!(stored_meta.mode() & 0o777, 0o600);
        assert_eq!(stored_meta.uid(), unsafe { libc::geteuid() });
        assert_eq!(
            unsafe { libc::setrlimit(libc::RLIMIT_AS, &original_limit) },
            0
        );
        let after = attrs(&destination.metadata().unwrap());
        assert_eq!(
            (after.mode, after.uid, after.gid),
            (
                expected_directory.mode,
                expected_directory.uid,
                expected_directory.gid
            )
        );
        let backup = Backup {
            directory: destination,
            manifest,
            digest: expected.clone(),
        };
        assert_eq!(backup.verified_receipt().unwrap().entries, 2062);
        println!(
            "manifest_output_stream_child={}",
            serde_json::json!({
                "manifestBytes":bytes,"entries":2062,"missingTargets":2048,"manifestSha256":expected,
                "extraAddressSpace":1048576,"addressSpaceLimit":maximum,
                "fixedScratchBytes":8192,"bodyPayloadBytes":0,"actualProductionCollector":true,
                "sourceReadOnly":true,"privateModeOwnerSingleLink":true,"filePhysicallyPreallocated":true,
                "fileAndDirectorySynced":true,"privateDigestReadbackMatched":true,
                "verifiedReceiptAfterOriginalLimit":true,"handlesUnchanged":true,"coreDisabled":true
            })
        );
        return;
    }
    let f = tests::Fixture::new();
    let file = File::open(f.0.join("source/etc/config")).unwrap();
    let original = attrs(&file.metadata().unwrap());
    let mut cases = 0;
    for n in 0..256 {
        let schema = 1 + n % 5;
        let mut attributes = original.clone();
        if schema >= 3 {
            attributes.extended = vec![ExtendedAttribute {
                name: "user.binary".into(),
                value: vec![0, 255, n as u8],
            }];
        }
        if schema == 5 {
            attributes.file_flags = 0x40;
        }
        let mut entries = vec![
            Entry {
                path: format!("中文-\"-{n}"),
                object: Object::File {
                    attributes,
                    bytes: 14,
                    sha256: digest(b"original\0bytes"),
                    links: if schema >= 4 { 2 } else { 1 },
                },
            },
            Entry {
                path: format!("missing-{n}"),
                object: Object::Missing,
            },
        ];
        if schema >= 2 {
            let mut attributes = original.clone();
            attributes.mode = 0o777;
            entries.push(Entry {
                path: format!("symlink-{n}"),
                object: Object::Symlink {
                    attributes,
                    target: b"../binary\xff".to_vec(),
                },
            });
        }
        if schema >= 4 {
            entries.push(Entry {
                path: format!("zalias-{n}"),
                object: Object::Hardlink {
                    target: entries[0].path.clone(),
                },
            });
        }
        let manifest = Manifest {
            schema_version: schema as u8,
            plan_sha256: "a".repeat(64),
            entries,
        };
        let old = serde_json::to_vec(&manifest).unwrap();
        let size = manifest_budget::encoded_bytes(&manifest).unwrap();
        let mut output = sink();
        let actual = manifest_budget::publish(&manifest, &mut output, size).unwrap();
        assert_eq!(output.bytes, old);
        assert_eq!(actual, digest(&old));
        assert_eq!(size, old.len() as u64);
        assert_eq!(
            manifest_budget::publish(&manifest, &mut sink(), size - 1),
            Err("invalidBackupManifest")
        );
        assert_eq!(
            manifest_budget::publish(&manifest, &mut sink(), size + 1),
            Err("invalidBackupManifest")
        );
        for failure in 0..3 {
            let mut failed = sink();
            match failure {
                0 => failed.zero = true,
                1 => failed.stop = Some(7),
                _ => failed.flush_error = true,
            }
            assert_eq!(
                manifest_budget::publish(&manifest, &mut failed, size),
                Err("backupIoFailed")
            );
        }
        cases += 1;
    }
    // Real persistent publication and readback of a legal collector-produced
    // manifest. Memory comparison narrows to its output window, not all capture.
    let mut children = vec![];
    for mode in ["old", "new"] {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
            .env(MODE, mode)
            .env(ROOT, &f.0)
            .output()
            .unwrap();
        if mode == "old" {
            assert_eq!(
                output.status.signal(),
                Some(libc::SIGABRT),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stderr).contains("memory allocation of"));
            assert!(!f.0.join("publish-old/manifest.json").exists());
            children.push(serde_json::json!({"mode":"old","signal":libc::SIGABRT,"stderrSha256":digest(&output.stderr)}));
        } else {
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let text = String::from_utf8(output.stdout).unwrap();
            let proofs: Vec<_> = text
                .lines()
                .filter_map(|l| {
                    l.split_once("manifest_output_stream_child=")
                        .map(|(_, s)| s)
                })
                .collect();
            assert_eq!(proofs.len(), 1);
            children.push(serde_json::from_str::<serde_json::Value>(proofs[0]).unwrap());
        }
    }
    let source = File::open(f.0.join("source")).unwrap();
    let backup = Backup::capture(
        &source,
        &f.0.join("full-capture"),
        "a".repeat(64),
        production_missing_targets(2048),
    )
    .unwrap();
    assert_eq!(backup.verified_receipt().unwrap().entries, 2062);
    let expected = manifest_budget::digest(&backup.manifest).unwrap();
    assert_eq!(backup.digest, expected);
    let oversized = expanded_targets(production_missing_targets(2600)).unwrap();
    let oversized_manifest = Manifest {
        schema_version: 1,
        plan_sha256: "a".repeat(64),
        entries: oversized
            .into_iter()
            .map(|path| Entry {
                path,
                object: Object::Missing,
            })
            .collect(),
    };
    let private_parent = directory(&f.0.join("oversize-output"), true).unwrap();
    assert_eq!(
        write_manifest(&private_parent, &oversized_manifest),
        Err("backupTooLarge")
    );
    assert!(!f.0.join("oversize-output/manifest.json").exists());
    assert_eq!(
        Backup::capture(
            &source,
            &f.0.join("oversize-capture"),
            "a".repeat(64),
            production_missing_targets(2600)
        )
        .err(),
        Some("backupTooLarge")
    );
    assert!(!f.0.join("oversize-capture").exists());
    println!(
        "manifest_output_stream_proof={}",
        serde_json::json!({
            "status":"PASS","scope":"canonicalManifestPublicationOutputOnly","canonicalEquivalenceCases":cases,
            "schemas":[1,2,3,4,5],"shortWriteAndInterruptedHandled":true,
            "zeroWriteEnospcFlushRefused":true,"exactExpectedSizeRequired":true,
        "existingCreateFallocateSpaceInodeRulesPreserved":true,"fullCaptureUnrestrictedPassed":true,"overManifestLimitRefusedBeforeFileOrBackupCreation":true,
            "maximumManifestBytes":MAX_MANIFEST,"fixedScratchBytes":8192,"children":children,
            "physicalPeakMeasured":false,"fullTransactionMemoryBudget":false,"canExecute":false
        })
    );
}
