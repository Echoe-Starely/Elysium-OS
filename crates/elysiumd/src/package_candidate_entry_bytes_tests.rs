//! Capture-sized diagnostic encoding, not a complete worker or physical RAM proof.
use super::*;
use sha2::{Digest, Sha256};
use std::os::unix::process::ExitStatusExt;

struct HashWriter(Sha256);
impl io::Write for HashWriter {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.0.update(input);
        Ok(input.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn fingerprint(value: &Value) -> String {
    let mut writer = HashWriter(Sha256::new());
    serde_json::to_writer(&mut writer, value).unwrap();
    format!("{:x}", writer.0.finalize())
}
fn diagnostic_sample() -> Value {
    json!({"scope":"fixedCandidateSupervisorOnly","workerStdout":"","workerStderr":"\u{1}".repeat(65000),"kernelQuiescent":true,"outputLimitBytes":LIMIT,"timeoutMillis":120000,"transactionFinalized":false,"canExecute":false})
}
#[test]
fn bounded_capture_sized_diagnostics_preserve_bytes_and_refuse_without_complete_encoding() {
    const TEST: &str = "package_candidate_entry::byte_limit_tests::bounded_capture_sized_diagnostics_preserve_bytes_and_refuse_without_complete_encoding";
    const MARKER: &str = "ELYSIUM_TEST_ENTRY_BYTE_LIMIT";
    let mode = std::env::var(MARKER).unwrap_or_default();
    if !matches!(mode.as_str(), "legacy" | "bounded") {
        let parts = [
            "",
            "中文é💬",
            "quote\"\\\n\r\t",
            "abc/xyz",
            "\u{2028}\u{2029}",
        ];
        for n in 0..256 {
            let value = json!({"scope":"fixedCandidateSupervisorOnly","workerStderr":parts[n%parts.len()].repeat(n%127+1),"workerStdout":"","transactionFinalized":false,"canExecute":false});
            let old = serde_json::to_string(&value).unwrap();
            let encoded = bounded_report(&value).unwrap();
            assert_eq!(encoded, old);
            assert_eq!(
                Sha256::digest(encoded.as_bytes()),
                Sha256::digest(old.as_bytes())
            );
        }
        let exact = Value::String("x".repeat(LIMIT - 3));
        assert_eq!(bounded_report(&exact).unwrap().len(), LIMIT - 1);
        assert_eq!(
            bounded_report(&exact).unwrap(),
            serde_json::to_string(&exact).unwrap()
        );
        let over = Value::String("x".repeat(LIMIT - 2));
        assert_eq!(serde_json::to_string(&over).unwrap().len(), LIMIT);
        let error = bounded_report(&over).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert_eq!(
            error.to_string(),
            "candidate entry report exceeds parent bound"
        );
        for (part, count) in [("中", (LIMIT - 3) / 3), ("\u{1}", (LIMIT - 3) / 6)] {
            let value = Value::String(part.repeat(count));
            assert_eq!(
                bounded_report(&value).unwrap(),
                serde_json::to_string(&value).unwrap()
            );
            assert!(bounded_report(&Value::String(part.repeat(count + 1))).is_err());
        }
        let sample = diagnostic_sample();
        let original_hash = fingerprint(&sample);
        let source_bytes = sample["workerStderr"].as_str().unwrap().len();
        let expanded_bytes = serde_json::to_string(&sample).unwrap().len();
        assert_eq!(source_bytes, 65000);
        assert!(source_bytes <= LIMIT && expanded_bytes > LIMIT);
        assert!(bounded_report(&sample).is_err());
        assert_eq!(fingerprint(&sample), original_hash);
        let run = |mode| {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
                .env(MARKER, mode)
                .output()
                .unwrap()
        };
        let legacy = run("legacy");
        assert_eq!(legacy.status.signal(), Some(libc::SIGABRT));
        assert!(
            String::from_utf8_lossy(&legacy.stdout).contains("legacy_entry_encoding_under_limit")
        );
        let stderr = String::from_utf8(legacy.stderr).unwrap();
        assert!(stderr.len() < 4096 && stderr.contains("memory allocation of"));
        let bounded = run("bounded");
        assert!(
            bounded.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&bounded.stdout),
            String::from_utf8_lossy(&bounded.stderr)
        );
        let stdout = String::from_utf8(bounded.stdout).unwrap();
        let matches: Vec<_> = stdout
            .lines()
            .filter_map(|l| l.split_once("entry_byte_limit_child=").map(|(_, p)| p))
            .collect();
        assert_eq!(matches.len(), 1);
        let child: Value = serde_json::from_str(matches[0]).unwrap();
        assert_eq!(child["sourceValueSha256"], original_hash);
        println!(
            "candidate_entry_byte_limit_proof={}",
            json!({"status":"PASS","scope":"candidateEntryEncodingCaptureSizedDiagnosticsOnly","equivalentReports":256,"maximumEncodedBytes":LIMIT-1,"originalCaptureLimitBytes":LIMIT,"captureSizedDiagnosticBytes":source_bytes,"legacyExpandedBytes":expanded_bytes,"strictMaximumAccepted":true,"exactParentLimitRefused":true,"escapedBytesCounted":true,"legacyUnboundedEncoderAborted":true,"legacyAllocationFailureSha256":format!("{:x}",Sha256::digest(stderr.as_bytes())),"boundedEncoderReturnedControlledRefusal":true,"originalValueUnchanged":true,"coreDisabled":true,"completeProducerSemanticsProven":false,"physicalMemoryBoundMeasured":false,"fullTransactionMemoryBudget":false,"canExecute":false,"child":child})
        );
        return;
    }
    let core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
    let value = diagnostic_sample();
    let original_hash = fingerprint(&value);
    let pages: u64 = std::fs::read_to_string("/proc/self/statm")
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    assert!(page > 0);
    let limit = pages
        .checked_mul(page as u64)
        .unwrap()
        .checked_add(262144)
        .unwrap();
    let bound = libc::rlimit {
        rlim_cur: limit,
        rlim_max: limit,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &bound) }, 0);
    if mode == "legacy" {
        println!("legacy_entry_encoding_under_limit");
        let _ = serde_json::to_string(&value).unwrap();
        panic!("legacy complete output unexpectedly fitted component request allowance")
    }
    let error = bounded_report(&value).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert_eq!(
        error.to_string(),
        "candidate entry report exceeds parent bound"
    );
    assert_eq!(fingerprint(&value), original_hash);
    let stats = crate::package_bounded_json::failure_stats::<{ LIMIT - 1 }>(&value);
    assert!(stats.failed && stats.exceeded && !stats.allocation_failed);
    assert!(
        stats.retained_output_bytes <= stats.requested_capacity && stats.requested_capacity < LIMIT
    );
    println!(
        "entry_byte_limit_child={}",
        json!({"sourceValueSha256":original_hash,"sourceUnchanged":true,"rawCapturedDiagnosticBytes":65000,"extraAddressSpace":262144,"addressSpaceLimit":limit,"maximumRequestedCapacity":stats.requested_capacity,"retainedOutputBytes":stats.retained_output_bytes,"controlledLimitError":true,"completeOversizedOutputAllocated":false})
    );
}
