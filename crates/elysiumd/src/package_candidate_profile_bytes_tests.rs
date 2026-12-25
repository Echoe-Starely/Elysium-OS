//! Encoding request bounds, not a whole OCI producer or physical RAM envelope.
use super::*;
use std::os::unix::process::ExitStatusExt;

#[test]
fn publication_byte_limit_preserves_canonical_profiles_and_refuses_without_a_large_output() {
    const TEST: &str = "package_candidate_profile::byte_limit_tests::publication_byte_limit_preserves_canonical_profiles_and_refuses_without_a_large_output";
    const MARKER: &str = "ELYSIUM_TEST_PROFILE_BYTE_LIMIT";
    let mode = std::env::var(MARKER).unwrap_or_default();
    if !matches!(mode.as_str(), "legacy" | "bounded") {
        let values = [
            "",
            "中文é💬",
            "quote\"\\\n\r\t",
            "abc/xyz",
            "\u{2028}\u{2029}",
        ];
        for n in 0..256 {
            let argument = values[n % values.len()].repeat(n % 31 + 1);
            let value = content(
                "/private/candidate",
                &["/bin/apk", &argument],
                "/bound/payload",
            )
            .unwrap();
            let original = serde_json::to_vec(&value).unwrap();
            let encoded = encode_profile(&value).unwrap();
            assert_eq!(encoded, original);
            assert!(encoded.capacity() <= MAX_CONFIGURATION_BYTES);
            let publication = Publication::from_bytes(&encoded).unwrap();
            publication.verify(&original).unwrap();
        }
        let exact = Value::String("x".repeat(MAX_CONFIGURATION_BYTES - 2));
        let encoded = encode_profile(&exact).unwrap();
        assert_eq!(encoded.len(), MAX_CONFIGURATION_BYTES);
        assert!(encoded.capacity() <= MAX_CONFIGURATION_BYTES);
        assert_eq!(encoded, serde_json::to_vec(&exact).unwrap());
        let overflow = Value::String("x".repeat(MAX_CONFIGURATION_BYTES - 1));
        assert_eq!(
            serde_json::to_vec(&overflow).unwrap().len(),
            MAX_CONFIGURATION_BYTES + 1
        );
        assert_eq!(
            encode_profile(&overflow).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        for (text, count) in [
            ("中", (MAX_CONFIGURATION_BYTES - 2) / 3),
            ("\u{1}", (MAX_CONFIGURATION_BYTES - 2) / 6),
        ] {
            let value = Value::String(text.repeat(count));
            assert_eq!(
                encode_profile(&value).unwrap(),
                serde_json::to_vec(&value).unwrap()
            );
            assert!(encode_profile(&Value::String(text.repeat(count + 1))).is_err());
        }
        let escaped = "\u{1}".repeat(4000);
        let args = ["/bin/apk", &escaped, &escaped, &escaped, &escaped];
        validate_input("/private/candidate", &args).unwrap();
        let value = content("/private/candidate", &args, "/bound/payload").unwrap();
        let legacy_content_bytes = serde_json::to_vec(&value).unwrap().len();
        assert!(legacy_content_bytes > MAX_CONFIGURATION_BYTES);
        assert_eq!(
            encode_profile(&value).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(Publication::from_bytes(&[]).is_err());
        assert!(Publication::from_bytes(&vec![b'x'; MAX_CONFIGURATION_BYTES + 1]).is_err());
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
            String::from_utf8_lossy(&legacy.stdout).contains("legacy_profile_encoding_under_limit")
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
        let proofs: Vec<_> = stdout
            .lines()
            .filter_map(|l| l.split_once("profile_byte_limit_child=").map(|(_, p)| p))
            .collect();
        assert_eq!(proofs.len(), 1);
        let child: Value = serde_json::from_str(proofs[0]).unwrap();
        println!(
            "candidate_profile_byte_limit_proof={}",
            json!({"status":"PASS","scope":"candidateProfileEncodingRequestOnly","equivalentProfiles":256,"maximumBytes":MAX_CONFIGURATION_BYTES,"exactMaximumAccepted":true,"oneByteOverRefused":true,"escapedBytesCounted":true,"validInputEscapedProfileBytes":legacy_content_bytes,"validInputEscapedProfileRefused":true,"opaqueOriginalHashPreserved":true,"legacyUnboundedEncoderAborted":true,"legacyAllocationFailureSha256":format!("{:x}",Sha256::digest(stderr.as_bytes())),"boundedEncoderRefusedBeforeLargeOutput":true,"coreDisabled":true,"oversizedValueIsEncodingComponentSample":true,"physicalMemoryBoundMeasured":false,"fullTransactionMemoryBudget":false,"canExecute":false,"child":child})
        );
        return;
    }
    let core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
    let text = "x".repeat(4 * 1024 * 1024);
    let expected = format!("{:x}", Sha256::digest(text.as_bytes()));
    let value = Value::String(text);
    let pages: u64 = std::fs::read_to_string("/proc/self/statm")
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    assert!(page > 0);
    let maximum = pages
        .checked_mul(page as u64)
        .unwrap()
        .checked_add(1048576)
        .unwrap();
    let limit = libc::rlimit {
        rlim_cur: maximum,
        rlim_max: maximum,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
    if mode == "legacy" {
        println!("legacy_profile_encoding_under_limit");
        let _ = serde_json::to_vec(&value).unwrap();
        panic!("legacy complete output unexpectedly fitted the local request budget");
    }
    let error = encode_profile(&value).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        error.to_string(),
        "candidate profile exceeds publication limit"
    );
    let source = value.as_str().unwrap();
    assert_eq!(source.len(), 4 * 1024 * 1024);
    assert_eq!(format!("{:x}", Sha256::digest(source.as_bytes())), expected);
    let stats = crate::package_bounded_json::failure_stats::<MAX_CONFIGURATION_BYTES>(&value);
    assert!(stats.failed && stats.exceeded && !stats.allocation_failed);
    assert!(
        stats.retained_output_bytes <= MAX_CONFIGURATION_BYTES
            && stats.requested_capacity <= MAX_CONFIGURATION_BYTES
    );
    println!(
        "profile_byte_limit_child={}",
        json!({"sourceBytes":source.len(),"sourceSha256":expected,"sourceUnchanged":true,"extraAddressSpace":1048576,"addressSpaceLimit":maximum,"maximumRequestedCapacity":stats.requested_capacity,"retainedOutputBytes":stats.retained_output_bytes,"controlledLimitError":true,"completeOversizedOutputAllocated":false})
    );
}
