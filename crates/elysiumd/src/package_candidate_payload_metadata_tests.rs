use super::*;
use crate::package_backup::EffectAttributes as A;
fn attrs() -> A {
    A {
        mode: 0o644,
        uid: 0,
        gid: 0,
        mtime: 1,
        mtime_nsec: 0,
        extended_empty: true,
        file_flags: 0,
    }
}
#[test]
fn independent_attribute_reasons_keep_the_original_strict_metadata_decision() {
    assert_eq!(expected_attributes(&attrs(), 0o644, Some(1)).bits(), 0);
    for case in 0..7 {
        let mut a = attrs();
        match case {
            0 => a.mode = 0o600,
            1 => a.uid = 1,
            2 => a.gid = 1,
            3 => a.mtime = 2,
            4 => a.mtime_nsec = 1,
            5 => a.extended_empty = false,
            _ => a.file_flags = 0x80,
        }
        let reasons = expected_attributes(&a, 0o644, Some(1));
        assert_eq!(reasons.bits(), 1 << (case + 1));
        assert!(reasons.any());
        assert_eq!(
            reasons.observed_file_flags,
            if case == 6 { 0x80 } else { 0 }
        );
    }
    let mut directory = attrs();
    directory.mtime = -1;
    directory.mtime_nsec = 123;
    assert_eq!(expected_attributes(&directory, 0o644, None).bits(), 0);
}
#[test]
fn overlapping_causes_and_wrong_object_kind_remain_separate_from_content() {
    let a = A {
        mode: 0o600,
        uid: 1,
        gid: 1,
        mtime: 2,
        mtime_nsec: 1,
        extended_empty: false,
        file_flags: 0xc8,
    };
    let all = expected_attributes(&a, 0o644, Some(1));
    assert_eq!(all.bits(), 0xfe);
    assert_eq!(all.observed_file_flags, 0xc8);
    let directory = expected_attributes(&a, 0o644, None);
    assert_eq!(directory.bits().count_ones(), 5);
    assert!(!directory.mtime_seconds && !directory.mtime_nanoseconds);
    let p:Plan=serde_json::from_value(serde_json::json!({"action":"install","package":"libmnl0","beforeFingerprint":"a".repeat(64),
        "changes":[{"action":"install","package":"libmnl0","fromVersion":null,"toVersion":"1.0.5-r1"}]})).unwrap();
    let scope = Scope::metadata_fixture(&p, &"b".repeat(64)).unwrap();
    let path = scope.selection.files.keys().next().unwrap();
    let missing = scope.matches(path, None).unwrap();
    assert!(!missing.body && !missing.metadata);
    assert_eq!(missing.mismatches.bits(), 1);
    assert_eq!(missing.mismatches.observed_file_flags, 0);
}
