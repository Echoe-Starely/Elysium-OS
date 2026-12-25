use super::*;
use crate::package_backup::{EffectAttributes as A, EffectObject as V};
fn plan() -> Plan {
    serde_json::from_value(serde_json::json!({"action":"install","package":"libmnl0","beforeFingerprint":"a".repeat(64),
        "changes":[{"action":"install","package":"libmnl0","fromVersion":null,"toVersion":"1.0.5-r1"}]})).unwrap()
}
fn attributes(mode: u32, mtime: u64) -> A {
    A {
        mode,
        uid: 0,
        gid: 0,
        mtime: mtime as i64,
        mtime_nsec: 0,
        extended_empty: true,
        file_flags: 0,
    }
}
#[test]
fn signed_file_relation_does_not_confuse_bytes_with_privileges_links_or_metadata() {
    let scope = Scope::metadata_fixture(&plan(), &"b".repeat(64)).unwrap();
    let (path, object) = scope
        .selection
        .files
        .iter()
        .find(|(_, o)| matches!(o,Object::File {bytes,..} if *bytes>0))
        .unwrap();
    let Object::File {
        mode,
        mtime,
        bytes,
        sha256,
    } = object
    else {
        unreachable!()
    };
    for case in 0..7 {
        let mut a = attributes(*mode, *mtime);
        let (mut links, mut grouped) = (1, false);
        let mut hash = sha256.as_str();
        match case {
            0 => {}
            1 => a.mode ^= 0o100,
            2 => a.uid = 1,
            3 => a.extended_empty = false,
            4 => a.file_flags = 0x80,
            5 => {
                links = 2;
                grouped = true;
            }
            _ => hash = "changed",
        }
        let view = V::File {
            attributes: a,
            bytes: *bytes,
            sha256: hash,
            links,
            grouped,
        };
        let matched = scope.matches(path, Some(&view)).unwrap();
        assert_eq!(matched.body, case != 6);
        assert_eq!(matched.metadata, case == 0 || case == 6);
        assert_eq!(matched.mismatches.bits() == 0, matched.metadata);
        let bits = match case {
            0 | 6 => 0,
            1 => 1 << 1,
            2 => 1 << 2,
            3 => 1 << 6,
            4 => 1 << 7,
            5 => 1 << 8,
            _ => unreachable!(),
        };
        assert_eq!(matched.mismatches.bits(), bits);
        assert_eq!(
            matched.mismatches.observed_file_flags,
            if case == 4 { 0x80 } else { 0 }
        );
    }
}
#[test]
fn signed_link_relation_compares_exact_bytes_without_following_target_paths() {
    let scope = Scope::metadata_fixture(&plan(), &"b".repeat(64)).unwrap();
    let (path, object) = scope
        .selection
        .files
        .iter()
        .find(|(_, o)| matches!(o, Object::Symlink { .. }))
        .unwrap();
    let Object::Symlink {
        mode,
        mtime,
        target_hex,
    } = object
    else {
        unreachable!()
    };
    let bytes = (0..target_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&target_hex[i..i + 2], 16).unwrap())
        .collect::<Vec<_>>();
    let view = V::Symlink {
        attributes: attributes(*mode, *mtime),
        target: &bytes,
    };
    let matched = scope.matches(path, Some(&view)).unwrap();
    assert!(matched.body && matched.metadata);
    let wrong = V::Symlink {
        attributes: attributes(*mode, *mtime),
        target: b"/unrelated",
    };
    assert!(!scope.matches(path, Some(&wrong)).unwrap().body);
    assert!(
        scope
            .matches("not-in-original-package", Some(&view))
            .is_none()
    );
}
#[test]
fn original_readonly_init_alias_destination_is_rejected_before_payload_publication() {
    let check = crate::package_candidate_native::validate_payload_path;
    for path in ["i", "i/0", "i/new/body"] {
        assert!(check(path, false).is_err());
        assert!(check(path, true).is_err());
    }
    check("ip-tools/file", false).unwrap();
}
