use super::*;
use crate::package_candidate_tree;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
};

fn fixture() -> super::super::tests::Fixture {
    let f = super::super::tests::Fixture::new();
    fs::set_permissions(f.0.join("source"), fs::Permissions::from_mode(0o700)).unwrap();
    f
}
fn snapshot(f: &super::super::tests::Fixture) -> Snapshot {
    package_candidate_tree::snapshot(&f.0.join("source"), "a".repeat(64)).unwrap()
}
fn changed<'a>(before: &'a Snapshot, after: &'a Snapshot) -> Vec<String> {
    let mut paths = Vec::new();
    Changes {
        before: &before.manifest,
        after: &after.manifest,
    }
    .visit(|change| {
        if change.before != change.after {
            paths.push(change.path.to_string());
        }
        Ok(())
    })
    .unwrap();
    paths
}

#[test]
fn original_manifest_and_unchanged_tree_match_without_publishing_contents() {
    let f = fixture();
    let before = snapshot(&f);
    let backup =
        package_candidate_tree::capture(&f.0.join("source"), &f.0.join("backup"), "a".repeat(64))
            .unwrap();
    assert_eq!(before.digest(), backup.receipt().manifest_sha256);
    let report = before.compare(&snapshot(&f)).unwrap();
    assert_eq!(
        (
            report.created,
            report.removed,
            report.modified,
            report.unchanged
        ),
        (0, 0, 0, 2)
    );
    assert_eq!(report.before_manifest_sha256, report.after_manifest_sha256);
    assert!(!report.can_execute && !report.activation_verified);
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("original") && !json.contains("etc/config"));
    assert!(json.len() < 1024);
}

#[test]
fn generated_deleted_retyped_and_modified_objects_are_observed_in_sorted_order() {
    let f = fixture();
    let root = f.0.join("source");
    fs::write(root.join("gone"), b"old").unwrap();
    fs::write(root.join("type"), b"file").unwrap();
    symlink("old-target", root.join("link")).unwrap();
    let before = snapshot(&f);
    fs::remove_file(root.join("gone")).unwrap();
    fs::remove_file(root.join("type")).unwrap();
    fs::create_dir(root.join("type")).unwrap();
    fs::remove_file(root.join("link")).unwrap();
    symlink("/outside-not-followed", root.join("link")).unwrap();
    fs::write(root.join("new"), b"generated").unwrap();
    fs::write(root.join("etc/config"), b"changed").unwrap();
    let after = snapshot(&f);
    assert_eq!(
        changed(&before, &after),
        ["etc/config", "gone", "link", "new", "type"]
    );
    let report = before.compare(&after).unwrap();
    assert_eq!(
        (
            report.created,
            report.removed,
            report.modified,
            report.unchanged
        ),
        (1, 1, 3, 1)
    );
    assert_eq!((report.entries_before, report.entries_after), (5, 5));
    assert_eq!(
        report.changes_sha256,
        before.compare(&after).unwrap().changes_sha256
    );
    assert_ne!(
        report.changes_sha256,
        after.compare(&before).unwrap().changes_sha256
    );
    assert_ne!(
        report.changes_sha256,
        before.compare(&before).unwrap().changes_sha256
    );
}

#[test]
fn hardlink_aliases_observe_shared_body_and_attribute_changes() {
    let f = fixture();
    let root = f.0.join("source");
    fs::hard_link(root.join("etc/config"), root.join("alias")).unwrap();
    let before = snapshot(&f);
    fs::write(root.join("etc/config"), b"shared-new").unwrap();
    let after = snapshot(&f);
    assert_eq!(changed(&before, &after), ["alias", "etc/config"]);
    assert_eq!(before.compare(&after).unwrap().modified, 2);
    fs::set_permissions(root.join("alias"), fs::Permissions::from_mode(0o600)).unwrap();
    let attributes = snapshot(&f);
    assert_eq!(changed(&after, &attributes), ["alias", "etc/config"]);
}

#[test]
fn splitting_and_replacing_canonical_hardlinks_cannot_hide_behind_equal_bytes() {
    let f = fixture();
    let root = f.0.join("source");
    fs::hard_link(root.join("etc/config"), root.join("alias")).unwrap();
    let before = snapshot(&f);
    fs::remove_file(root.join("alias")).unwrap();
    fs::copy(root.join("etc/config"), root.join("alias")).unwrap();
    let split = snapshot(&f);
    assert_eq!(changed(&before, &split), ["alias", "etc/config"]);
    fs::remove_file(root.join("alias")).unwrap();
    fs::hard_link(root.join("etc/config"), root.join("another")).unwrap();
    let regrouped = snapshot(&f);
    assert_eq!(
        changed(&before, &regrouped),
        ["alias", "another", "etc/config"]
    );
    let report = before.compare(&regrouped).unwrap();
    assert_eq!((report.created, report.removed, report.modified), (1, 1, 1));
}

#[test]
fn metadata_only_changes_are_visible_and_plan_mixing_is_refused() {
    let f = fixture();
    let root = f.0.join("source");
    let before = snapshot(&f);
    fs::set_permissions(root.join("etc/config"), fs::Permissions::from_mode(0o600)).unwrap();
    let mode = snapshot(&f);
    assert_eq!(changed(&before, &mode), ["etc/config"]);
    let file = File::open(root.join("etc/config")).unwrap();
    super::super::extended::apply(
        &file,
        &[super::super::ExtendedAttribute {
            name: "user.effects-test".into(),
            value: b"value".to_vec(),
        }],
    )
    .unwrap();
    let xattrs = snapshot(&f);
    assert_eq!(changed(&mode, &xattrs), ["etc/config"]);
    let different = package_candidate_tree::snapshot(&root, "b".repeat(64)).unwrap();
    assert_eq!(
        before.compare(&different).unwrap_err(),
        "candidateEffectsPlanMismatch"
    );
    let same = before.compare(&before).unwrap();
    let other = different.compare(&different).unwrap();
    assert_ne!(same.changes_sha256, other.changes_sha256);
}

#[test]
fn unsafe_post_execution_tree_is_refused_without_following_or_modifying_it() {
    let f = fixture();
    let root = f.0.join("source");
    let before = snapshot(&f);
    fs::hard_link(root.join("etc/config"), f.0.join("outside")).unwrap();
    assert_eq!(
        package_candidate_tree::snapshot(&root, "a".repeat(64))
            .err()
            .unwrap(),
        "incompleteHardlinkGroup"
    );
    fs::remove_file(f.0.join("outside")).unwrap();
    let name = std::ffi::CString::new(root.join("fifo").as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    assert_eq!(
        package_candidate_tree::snapshot(&root, "a".repeat(64))
            .err()
            .unwrap(),
        "unsupportedCandidateObject"
    );
    fs::remove_file(root.join("fifo")).unwrap();
    assert_eq!(
        fs::read(root.join("etc/config")).unwrap(),
        b"original\0bytes"
    );
    // Changes to the enclosing container's times are deliberately outside the
    // original full-tree manifest; no supported object has changed here.
    assert_eq!(before.compare(&snapshot(&f)).unwrap().modified, 0);
}
