use super::*;
use std::{fs, os::unix::fs::PermissionsExt};
fn fixture() -> super::super::tests::Fixture {
    let f = super::super::tests::Fixture::new();
    fs::set_permissions(f.0.join("source"), fs::Permissions::from_mode(0o700)).unwrap();
    f
}
fn snapshot(f: &super::super::tests::Fixture) -> Snapshot {
    crate::package_candidate_tree::snapshot(&f.0.join("source"), "a".repeat(64)).unwrap()
}
#[test]
fn borrowed_hardlink_views_include_shared_changes_without_alias_bodies() {
    let f = fixture();
    let root = f.0.join("source");
    fs::write(root.join("a"), b"old").unwrap();
    fs::hard_link(root.join("a"), root.join("b")).unwrap();
    let before = snapshot(&f);
    fs::write(root.join("b"), b"new").unwrap();
    let after = snapshot(&f);
    let expected = format!("{:x}", Sha256::digest(b"new"));
    let mut paths = Vec::new();
    before
        .visit_effects(&after, |effect| {
            if ["a", "b"].contains(&effect.path) {
                assert!(effect.changed);
                match effect.after {
                    Some(ObjectView::File {
                        sha256,
                        bytes: 3,
                        links: 2,
                        grouped: true,
                        ..
                    }) => assert_eq!(sha256, expected),
                    _ => panic!("alias was not resolved to original shared body"),
                }
                paths.push(effect.path.to_owned());
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(paths, ["a", "b"]);
}
#[test]
fn empty_directory_view_handles_adjacent_prefix_siblings_and_real_descendants() {
    let f = fixture();
    let root = f.0.join("source");
    fs::create_dir(root.join("empty")).unwrap();
    fs::write(root.join("empty-extra"), b"sibling").unwrap();
    let before = snapshot(&f);
    fs::write(root.join("empty/child"), b"child").unwrap();
    let after = snapshot(&f);
    let mut found = false;
    before
        .visit_effects(&after, |effect| {
            if effect.path == "empty" {
                assert!(matches!(
                    effect.before,
                    Some(ObjectView::Directory { empty: true, .. })
                ));
                assert!(matches!(
                    effect.after,
                    Some(ObjectView::Directory { empty: false, .. })
                ));
                found = true;
            }
            Ok(())
        })
        .unwrap();
    assert!(found);
}
#[test]
fn directory_timestamp_relation_does_not_hide_permission_changes_or_plan_mismatch() {
    let f = fixture();
    let root = f.0.join("source");
    fs::create_dir(root.join("directory")).unwrap();
    let directory = fs::File::open(root.join("directory")).unwrap();
    directory
        .set_times(fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH))
        .unwrap();
    let before = snapshot(&f);
    directory
        .set_times(
            fs::FileTimes::new()
                .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(42)),
        )
        .unwrap();
    let after = snapshot(&f);
    let mut matched = false;
    before
        .visit_effects(&after, |effect| {
            if effect.path == "directory" {
                assert!(effect.directory_mtime_only);
                matched = true;
            }
            Ok(())
        })
        .unwrap();
    assert!(matched);
    fs::set_permissions(root.join("directory"), fs::Permissions::from_mode(0o700)).unwrap();
    let changed = snapshot(&f);
    before
        .visit_effects(&changed, |effect| {
            if effect.path == "directory" {
                assert!(!effect.directory_mtime_only);
            }
            Ok(())
        })
        .unwrap();
    let wrong = crate::package_candidate_tree::snapshot(&root, "b".repeat(64)).unwrap();
    let mut visited = false;
    assert!(
        before
            .visit_effects(&wrong, |_| {
                visited = true;
                Ok(())
            })
            .is_err()
    );
    assert!(!visited);
}
