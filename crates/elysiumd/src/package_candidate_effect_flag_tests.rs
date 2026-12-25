use super::{
    tests::{Fixture, original, plan},
    *,
};
use std::{
    fs,
    time::{Duration, UNIX_EPOCH},
};
const TARGET: &str = "lib/apk/packages/kmod-nf-conntrack6.list";
fn flags(f: &Fixture, path: &str, value: u32) {
    crate::package_backup_flags::apply(&fs::File::open(f.0.join(path)).unwrap(), value).unwrap();
}
fn report(f: &Fixture, p: &crate::package_transaction::Plan, before: &TreeSnapshot) -> Report {
    let old = original(f, p);
    let target = Scope::metadata_fixture(p, before.digest()).unwrap();
    let state = f.state();
    let after = f.snapshot(p);
    assert!(before.object("lib/apk/packages-extra").is_none());
    assert!(matches!(
        before.object("lib/apk/packages"),
        Some(EffectObject::Directory { .. })
    ));
    let effects = before.compare(&after).unwrap();
    classify(
        &target,
        &old,
        Inputs {
            before,
            after: &after,
            state: &state,
            mounts: &[],
            profile_sha256: &"b".repeat(64),
            effects: &effects,
        },
    )
    .unwrap()
}
#[test]
fn original_directory_and_new_file_relations_do_not_relax_strict_metadata() {
    let f = Fixture::new();
    let p = plan(true);
    flags(&f, "lib/apk/packages", 0x80);
    let before = f.snapshot(&p);
    fs::write(f.0.join(TARGET), b"").unwrap();
    flags(&f, TARGET, 0x80);
    fs::File::open(f.0.join("lib/apk/packages"))
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(2)))
        .unwrap();
    let a = report(&f, &p, &before);
    assert_eq!(
        (
            a.target_file_flags_original_equal,
            a.target_file_flags_parent_consistent,
            a.target_file_flags_unexplained
        ),
        (1, 1, 0)
    );
    assert_eq!(a.target_file_flags_mismatches, 2);
    assert_eq!(a.target_mismatched_file_flags, 0x80);
    assert!(a.target_metadata_mismatch_objects >= 2);
    assert_eq!(a.target_content_matches, 1);
    assert!(!a.all_changes_approved && !a.source_writers_excluded && !a.can_execute);
    let text = serde_json::to_string(&a).unwrap();
    assert!(!text.contains(TARGET));
}
#[test]
fn a_changed_original_parent_cannot_explain_new_target_flags() {
    let f = Fixture::new();
    let p = plan(true);
    let before = f.snapshot(&p);
    fs::write(f.0.join(TARGET), b"").unwrap();
    flags(&f, "lib/apk/packages", 0x80);
    flags(&f, TARGET, 0x80);
    let a = report(&f, &p, &before);
    assert_eq!(
        (
            a.target_file_flags_original_equal,
            a.target_file_flags_parent_consistent,
            a.target_file_flags_unexplained
        ),
        (0, 0, 2)
    );
    assert_eq!(a.target_file_flags_mismatches, 2);
    assert!(!a.all_changes_approved && !a.source_writers_excluded && !a.can_execute);
}
