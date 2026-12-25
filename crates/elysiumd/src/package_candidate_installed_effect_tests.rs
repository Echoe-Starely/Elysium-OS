use super::{
    tests::{Fixture, original, plan},
    *,
};
use std::{fs, os::unix::fs::symlink};

fn run(
    f: &Fixture,
    p: &crate::package_transaction::Plan,
    before: &TreeSnapshot,
    old: &crate::package_installed_scope::EffectIndex,
) -> io::Result<Report> {
    let target = Scope::metadata_fixture(p, before.digest())?;
    let state = f.state();
    let after = f.snapshot(p);
    let effects = before.compare(&after).map_err(io::Error::other)?;
    classify(
        &target,
        old,
        Inputs {
            before,
            after: &after,
            state: &state,
            mounts: &[],
            profile_sha256: &"b".repeat(64),
            effects: &effects,
        },
    )
}
fn add_ownership(f: &Fixture, extra: &str) {
    let path = f.0.join("lib/apk/db/installed");
    let mut database = fs::read_to_string(&path).unwrap();
    database.push_str(extra);
    fs::write(path, database).unwrap();
}
#[test]
fn removed_old_regular_link_and_directory_use_original_database_and_complete_baseline() {
    let f = Fixture::new();
    let p = plan(false);
    fs::create_dir_all(f.0.join("opt/demo")).unwrap();
    fs::create_dir(f.0.join("opt/empty")).unwrap();
    fs::write(f.0.join("opt/demo/file"), b"original private body").unwrap();
    symlink("file", f.0.join("opt/demo/link")).unwrap();
    add_ownership(&f, "F:opt/demo\nR:file\nR:link\nF:opt/empty\n");
    let old = original(&f, &p);
    let before = f.snapshot(&p);
    fs::remove_file(f.0.join("opt/demo/file")).unwrap();
    fs::remove_file(f.0.join("opt/demo/link")).unwrap();
    fs::remove_dir(f.0.join("opt/empty")).unwrap();
    fs::write(f.0.join("lib/apk/db/installed"), b"").unwrap();
    fs::write(f.0.join("etc/apk/world"), b"").unwrap();
    let report = run(&f, &p, &before, &old).unwrap();
    assert_eq!(
        (
            report.installed_files,
            report.original_owned_files_observed,
            report.original_owned_file_changes,
            report.original_owned_files_unchanged
        ),
        (2, 2, 2, 0)
    );
    assert!(report.original_owned_directory_changes >= 1);
    assert_eq!(report.installed_database_sha256, old.database_sha256());
    assert_ne!(
        report.installed_database_sha256,
        f.state().observed_hash("lib/apk/db/installed").unwrap()
    );
    assert_eq!(report.target_file_changes, 0);
    assert!(!report.all_changes_approved && !report.source_writers_excluded && !report.can_execute);
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("opt/demo") && !json.contains("original private body"));
}
#[test]
fn membership_without_an_existing_correct_kind_never_creates_an_old_file_relation() {
    let f = Fixture::new();
    let p = plan(false);
    fs::create_dir(f.0.join("opt")).unwrap();
    fs::write(f.0.join("opt/owned"), b"before").unwrap();
    fs::create_dir(f.0.join("opt/wrong-kind")).unwrap();
    add_ownership(&f, "F:opt\nR:owned\nR:missing\nR:wrong-kind\n");
    let old = original(&f, &p);
    let before = f.snapshot(&p);
    fs::remove_file(f.0.join("opt/owned")).unwrap();
    fs::create_dir(f.0.join("opt/owned")).unwrap();
    fs::remove_dir(f.0.join("opt/wrong-kind")).unwrap();
    fs::write(f.0.join("opt/wrong-kind"), b"after").unwrap();
    fs::write(f.0.join("opt/missing"), b"new").unwrap();
    fs::write(f.0.join("opt/unrelated"), b"new").unwrap();
    let report = run(&f, &p, &before, &old).unwrap();
    assert_eq!(
        (
            report.installed_files,
            report.original_owned_files_observed,
            report.original_owned_file_changes
        ),
        (3, 1, 1)
    );
    assert!(report.unclassified_changes >= 3);
    assert!(!report.all_changes_approved && !report.can_execute);
}
#[test]
fn unchanged_owned_file_is_observed_but_another_original_database_cannot_replace_it() {
    let f = Fixture::new();
    let p = plan(false);
    fs::create_dir_all(f.0.join("opt/demo")).unwrap();
    fs::write(f.0.join("opt/demo/custom"), b"user configuration").unwrap();
    add_ownership(&f, "F:opt/demo\nR:custom\n");
    let old = original(&f, &p);
    let before = f.snapshot(&p);
    fs::write(f.0.join("unrelated"), b"new").unwrap();
    let report = run(&f, &p, &before, &old).unwrap();
    assert_eq!(
        (
            report.original_owned_files_observed,
            report.original_owned_files_unchanged,
            report.original_owned_file_changes
        ),
        (1, 1, 0)
    );
    let mut changed = fs::read_to_string(f.0.join("lib/apk/db/installed")).unwrap();
    changed.push_str("T:another database identity\n");
    let other = crate::package_installed_scope::EffectIndex::capture(&p, &changed).unwrap();
    assert_ne!(other.database_sha256(), old.database_sha256());
    assert!(run(&f, &p, &before, &other).is_err());
    assert!(!report.all_changes_approved && !report.can_execute);
}
