use super::{
    tests::{Fixture, original, plan},
    *,
};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    time::{Duration, UNIX_EPOCH},
};
#[test]
fn aggregate_attribute_causes_overlap_without_becoming_object_counts_or_permissions() {
    let f = Fixture::new();
    let p = plan(true);
    let old = original(&f, &p);
    let before = f.snapshot(&p);
    let target = Scope::metadata_fixture(&p, before.digest()).unwrap();
    let path = "lib/apk/packages/kmod-nf-conntrack6.list";
    let catalog: serde_json::Value = serde_json::from_str(include_str!(
        "../../../platform/openwrt/profiles/multi-uplink-payload-catalog.json"
    ))
    .unwrap();
    let entry = catalog["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "kmod-nf-conntrack6")
        .unwrap()["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == path)
        .unwrap();
    let mode = entry["mode"].as_u64().unwrap() as u32;
    let seconds = entry["mtime"].as_u64().unwrap();
    fs::write(f.0.join(path), b"").unwrap();
    fs::set_permissions(f.0.join(path), fs::Permissions::from_mode(mode ^ 0o100)).unwrap();
    fs::File::open(f.0.join(path))
        .unwrap()
        .set_times(
            fs::FileTimes::new().set_modified(
                UNIX_EPOCH + Duration::from_secs(seconds + 1) + Duration::from_nanos(1),
            ),
        )
        .unwrap();
    let state = f.state();
    let after = f.snapshot(&p);
    let effects = before.compare(&after).unwrap();
    let report = classify(
        &target,
        &old,
        Inputs {
            before: &before,
            after: &after,
            state: &state,
            mounts: &[],
            profile_sha256: &"b".repeat(64),
            effects: &effects,
        },
    )
    .unwrap();
    assert_eq!(
        (report.target_file_changes, report.target_content_matches),
        (1, 1)
    );
    assert!(report.target_mode_mismatches >= 1);
    assert_eq!(report.target_mtime_seconds_mismatches, 1);
    assert_eq!(report.target_mtime_nanoseconds_mismatches, 1);
    assert_eq!(
        report.target_metadata_matches + report.target_metadata_mismatch_objects,
        report.target_file_changes + report.target_directory_changes
    );
    let counts = [
        report.target_kind_mismatches,
        report.target_mode_mismatches,
        report.target_uid_mismatches,
        report.target_gid_mismatches,
        report.target_mtime_seconds_mismatches,
        report.target_mtime_nanoseconds_mismatches,
        report.target_extended_mismatches,
        report.target_file_flags_mismatches,
        report.target_hardlinks_mismatches,
    ];
    assert!(
        counts
            .iter()
            .all(|&n| n <= report.target_metadata_mismatch_objects)
    );
    assert!(counts.iter().sum::<usize>() > report.target_metadata_mismatch_objects);
    assert!(!report.all_changes_approved && !report.source_writers_excluded && !report.can_execute);
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains(path) && !json.contains("user configuration"));
}
