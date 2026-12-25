use super::*;
use crate::{package_candidate_tree, package_transaction::Plan};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
pub(super) struct Fixture(pub(super) PathBuf);
impl Fixture {
    pub(super) fn new() -> Self {
        let base = std::env::var_os("ELYSIUM_POLICY_TEST_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let root = base.join(format!(
            "effect-relations-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        for directory in ["lib/apk/db", "etc/apk", "lib/apk/packages"] {
            fs::create_dir_all(root.join(directory)).unwrap();
        }
        fs::write(
            root.join("lib/apk/db/installed"),
            format!("P:demo\nV:1-r1\nA:all\nC:X1{}\n", "01".repeat(20)),
        )
        .unwrap();
        fs::write(root.join("etc/apk/world"), b"demo\n").unwrap();
        for name in ["scripts.tar.gz", "triggers"] {
            fs::write(root.join("lib/apk/db").join(name), b"").unwrap();
        }
        Self(root)
    }
    pub(super) fn snapshot(&self, plan: &Plan) -> TreeSnapshot {
        package_candidate_tree::snapshot(&self.0, plan.digest()).unwrap()
    }
    pub(super) fn state(&self) -> CandidateState {
        CandidateState::capture(&self.0).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
pub(super) fn plan(install: bool) -> Plan {
    serde_json::from_value(serde_json::json!({"action":if install {"install"}else{"remove"},
        "package":if install {"kmod-nf-conntrack6"}else{"demo"},"beforeFingerprint":"a".repeat(64),
        "changes":[{"action":if install {"install"}else{"remove"},"package":if install {"kmod-nf-conntrack6"}else{"demo"},
        "fromVersion":if install {None}else{Some("1-r1")},"toVersion":if install {Some("6.12.94-r1")}else{None}}]})).unwrap()
}
pub(super) fn original(f: &Fixture, p: &Plan) -> crate::package_installed_scope::EffectIndex {
    let database = fs::read_to_string(f.0.join("lib/apk/db/installed")).unwrap();
    crate::package_installed_scope::EffectIndex::capture(p, &database).unwrap()
}
#[test]
fn complete_changed_partition_binds_original_state_policy_and_profile_without_paths() {
    let f = Fixture::new();
    let p = plan(false);
    let old = original(&f, &p);
    let before = f.snapshot(&p);
    let policy = Scope::metadata_fixture(&p, before.digest()).unwrap();
    fs::write(f.0.join("etc/apk/world"), b"demo\nextra\n").unwrap();
    fs::write(
        f.0.join("unclassified-private-value"),
        b"changed secret bytes",
    )
    .unwrap();
    fs::create_dir(f.0.join("i")).unwrap();
    let state = f.state();
    let after = f.snapshot(&p);
    let effects = before.compare(&after).unwrap();
    let run = || {
        classify(
            &policy,
            &old,
            Inputs {
                before: &before,
                after: &after,
                state: &state,
                mounts: &["i"],
                profile_sha256: &"b".repeat(64),
                effects: &effects,
            },
        )
        .unwrap()
    };
    let a = run();
    let b = run();
    assert_eq!(a.classified_changes_sha256, b.classified_changes_sha256);
    assert_eq!(
        (
            a.observed_state_files,
            a.state_file_changes,
            a.preparation_destination_changes,
            a.empty_mountpoint_shapes,
            a.unclassified_changes
        ),
        (4, 1, 1, 1, 1)
    );
    assert_eq!(
        a.changed_objects,
        a.state_file_changes
            + a.target_file_changes
            + a.target_directory_changes
            + a.preparation_destination_changes
            + a.directory_mtime_only_changes
            + a.unclassified_changes
    );
    assert!(!a.all_changes_approved && !a.source_writers_excluded && !a.can_execute);
    let json = serde_json::to_string(&a).unwrap();
    assert!(
        !json.contains("unclassified-private-value")
            && !json.contains("changed secret bytes")
            && !json.contains("etc/apk/world")
    );
}
#[test]
fn mismatched_state_observation_is_refused_instead_of_classifying_new_bytes() {
    let f = Fixture::new();
    let p = plan(false);
    let old = original(&f, &p);
    let before = f.snapshot(&p);
    let policy = Scope::metadata_fixture(&p, before.digest()).unwrap();
    let state = f.state();
    fs::write(f.0.join("etc/apk/world"), b"demo\nnewer\n").unwrap();
    let after = f.snapshot(&p);
    let effects = before.compare(&after).unwrap();
    let error = classify(
        &policy,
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
    .err()
    .unwrap();
    assert_eq!(
        error.to_string(),
        "state observation differs from complete candidate tree"
    );
}
#[test]
fn original_effect_envelope_and_frozen_policy_bindings_cannot_be_replaced() {
    let f = Fixture::new();
    let p = plan(false);
    let old = original(&f, &p);
    let before = f.snapshot(&p);
    let state = f.state();
    let after = f.snapshot(&p);
    let mut effects = before.compare(&after).unwrap();
    let wrong = Scope::metadata_fixture(&p, &"c".repeat(64)).unwrap();
    assert!(
        classify(
            &wrong,
            &old,
            Inputs {
                before: &before,
                after: &after,
                state: &state,
                mounts: &[],
                profile_sha256: &"b".repeat(64),
                effects: &effects
            }
        )
        .is_err()
    );
    let policy = Scope::metadata_fixture(&p, before.digest()).unwrap();
    effects.after_manifest_sha256 = "c".repeat(64);
    assert!(
        classify(
            &policy,
            &old,
            Inputs {
                before: &before,
                after: &after,
                state: &state,
                mounts: &[],
                profile_sha256: &"b".repeat(64),
                effects: &effects
            }
        )
        .is_err()
    );
    effects = before.compare(&after).unwrap();
    assert!(
        classify(
            &policy,
            &old,
            Inputs {
                before: &before,
                after: &after,
                state: &state,
                mounts: &[],
                profile_sha256: "malformed",
                effects: &effects
            }
        )
        .is_err()
    );
}
#[test]
fn authenticated_empty_target_content_is_distinct_from_unreviewed_metadata_and_effects() {
    let f = Fixture::new();
    let p = plan(true);
    let old = original(&f, &p);
    let before = f.snapshot(&p);
    let policy = Scope::metadata_fixture(&p, before.digest()).unwrap();
    fs::write(f.0.join("lib/apk/packages/kmod-nf-conntrack6.list"), b"").unwrap();
    let state = f.state();
    let after = f.snapshot(&p);
    let effects = before.compare(&after).unwrap();
    let report = classify(
        &policy,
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
    assert!(!report.all_changes_approved && !report.can_execute);
}
