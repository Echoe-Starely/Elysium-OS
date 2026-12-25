use super::*;
use crate::package_preflight::Action;
use crate::package_transaction::{ChangeAction, PlannedChange};
use std::{
    os::unix::fs::symlink,
    time::{SystemTime, UNIX_EPOCH},
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "elysium-file-publication-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        for role in ["target", "candidate", "journal"] {
            fs::create_dir(path.join(role)).unwrap();
            fs::set_permissions(path.join(role), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let f = Self(path);
        for name in ["payload-a", "payload-b"] {
            f.write("target", name, b"original", 0o644, 1000);
            f.write("candidate", name, b"candidate", 0o755, 2000);
        }
        f
    }
    fn path(&self, role: &str) -> PathBuf {
        self.0.join(role)
    }
    fn write(&self, role: &str, name: &str, body: &[u8], mode: u32, time: u64) {
        let mut file = File::create(self.path(role).join(name)).unwrap();
        file.write_all(body).unwrap();
        file.set_permissions(fs::Permissions::from_mode(mode))
            .unwrap();
        file.set_times(FileTimes::new().set_modified(UNIX_EPOCH + Duration::new(time, 123)))
            .unwrap();
        file.sync_all().unwrap();
    }
    fn prepare(&self) -> io::Result<Publication> {
        Publication::prepare(
            &self.path("target"),
            &self.path("candidate"),
            &self.path("journal"),
            &plan(),
            vec!["payload-a".into(), "payload-b".into()],
        )
    }
    fn open(&self, hash: &str) -> io::Result<Publication> {
        Publication::open(&self.path("target"), &self.path("journal"), &plan(), hash)
    }
    fn image(&self, role: &str, name: &str) -> Image {
        Image::read(&open_directory(&self.path(role)).unwrap(), name, FILE_BYTES)
            .unwrap()
            .0
    }
    fn staged(&self) -> Vec<String> {
        fs::read_dir(self.path("target"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.starts_with(PREFIX))
            .collect()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn plan() -> Plan {
    Plan {
        action: Action::Upgrade,
        package: "example-application".into(),
        before_fingerprint: "a".repeat(64),
        changes: vec![PlannedChange {
            action: ChangeAction::Upgrade,
            package: "example-application".into(),
            from_version: Some("1-r0".into()),
            to_version: Some("2-r0".into()),
        }],
    }
}

#[test]
fn publication_retains_original_inodes_and_restores_exact_supported_file_metadata() {
    let f = Fixture::new();
    f.write("target", "unrelated", b"leave alone", 0o600, 3000);
    let before = f.image("target", "payload-a");
    let unrelated = f.image("target", "unrelated");
    let mut publication = f.prepare().unwrap();
    assert_eq!(publication.report().unwrap().phase, Phase::Prepared);
    assert_eq!(f.image("target", "payload-a"), before);
    assert_eq!(f.staged().len(), 2);
    publication.apply().unwrap();
    assert_eq!(publication.report().unwrap().phase, Phase::Applied);
    assert_eq!(
        fs::read(f.path("target").join("payload-a")).unwrap(),
        b"candidate"
    );
    assert_eq!(f.image("target", "payload-a").mode, 0o755);
    assert_eq!(f.image("target", "payload-a").modified, 2000);
    assert_eq!(
        Image::read(
            &publication.target.file,
            &publication.manifest.temporary(0),
            FILE_BYTES
        )
        .unwrap()
        .0,
        before
    );
    publication.restore().unwrap();
    publication.restore().unwrap();
    assert_eq!(f.image("target", "payload-a"), before);
    assert_eq!(f.image("target", "unrelated"), unrelated);
    assert!(f.staged().is_empty());
    assert_eq!(publication.report().unwrap().phase, Phase::Restored);
    assert!(publication.apply().is_err());
    assert!(publication.confirm().is_err());
}

#[test]
fn confirmation_is_file_local_durable_and_never_reopens_a_restore_permission() {
    let f = Fixture::new();
    let mut publication = f.prepare().unwrap();
    let hash = publication.manifest_sha256().to_owned();
    publication.apply().unwrap();
    let after = f.image("target", "payload-a");
    publication.confirm().unwrap();
    assert_eq!(publication.report().unwrap().phase, Phase::Committed);
    assert!(f.staged().is_empty());
    assert!(publication.restore().is_err());
    drop(publication);
    let mut reopened = f.open(&hash).unwrap();
    assert_eq!(reopened.report().unwrap().phase, Phase::Committed);
    reopened.confirm().unwrap();
    assert!(reopened.apply().is_err());
    assert!(reopened.restore().is_err());
    assert_eq!(f.image("target", "payload-a"), after);
    let report = serde_json::to_value(reopened.report().unwrap()).unwrap();
    assert_eq!(report["canExecute"], false);
    assert_eq!(report["scope"], "privateOrdinaryFilePublication");
}

#[test]
fn persistent_reopen_recovers_a_mixed_selection_but_cannot_resume_application() {
    let f = Fixture::new();
    let before_a = f.image("target", "payload-a");
    let before_b = f.image("target", "payload-b");
    let mut publication = f.prepare().unwrap();
    let hash = publication.manifest_sha256().to_owned();
    publication.fresh = false;
    publication.advance(Phase::Switching).unwrap();
    publication.swap_member(0, true).unwrap();
    assert_ne!(f.image("target", "payload-a"), before_a);
    assert_eq!(f.image("target", "payload-b"), before_b);
    drop(publication);
    let mut reopened = f.open(&hash).unwrap();
    assert!(reopened.apply().is_err());
    assert!(reopened.confirm().is_err());
    reopened.restore().unwrap();
    assert_eq!(f.image("target", "payload-a"), before_a);
    assert_eq!(f.image("target", "payload-b"), before_b);
    assert!(f.staged().is_empty());
    // A noncurrent spare slot may be torn; it is rewritten, never selected as authority.
    drop(reopened);
    let spare = f.path("journal").join(SPARE);
    let file = File::options().write(true).open(spare).unwrap();
    use std::os::unix::fs::FileExt;
    file.write_all_at(b"torn", 0).unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert_eq!(
        f.open(&hash).unwrap().report().unwrap().phase,
        Phase::Restored
    );
}

#[test]
fn reopened_applied_files_require_restore_instead_of_confirmation_from_metadata() {
    let f = Fixture::new();
    let before = f.image("target", "payload-a");
    let mut publication = f.prepare().unwrap();
    let hash = publication.manifest_sha256().to_owned();
    publication.apply().unwrap();
    drop(publication);
    let mut reopened = f.open(&hash).unwrap();
    assert_eq!(reopened.report().unwrap().phase, Phase::Applied);
    assert!(reopened.confirm().is_err());
    reopened.restore().unwrap();
    assert_eq!(f.image("target", "payload-a"), before);
}

#[test]
fn scope_and_roles_reject_core_changes_aliases_links_attributes_and_large_files_before_staging() {
    for scenario in [
        "core",
        "duplicate",
        "nested",
        "tooMany",
        "sameRoot",
        "symlink",
        "hardlink",
        "attribute",
        "flags",
        "large",
    ] {
        let f = Fixture::new();
        let mut request = plan();
        let mut names = vec!["payload-a".into(), "payload-b".into()];
        match scenario {
            "core" => {
                request.package = "elysiumd".into();
                request.changes[0].package = "elysiumd".into();
            }
            "duplicate" => names = vec!["payload-a".into(), "payload-a".into()],
            "nested" => names = vec!["../payload-a".into()],
            "tooMany" => names = (0..9).map(|n| format!("file-{n}")).collect(),
            "symlink" => {
                fs::remove_file(f.path("target").join("payload-a")).unwrap();
                symlink(
                    f.path("candidate").join("payload-a"),
                    f.path("target").join("payload-a"),
                )
                .unwrap();
            }
            "hardlink" => {
                fs::hard_link(
                    f.path("target").join("payload-a"),
                    f.path("target").join("alias"),
                )
                .unwrap();
            }
            "attribute" => {
                let file = File::open(f.path("target").join("payload-a")).unwrap();
                let name = CString::new("user.publication").unwrap();
                assert_eq!(
                    unsafe {
                        libc::fsetxattr(
                            file.as_raw_fd(),
                            name.as_ptr(),
                            b"test".as_ptr().cast(),
                            4,
                            0,
                        )
                    },
                    0
                );
            }
            "flags" => {
                crate::package_backup_flags::apply(
                    &File::open(f.path("target").join("payload-a")).unwrap(),
                    0x40,
                )
                .unwrap();
            }
            "large" => f.write(
                "candidate",
                "payload-a",
                &vec![b'x'; FILE_BYTES + 1],
                0o644,
                2000,
            ),
            _ => (),
        }
        let candidate = if scenario == "sameRoot" {
            f.path("target")
        } else {
            f.path("candidate")
        };
        assert!(
            Publication::prepare(
                &f.path("target"),
                &candidate,
                &f.path("journal"),
                &request,
                names
            )
            .is_err(),
            "{scenario}"
        );
        assert!(f.staged().is_empty(), "{scenario}");
        assert_eq!(fs::read_dir(f.path("journal")).unwrap().count(), 0);
    }
}

#[test]
fn changed_input_or_replaced_root_is_preserved_instead_of_overwritten() {
    let f = Fixture::new();
    let original_b = f.image("target", "payload-b");
    let mut publication = f.prepare().unwrap();
    f.write("target", "payload-a", b"foreign change", 0o644, 4000);
    assert!(publication.apply().is_err());
    assert!(publication.restore().is_err());
    assert_eq!(
        fs::read(f.path("target").join("payload-a")).unwrap(),
        b"foreign change"
    );
    assert_eq!(f.image("target", "payload-b"), original_b);
    drop(publication);
    let second = Fixture::new();
    let mut publication = second.prepare().unwrap();
    let hash = publication.manifest_sha256().to_owned();
    fs::rename(second.path("target"), second.path("detached")).unwrap();
    fs::create_dir(second.path("target")).unwrap();
    fs::set_permissions(second.path("target"), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(publication.apply().is_err());
    drop(publication);
    assert!(second.open(&hash).is_err());
    assert_eq!(
        fs::read(second.path("detached").join("payload-a")).unwrap(),
        b"original"
    );
}

#[test]
fn corrupt_current_state_manifest_or_unknown_staging_never_authorizes_recovery_writes() {
    for kind in [
        "hash",
        "manifest",
        "manifestMode",
        "state",
        "journalMember",
        "staging",
    ] {
        let f = Fixture::new();
        let before = f.image("target", "payload-a");
        let publication = f.prepare().unwrap();
        let hash = publication.manifest_sha256().to_owned();
        drop(publication);
        match kind {
            "manifestMode" => fs::set_permissions(
                f.path("journal").join(MANIFEST),
                fs::Permissions::from_mode(0o644),
            )
            .unwrap(),
            "manifest" => {
                let mut file = File::options()
                    .write(true)
                    .open(f.path("journal").join(MANIFEST))
                    .unwrap();
                file.write_all(b"broken").unwrap();
            }
            "state" => {
                let mut file = File::options()
                    .write(true)
                    .open(f.path("journal").join(STATE))
                    .unwrap();
                file.write_all(b"broken").unwrap();
            }
            "journalMember" => f.write("journal", "foreign", b"keep", 0o600, 1000),
            "staging" => f.write("target", ".elysium-payload-foreign", b"keep", 0o600, 1000),
            _ => (),
        }
        let expected_hash = if kind == "hash" { "0".repeat(64) } else { hash };
        assert!(f.open(&expected_hash).is_err(), "{kind}");
        assert_eq!(f.image("target", "payload-a"), before);
        if kind == "staging" {
            assert_eq!(
                fs::read(f.path("target").join(".elysium-payload-foreign")).unwrap(),
                b"keep"
            );
        }
    }
}

#[test]
fn interrupted_terminal_cleanup_is_idempotent_and_does_not_delete_a_foreign_replacement() {
    let f = Fixture::new();
    let mut publication = f.prepare().unwrap();
    let hash = publication.manifest_sha256().to_owned();
    publication.apply().unwrap();
    publication.advance(Phase::Committed).unwrap();
    let first = publication.manifest.temporary(0);
    fs::remove_file(f.path("target").join(&first)).unwrap();
    drop(publication);
    let mut reopened = f.open(&hash).unwrap();
    reopened.confirm().unwrap();
    assert!(f.staged().is_empty());
    drop(reopened);
    let second = Fixture::new();
    let mut publication = second.prepare().unwrap();
    publication.apply().unwrap();
    publication.advance(Phase::Committed).unwrap();
    let name = publication.manifest.temporary(0);
    fs::remove_file(second.path("target").join(&name)).unwrap();
    second.write("target", &name, b"foreign", 0o600, 3000);
    assert!(publication.confirm().is_err());
    assert_eq!(
        fs::read(second.path("target").join(name)).unwrap(),
        b"foreign"
    );
}

#[test]
fn independent_process_reopens_applied_files_and_restores_without_replaying_publication() {
    const ROLE: &str = "ELYSIUM_PUBLICATION_TEST_ROLE";
    const ROOT: &str = "ELYSIUM_PUBLICATION_TEST_ROOT";
    const HASH: &str = "ELYSIUM_PUBLICATION_TEST_HASH";
    if let Some(role) = std::env::var_os(ROLE) {
        // Test executable only. The parent owns and removes the fresh fixture.
        let root = PathBuf::from(std::env::var_os(ROOT).unwrap());
        assert_eq!(root.parent(), Some(std::env::temp_dir().as_path()));
        assert!(
            root.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("elysium-file-publication-")
        );
        let target = root.join("target");
        let journal = root.join("journal");
        let mut publication = match role.to_str().unwrap() {
            "apply" => Publication::prepare(
                &target,
                &root.join("candidate"),
                &journal,
                &plan(),
                vec!["payload-a".into(), "payload-b".into()],
            )
            .unwrap(),
            "restore" => {
                Publication::open(&target, &journal, &plan(), &std::env::var(HASH).unwrap())
                    .unwrap()
            }
            _ => panic!("invalid test role"),
        };
        let record = match role.to_str().unwrap() {
            "apply" => {
                let bytes = serde_json::to_vec(&serde_json::json!({
                    "manifestSha256": publication.manifest_sha256(),
                    "pid": std::process::id(),
                }))
                .unwrap();
                let mut binding = File::create_new(root.join("binding.json")).unwrap();
                binding
                    .set_permissions(fs::Permissions::from_mode(0o600))
                    .unwrap();
                binding.write_all(&bytes).unwrap();
                binding.sync_all().unwrap();
                open_directory(&root).unwrap().sync_all().unwrap();
                publication.apply().unwrap();
                assert_eq!(publication.report().unwrap().phase, Phase::Applied);
                "applied.json"
            }
            "restore" => {
                assert_eq!(publication.report().unwrap().phase, Phase::Applied);
                assert!(publication.apply().is_err());
                assert!(publication.confirm().is_err());
                publication.restore().unwrap();
                assert_eq!(publication.report().unwrap().phase, Phase::Restored);
                "restored.json"
            }
            _ => unreachable!(),
        };
        fs::write(
            root.join(record),
            serde_json::to_vec(&serde_json::json!({
                "pid": std::process::id(), "report": publication.report().unwrap(),
            }))
            .unwrap(),
        )
        .unwrap();
        return;
    }
    let f = Fixture::new();
    let before_a = f.image("target", "payload-a");
    let before_b = f.image("target", "payload-b");
    let run = |role: &str, hash: &str| {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "package_file_publication::tests::independent_process_reopens_applied_files_and_restores_without_replaying_publication", "--test-threads=1", "--nocapture"])
            .env(ROLE, role).env(ROOT, &f.0).env(HASH, hash)
            .output().unwrap();
        assert!(
            output.status.success(),
            "child {role}: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    };
    run("apply", "");
    let binding: serde_json::Value =
        serde_json::from_slice(&fs::read(f.0.join("binding.json")).unwrap()).unwrap();
    let hash = binding["manifestSha256"].as_str().unwrap();
    assert!(fingerprint(hash));
    assert_eq!(
        fs::read(f.path("target").join("payload-a")).unwrap(),
        b"candidate"
    );
    assert_eq!(
        f.open(hash).unwrap().report().unwrap().phase,
        Phase::Applied
    );
    run("restore", hash);
    let applied: serde_json::Value =
        serde_json::from_slice(&fs::read(f.0.join("applied.json")).unwrap()).unwrap();
    let restored: serde_json::Value =
        serde_json::from_slice(&fs::read(f.0.join("restored.json")).unwrap()).unwrap();
    assert_eq!(binding["pid"], applied["pid"]);
    assert_ne!(applied["pid"], restored["pid"]);
    assert_ne!(restored["pid"], std::process::id());
    assert_eq!(f.image("target", "payload-a"), before_a);
    assert_eq!(f.image("target", "payload-b"), before_b);
    assert!(f.staged().is_empty());
    let mut reopened = f.open(hash).unwrap();
    reopened.restore().unwrap();
    assert!(reopened.apply().is_err());
    assert!(reopened.confirm().is_err());
}

#[test]
fn directory_enumeration_has_an_exact_entry_limit_and_never_stages_on_overflow() {
    let f = Fixture::new();
    for i in 2..DIRECTORY_ENTRIES {
        f.write("target", &format!("unrelated-{i}"), b"keep", 0o600, 1000);
    }
    let root = Root::open(&f.path("target")).unwrap();
    assert_eq!(root.names().unwrap().len(), DIRECTORY_ENTRIES);
    drop(root);
    assert!(f.prepare().is_err());
    assert!(f.staged().is_empty());
    let root = Root::open(&f.path("target")).unwrap();
    f.write("target", "one-too-many", b"preserve", 0o600, 1000);
    assert!(root.names().is_err());
    drop(root);
    let before = f.image("target", "payload-a");
    assert!(f.prepare().is_err());
    assert!(f.staged().is_empty());
    assert_eq!(fs::read_dir(f.path("journal")).unwrap().count(), 0);
    assert_eq!(f.image("target", "payload-a"), before);
    assert_eq!(
        fs::read(f.path("target").join("one-too-many")).unwrap(),
        b"preserve"
    );
}

#[test]
fn directory_growth_after_preparation_refuses_mutation_and_preserves_foreign_members() {
    let f = Fixture::new();
    let before = f.image("target", "payload-a");
    let mut publication = f.prepare().unwrap();
    // The two original members and two owned staging files also count.
    for i in 4..=DIRECTORY_ENTRIES {
        f.write("target", &format!("unrelated-{i}"), b"keep", 0o600, 1000);
    }
    assert!(publication.report().is_err());
    assert!(publication.apply().is_err());
    assert!(publication.restore().is_err());
    assert_eq!(f.image("target", "payload-a"), before);
    assert_eq!(f.staged().len(), 2);
    assert_eq!(
        fs::read(f.path("target").join("unrelated-64")).unwrap(),
        b"keep"
    );
}

#[test]
fn directory_capacity_includes_all_staging_names_before_the_first_write() {
    for accepted in [true, false] {
        let f = Fixture::new();
        let count = DIRECTORY_ENTRIES - if accepted { 2 } else { 1 };
        for i in 2..count {
            f.write("target", &format!("unrelated-{i}"), b"keep", 0o600, 1000);
        }
        let result = f.prepare();
        if accepted {
            let mut publication = result.unwrap();
            assert_eq!(
                fs::read_dir(f.path("target")).unwrap().count(),
                DIRECTORY_ENTRIES
            );
            publication.restore().unwrap();
            assert!(f.staged().is_empty());
            assert_eq!(fs::read_dir(f.path("target")).unwrap().count(), count);
        } else {
            assert!(result.is_err());
            assert!(f.staged().is_empty());
            assert_eq!(fs::read_dir(f.path("journal")).unwrap().count(), 0);
        }
        assert_eq!(
            fs::read(f.path("target").join("payload-a")).unwrap(),
            b"original"
        );
    }
}

#[test]
fn boot_journal_accepts_noatime_and_keeps_the_selected_directory_flags_pinned() {
    let fixture = Fixture::new();
    let path = fixture.path("journal");
    let dir = File::open(&path).unwrap();
    package_backup_flags::apply(&dir, NOATIME).unwrap();
    assert!(Root::open(&path).is_err());
    let boot = Root::open_boot_journal(&path).unwrap();
    assert_eq!(boot.flags, NOATIME);
    let file = create(&boot, STATE, b"slot", 0o600, None, 0).unwrap();
    assert_eq!(file_flags(&file).unwrap(), 0);
    package_backup_flags::apply(&dir, 0).unwrap();
    assert!(boot.validate().is_err());
    drop(boot);
    package_backup_flags::apply(&dir, 0x40).unwrap();
    assert!(Root::open_boot_journal(&path).is_err());
}

#[test]
fn publication_preserves_noatime_and_restores_the_original_flags() {
    let f = Fixture::new();
    for (role, leaf) in [("candidate", "payload-a"), ("target", "payload-b")] {
        package_backup_flags::apply(&File::open(f.path(role).join(leaf)).unwrap(), NOATIME)
            .unwrap();
    }
    let before_a = f.image("target", "payload-a");
    let before_b = f.image("target", "payload-b");
    let mut publication = f.prepare().unwrap();
    let hash = publication.manifest_sha256().to_owned();
    publication.apply().unwrap();
    assert_eq!(f.image("target", "payload-a").flags, NOATIME);
    assert_eq!(f.image("target", "payload-b").flags, 0);
    drop(publication);
    f.open(&hash).unwrap().restore().unwrap();
    assert_eq!(f.image("target", "payload-a"), before_a);
    assert_eq!(f.image("target", "payload-b"), before_b);
}
