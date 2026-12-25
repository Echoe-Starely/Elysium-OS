//! Synthetic content binding fixtures; real signature/workload acceptance is separate.
use super::*;
use crate::package_transaction::{BackupBinding, ServiceObservationBinding, WorkloadBinding};
struct Fixture {
    root: PathBuf,
    candidate: PathBuf,
    plan: Plan,
    selection: OrdinarySelection,
    admitted: Record,
}
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "elysium-file-release-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        for role in ["installed", "candidate", "target", "journal"] {
            fs::create_dir(root.join(role)).unwrap();
            fs::set_permissions(root.join(role), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let version = "2025.12.02~40493a65-r1";
        let plan: Plan = serde_json::from_value(serde_json::json!({"action":"upgrade","package":"libnl-tiny1","beforeFingerprint":"a".repeat(64),"changes":[{"action":"upgrade","package":"libnl-tiny1","fromVersion":"0-r0","toVersion":version}]})).unwrap();
        let db = |v| {
            format!(
                "P:libnl-tiny1\nV:{v}\nA:x86_64\nF:lib/apk/packages\nR:libnl-tiny1.list\nF:usr/lib\nR:libnl-tiny.so.1\n\n"
            )
        };
        let before = db("0-r0");
        let mut selection = OrdinarySelection::capture(&plan, &before).unwrap();
        // This fixture changes expected bytes only inside the unit test. It does
        // not exercise or manufacture a real signature or admission capability.
        selection.files[0].bytes = 13;
        selection.files[0].sha256 = digest(b"fixture after");
        let list = b"usr/lib/libnl-tiny.so.1\n";
        selection.package_list.bytes = list.len() as u64;
        selection.package_list.sha256 = digest(list);
        let first = Record::prepared(plan.clone())
            .unwrap()
            .bind_backup(BackupBinding {
                manifest_sha256: "b".repeat(64),
                plan_sha256: plan.digest(),
                scope: "candidateFilesOnly".into(),
                service_observation: Some(ServiceObservationBinding {
                    file_sha256: "c".repeat(64),
                    plan_sha256: plan.digest(),
                    bytes: 100,
                    scope: "persistentProcdObservationOnly".into(),
                }),
            })
            .unwrap();
        let admitted = first
            .applying_with_workload(WorkloadBinding {
                schema_version: 1,
                plan_sha256: plan.digest(),
                run_id: "d".repeat(64),
                boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
                cgroup_device: 28,
                cgroup_inode: 42,
            })
            .unwrap();
        let f = Self {
            candidate: root.join("candidate"),
            root,
            plan,
            selection,
            admitted,
        };
        for (role, version) in [("installed", "0-r0"), ("candidate", version)] {
            for dir in ["lib/apk/db", "lib/apk/packages", "etc/apk", "usr/lib"] {
                fs::create_dir_all(f.path(role).join(dir)).unwrap();
            }
            f.write(
                role,
                "lib/apk/db/installed",
                db(version).as_bytes(),
                0o644,
                1000,
            );
            f.write(role, "lib/apk/db/scripts.tar.gz", b"", 0o644, 1000);
            f.write(role, "lib/apk/db/triggers", b"", 0o644, 1000);
            f.write(
                role,
                "etc/apk/world",
                format!("libnl-tiny1={version}\n").as_bytes(),
                0o644,
                1000,
            );
            f.write(
                role,
                "lib/apk/packages/libnl-tiny1.list",
                list,
                f.selection.package_list.mode,
                f.selection.package_list.mtime,
            );
        }
        f.write(
            "installed",
            "usr/lib/libnl-tiny.so.1",
            b"fixture before",
            0o644,
            1000,
        );
        f.write("target", "libnl-tiny.so.1", b"fixture before", 0o644, 1000);
        f.write(
            "candidate",
            "usr/lib/libnl-tiny.so.1",
            b"fixture after",
            f.selection.files[0].mode,
            f.selection.files[0].mtime,
        );
        f
    }
    fn path(&self, role: &str) -> PathBuf {
        self.root.join(role)
    }
    fn write(&self, role: &str, path: &str, bytes: &[u8], mode: u32, time: u64) {
        let mut f = File::create(self.path(role).join(path)).unwrap();
        f.write_all(bytes).unwrap();
        f.set_permissions(fs::Permissions::from_mode(mode)).unwrap();
        f.set_times(FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(time)))
            .unwrap();
        f.sync_all().unwrap();
    }
    fn release(&self) -> io::Result<FileRelease<'_>> {
        FileRelease::capture_at(
            &self.plan,
            &self.candidate,
            &self.admitted,
            &self.selection,
            &self.path("installed"),
        )
    }

    fn copy_accounting(&self) {
        for (name, path, _) in TEST_RECORDS {
            let source = self.path("installed").join(path);
            let mode = fs::metadata(&source).unwrap().mode() & 0o7777;
            let time = fs::metadata(&source).unwrap().mtime() as u64;
            self.write("target", name, &fs::read(source).unwrap(), mode, time);
        }
    }
}

const TEST_RECORDS: [(&str, &str, usize); 5] = [
    ("apk-record-installed", "lib/apk/db/installed", 1024 * 1024),
    (
        "apk-record-scripts",
        "lib/apk/db/scripts.tar.gz",
        1024 * 1024,
    ),
    ("apk-record-triggers", "lib/apk/db/triggers", FILE_BYTES),
    ("apk-record-world", "etc/apk/world", FILE_BYTES),
    (
        "apk-record-list",
        "lib/apk/packages/libnl-tiny1.list",
        FILE_BYTES,
    ),
];

fn native_images(f: &Fixture) -> Vec<(&'static str, usize, Image)> {
    let root = open_directory(&f.path("installed")).unwrap();
    let mut images: Vec<_> = TEST_RECORDS
        .iter()
        .map(|(_, path, limit)| (*path, *limit, Image::read(&root, path, *limit).unwrap().0))
        .collect();
    images.push((
        "usr/lib/libnl-tiny.so.1",
        FILE_BYTES,
        Image::read(&root, "usr/lib/libnl-tiny.so.1", FILE_BYTES)
            .unwrap()
            .0,
    ));
    images
}

#[test]
fn active_joint_candidate_database_binds_original_inodes_and_refuses_unverified_recovery_payload() {
    let f = Fixture::new();
    f.write(
        "installed",
        "lib/apk/db/scripts.tar.gz",
        &vec![b'a'; 128 * 1024],
        0o644,
        1000,
    );
    f.write(
        "candidate",
        "lib/apk/db/scripts.tar.gz",
        &vec![b'b'; 128 * 1024],
        0o644,
        2000,
    );
    for path in ["usr/lib", "lib/apk/db", "etc/apk", "lib/apk/packages"] {
        package_backup_flags::apply(
            &open_directory(&f.path("installed").join(path)).unwrap(),
            NOATIME,
        )
        .unwrap();
    }
    fs::set_permissions(
        f.path("installed").join("lib/apk/db"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let before = native_images(&f);
    let release = f.release().unwrap();
    let mut publication = release
        .prepare_active_selected(&f.path("journal"), true)
        .unwrap();
    let hash = publication.manifest_sha256().to_owned();
    assert_eq!(
        publication.report().unwrap().scope,
        "activePayloadAndApkPublication"
    );
    publication.apply().unwrap();
    for (_, path, _) in TEST_RECORDS {
        assert_eq!(
            fs::read(f.path("installed").join(path)).unwrap(),
            fs::read(f.path("candidate").join(path)).unwrap()
        );
    }
    publication.verify_restore_accounting(&f.plan).unwrap();
    // The fixture's synthetic payload must never pass compiled signed metadata.
    let error = publication
        .verify_active_recovery_scope(&f.plan)
        .unwrap_err();
    assert!(error.to_string().contains("authenticated payload"));
    publication.restore().unwrap();
    publication.restore().unwrap();
    drop(publication);
    let error = Publication::open_selected(
        &f.path("installed").join("usr/lib"),
        &f.path("journal"),
        &f.plan,
        &hash,
        Some("usr/lib"),
        false,
        false,
    )
    .err()
    .unwrap();
    assert!(error.to_string().contains("authenticated payload"));
    assert_eq!(native_images(&f), before);
    release
        .binding()
        .verify_accounting_at(&f.plan, &f.path("installed"))
        .unwrap();
}

#[test]
fn active_joint_mixed_directories_restore_without_replaying_candidate_files() {
    let f = Fixture::new();
    let before = native_images(&f);
    let release = f.release().unwrap();
    let mut publication = release
        .prepare_active_selected(&f.path("journal"), true)
        .unwrap();
    publication.advance(Phase::Switching).unwrap();
    for name in ["apk-record-installed", "apk-record-world"] {
        let index = publication
            .manifest
            .members
            .iter()
            .position(|m| m.name == name)
            .unwrap();
        publication.swap_member(index, true).unwrap();
    }
    publication.verify_restore_accounting(&f.plan).unwrap();
    assert!(publication.apply().is_err());
    publication.restore().unwrap();
    assert_eq!(native_images(&f), before);
}

#[test]
fn active_joint_original_and_candidate_record_drift_refuse_before_staging() {
    for original in [true, false] {
        let f = Fixture::new();
        let release = f.release().unwrap();
        f.write(
            if original { "installed" } else { "candidate" },
            "etc/apk/world",
            b"foreign\n",
            0o644,
            1000,
        );
        assert!(
            release
                .prepare_active_selected(&f.path("journal"), true)
                .is_err()
        );
        assert!(fs::read_dir(f.path("journal")).unwrap().next().is_none());
        for path in ["usr/lib", "lib/apk/db", "etc/apk", "lib/apk/packages"] {
            assert!(
                fs::read_dir(f.path("installed").join(path))
                    .unwrap()
                    .all(|e| !e.unwrap().file_name().to_string_lossy().starts_with(PREFIX))
            );
        }
    }
}

#[test]
fn active_joint_foreign_record_refuses_all_exchanges_and_health_failure_restores_the_group() {
    let f = Fixture::new();
    let before = native_images(&f);
    let release = f.release().unwrap();
    let mut adapter = ActiveAdapter {
        file: f.path("installed").join("usr/lib/libnl-tiny.so.1"),
        fail_health: true,
        events: vec![],
    };
    let mut prepared = release
        .stage_active_joint(&f.path("journal"), &mut adapter, |_| Ok(()))
        .unwrap();
    assert!(prepared.apply_active(&mut adapter).is_err());
    assert_eq!(native_images(&f), before);
    assert!(adapter.events.iter().any(|e| e == "start-original"));

    let f = Fixture::new();
    let release = f.release().unwrap();
    let mut publication = release
        .prepare_active_selected(&f.path("journal"), true)
        .unwrap();
    publication.apply().unwrap();
    let installed = fs::read(f.path("installed").join("lib/apk/db/installed")).unwrap();
    f.write("installed", "etc/apk/world", b"foreign\n", 0o644, 1000);
    assert!(publication.verify_restore_accounting(&f.plan).is_err());
    assert!(publication.restore().is_err());
    assert_eq!(
        fs::read(f.path("installed").join("lib/apk/db/installed")).unwrap(),
        installed
    );
}

#[test]
fn joint_publication_reopens_and_rolls_back_mixed_payload_and_records() {
    let f = Fixture::new();
    let old = vec![b'a'; 128 * 1024];
    let new = vec![b'b'; 128 * 1024];
    f.write("installed", "lib/apk/db/scripts.tar.gz", &old, 0o644, 1000);
    f.write("candidate", "lib/apk/db/scripts.tar.gz", &new, 0o644, 2000);
    f.copy_accounting();
    let target = f.path("target");
    let journal = f.path("journal");
    let pin = open_directory(&target).unwrap();
    let original = |leaf, limit| Image::read(&pin, leaf, limit).unwrap().0;
    let mut prior: Vec<_> = TEST_RECORDS
        .iter()
        .map(|(name, _, limit)| (*name, *limit, original(name, *limit)))
        .collect();
    prior.push((
        "libnl-tiny.so.1",
        FILE_BYTES,
        original("libnl-tiny.so.1", FILE_BYTES),
    ));
    let release = f.release().unwrap();
    let mut publication = release.prepare_joint_private(&target, &journal).unwrap();
    assert_eq!(
        publication.report().unwrap().scope,
        "privatePayloadAndApkPublication"
    );
    assert_eq!(publication.report().unwrap().files, 6);
    let expected = publication.manifest_sha256().to_owned();
    publication.advance(Phase::Switching).unwrap();
    for name in ["apk-record-scripts", "libnl-tiny.so.1"] {
        let index = publication
            .manifest
            .members
            .iter()
            .position(|m| m.name == name)
            .unwrap();
        publication.swap_member(index, true).unwrap();
    }
    assert_eq!(fs::read(target.join("apk-record-scripts")).unwrap(), new);
    assert_eq!(
        fs::read(target.join("libnl-tiny.so.1")).unwrap(),
        b"fixture after"
    );
    drop(publication);
    let mut reopened = Publication::open(&target, &journal, &f.plan, &expected).unwrap();
    reopened.restore().unwrap();
    assert_eq!(reopened.report().unwrap().phase, Phase::Restored);
    for (name, limit, image) in prior {
        assert_eq!(original(name, limit), image, "{name}");
    }
}

#[test]
fn joint_publication_refuses_unbound_or_oversized_accounting_before_staging() {
    for scenario in ["target", "candidate", "size"] {
        let f = Fixture::new();
        if scenario == "size" {
            f.write(
                "candidate",
                "lib/apk/db/scripts.tar.gz",
                &vec![0; 1024 * 1024 + 1],
                0o644,
                1000,
            );
        }
        f.copy_accounting();
        let release = f.release().unwrap();
        match scenario {
            "target" => f.write("target", "apk-record-world", b"foreign\n", 0o644, 1000),
            "candidate" => f.write(
                "candidate",
                "lib/apk/db/scripts.tar.gz",
                b"foreign",
                0o644,
                1000,
            ),
            _ => (),
        }
        assert!(
            release
                .prepare_joint_private(&f.path("target"), &f.path("journal"))
                .is_err(),
            "{scenario}"
        );
        assert!(fs::read_dir(f.path("journal")).unwrap().next().is_none());
        assert_eq!(fs::read_dir(f.path("target")).unwrap().count(), 6);
        assert_eq!(
            fs::read(f.path("target").join("libnl-tiny.so.1")).unwrap(),
            b"fixture before"
        );
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct ActiveAdapter {
    file: PathBuf,
    fail_health: bool,
    events: Vec<String>,
}

impl crate::package_activation::Service for ActiveAdapter {
    fn stop(&mut self) -> io::Result<()> {
        self.events.push("stop".into());
        Ok(())
    }
    fn start(&mut self, release: &str) -> io::Result<()> {
        self.events.push(format!("start-{release}"));
        let expected: &[u8] = if release == "original" {
            b"fixture before"
        } else {
            b"fixture after"
        };
        assert_eq!(fs::read(&self.file)?, expected);
        Ok(())
    }
    fn check_health(&mut self, release: &str) -> io::Result<()> {
        self.events.push(format!("health-{release}"));
        if self.fail_health && release != "original" {
            return Err(invalid("fixture health failure"));
        }
        Ok(())
    }
}

struct StatefulAdapter {
    base: ActiveAdapter,
    original: PathBuf,
    candidate: PathBuf,
    world: PathBuf,
    failure: &'static str,
}

impl crate::package_activation::Service for StatefulAdapter {
    fn stop(&mut self) -> io::Result<()> {
        self.base.stop()
    }
    fn prepare_switch(&mut self, _: &str, _: &str) -> io::Result<()> {
        self.base.events.push("prepare".into());
        if self.failure == "prepare" {
            return Err(invalid("state prepare failed"));
        }
        fs::copy(&self.original, &self.candidate)?;
        Ok(())
    }
    fn start(&mut self, release: &str) -> io::Result<()> {
        self.base.start(release)
    }
    fn check_health(&mut self, release: &str) -> io::Result<()> {
        self.base.check_health(release)?;
        if release == "original" {
            assert_eq!(fs::read(&self.original)?, b"41\n");
        } else {
            fs::write(&self.candidate, b"42\n")?;
        }
        Ok(())
    }
    fn sync_switch(&mut self, _: &str) -> io::Result<()> {
        self.base.events.push("sync".into());
        assert_eq!(fs::read(&self.candidate)?, b"42\n");
        if self.failure == "sync" {
            return Err(invalid("state sync failed"));
        }
        if self.failure == "package-drift" {
            fs::write(&self.world, b"foreign\n")?;
        }
        File::open(&self.candidate)?.sync_all()
    }
}

fn stateful_adapter(f: &Fixture, failure: &'static str) -> StatefulAdapter {
    let original = f.root.join("original-counter");
    fs::write(&original, b"41\n").unwrap();
    StatefulAdapter {
        base: ActiveAdapter {
            file: f.path("installed").join("usr/lib/libnl-tiny.so.1"),
            fail_health: false,
            events: vec![],
        },
        original,
        candidate: f.root.join("candidate-counter"),
        world: f.path("installed").join("etc/apk/world"),
        failure,
    }
}

#[test]
fn active_service_preparation_and_sync_failures_preserve_original_state_and_files() {
    for failure in ["prepare", "sync"] {
        let f = Fixture::new();
        let before = native_images(&f);
        let release = f.release().unwrap();
        let mut adapter = stateful_adapter(&f, failure);
        let staged = release.stage_active_joint(&f.path("journal"), &mut adapter, |_| Ok(()));
        let error = if failure == "prepare" {
            staged.err().unwrap()
        } else {
            staged.unwrap().apply_active(&mut adapter).unwrap_err()
        };
        assert!(error.to_string().contains(failure));
        assert_eq!(native_images(&f), before);
        assert_eq!(fs::read(&adapter.original).unwrap(), b"41\n");
        assert!(adapter.base.events.iter().any(|e| e == "start-original"));
        if failure == "sync" {
            assert_eq!(fs::read(&adapter.candidate).unwrap(), b"42\n");
        }
    }
}

#[test]
fn active_service_sync_cannot_return_success_after_changing_a_published_package_record() {
    let f = Fixture::new();
    let release = f.release().unwrap();
    let mut adapter = stateful_adapter(&f, "package-drift");
    let mut staged = release
        .stage_active_joint(&f.path("journal"), &mut adapter, |_| Ok(()))
        .unwrap();
    assert!(staged.apply_active(&mut adapter).is_err());
    assert!(staged.verify_restore_accounting(&f.plan).is_err());
    assert!(!adapter.base.events.iter().any(|e| e == "start-original"));
    assert_eq!(
        fs::read(f.path("installed").join("usr/lib/libnl-tiny.so.1")).unwrap(),
        b"fixture after"
    );
    assert_eq!(fs::read(&adapter.world).unwrap(), b"foreign\n");
    assert_eq!(fs::read(&adapter.original).unwrap(), b"41\n");
}

#[test]
fn active_parent_reopens_and_restores_original_inode_without_touching_other_files() {
    let f = Fixture::new();
    let parent = f.path("installed").join("usr/lib");
    for n in 0..70 {
        fs::write(parent.join(format!("unrelated-{n}")), b"retained").unwrap();
    }
    let root = open_directory(&parent).unwrap();
    package_backup_flags::apply(&root, NOATIME).unwrap();
    let before = Image::read(&root, "libnl-tiny.so.1", FILE_BYTES).unwrap().0;
    let other = Image::read(&root, "unrelated-69", FILE_BYTES).unwrap().0;
    let release = f.release().unwrap();
    let mut adapter = ActiveAdapter {
        file: parent.join("libnl-tiny.so.1"),
        fail_health: false,
        events: vec![],
    };
    let report = release
        .publish_active(&f.path("journal"), &mut adapter, |p| {
            assert_eq!(p.report()?.phase, Phase::Prepared);
            assert_eq!(Image::read(&root, "libnl-tiny.so.1", FILE_BYTES)?.0, before);
            Ok(())
        })
        .unwrap();
    assert_eq!(report.scope, "activeOrdinaryFilePublication");
    assert_eq!(report.phase, Phase::Applied);
    assert!(
        Publication::open(
            &parent,
            &f.path("journal"),
            &f.plan,
            &report.manifest_sha256
        )
        .is_err()
    );
    package_backup_flags::apply(&root, 0).unwrap();
    assert!(
        Publication::open_selected(
            &parent,
            &f.path("journal"),
            &f.plan,
            &report.manifest_sha256,
            Some("usr/lib"),
            false,
            false,
        )
        .is_err()
    );
    package_backup_flags::apply(&root, NOATIME).unwrap();
    let mut reopened = Publication::open_selected(
        &parent,
        &f.path("journal"),
        &f.plan,
        &report.manifest_sha256,
        Some("usr/lib"),
        false,
        false,
    )
    .unwrap();
    assert!(reopened.confirm().is_err());
    reopened.restore().unwrap();
    reopened.restore().unwrap();
    assert_eq!(
        Image::read(&root, "libnl-tiny.so.1", FILE_BYTES).unwrap().0,
        before
    );
    assert_eq!(
        Image::read(&root, "unrelated-69", FILE_BYTES).unwrap().0,
        other
    );
    assert_eq!(fs::read_dir(&parent).unwrap().count(), 71);
    release
        .binding()
        .verify_accounting_at(&f.plan, &f.path("installed"))
        .unwrap();
}

#[test]
fn active_publication_rejects_replaced_inode_parent_and_writable_directory_before_staging() {
    for case in ["inode", "parent", "mode"] {
        let f = Fixture::new();
        let parent = f.path("installed").join("usr/lib");
        let release = f.release().unwrap();
        match case {
            "inode" => {
                f.write(
                    "installed",
                    "usr/lib/replacement",
                    b"fixture before",
                    0o644,
                    1000,
                );
                fs::rename(parent.join("replacement"), parent.join("libnl-tiny.so.1")).unwrap();
            }
            "parent" => {
                let moved = f.root.join("saved-parent");
                fs::rename(&parent, &moved).unwrap();
                fs::create_dir(&parent).unwrap();
                fs::rename(
                    moved.join("libnl-tiny.so.1"),
                    parent.join("libnl-tiny.so.1"),
                )
                .unwrap();
            }
            _ => fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).unwrap(),
        }
        assert!(
            release.prepare_active(&f.path("journal")).is_err(),
            "{case}"
        );
        assert!(fs::read_dir(f.path("journal")).unwrap().next().is_none());
        assert_eq!(fs::read_dir(parent).unwrap().count(), 1);
    }
}

#[test]
fn active_health_and_binding_failures_restore_original_before_restart() {
    for health in [false, true] {
        let f = Fixture::new();
        let parent = f.path("installed").join("usr/lib");
        let root = open_directory(&parent).unwrap();
        let before = Image::read(&root, "libnl-tiny.so.1", FILE_BYTES).unwrap().0;
        let mut adapter = ActiveAdapter {
            file: parent.join("libnl-tiny.so.1"),
            fail_health: health,
            events: vec![],
        };
        let error = f
            .release()
            .unwrap()
            .publish_active(&f.path("journal"), &mut adapter, |_| {
                if health {
                    Ok(())
                } else {
                    Err(invalid("fixture binding failure"))
                }
            })
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains(if health { "health" } else { "binding" })
        );
        assert_eq!(
            Image::read(&root, "libnl-tiny.so.1", FILE_BYTES).unwrap().0,
            before
        );
        assert_eq!(
            &adapter.events[adapter.events.len() - 3..],
            ["stop", "start-original", "health-original"]
        );
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 1);
    }
}
#[test]
fn bound_private_publication_uses_original_relative_paths_and_restores_the_private_inode() {
    let f = Fixture::new();
    let release = f.release().unwrap();
    let before = Image::read(
        &open_directory(&f.path("target")).unwrap(),
        "libnl-tiny.so.1",
        FILE_BYTES,
    )
    .unwrap()
    .0;
    let mut publication = release
        .prepare_private(&f.path("target"), &f.path("journal"))
        .unwrap();
    let hash = publication.manifest_sha256().to_owned();
    let binding = publication.report().unwrap().release.unwrap();
    assert_eq!(binding.admitted_record_sha256, f.admitted.digest());
    assert_eq!(binding.artifact_sha256, f.selection.artifact_sha256);
    assert_eq!(
        binding.installed_database_sha256,
        f.selection.database_sha256
    );
    assert_ne!(
        binding.candidate_database_sha256,
        binding.installed_database_sha256
    );
    publication.apply().unwrap();
    assert_eq!(
        fs::read(f.path("target").join("libnl-tiny.so.1")).unwrap(),
        b"fixture after"
    );
    drop(publication);
    let mut reopened =
        Publication::open(&f.path("target"), &f.path("journal"), &f.plan, &hash).unwrap();
    assert_eq!(
        reopened
            .report()
            .unwrap()
            .release
            .unwrap()
            .candidate_database_sha256,
        binding.candidate_database_sha256
    );
    assert!(reopened.confirm().is_err());
    reopened.restore().unwrap();
    assert_eq!(
        Image::read(
            &open_directory(&f.path("target")).unwrap(),
            "libnl-tiny.so.1",
            FILE_BYTES
        )
        .unwrap()
        .0,
        before
    );
    assert_eq!(
        fs::read(f.path("installed").join("usr/lib/libnl-tiny.so.1")).unwrap(),
        b"fixture before"
    );
    assert_eq!(release.report()["canExecute"], false);
    assert_eq!(release.report()["sourceWritersExcluded"], false);
}
#[test]
fn candidate_and_private_original_drift_refuse_before_any_staging() {
    for candidate in [true, false] {
        let f = Fixture::new();
        let release = f.release().unwrap();
        if candidate {
            f.write(
                "candidate",
                "usr/lib/libnl-tiny.so.1",
                b"foreign",
                0o644,
                1000,
            );
        } else {
            f.write("target", "libnl-tiny.so.1", b"foreign", 0o644, 1000);
        }
        assert!(
            release
                .prepare_private(&f.path("target"), &f.path("journal"))
                .is_err()
        );
        assert_eq!(fs::read_dir(f.path("target")).unwrap().count(), 1);
        assert_eq!(fs::read_dir(f.path("journal")).unwrap().count(), 0);
    }
}
#[test]
fn source_database_candidate_ownership_and_authenticated_content_must_all_match() {
    for case in 0..4 {
        let f = Fixture::new();
        match case {
            0 => f.write(
                "installed",
                "lib/apk/db/installed",
                b"P:libnl-tiny1\nV:0-r0\nA:x86_64\n\n",
                0o644,
                1000,
            ),
            1 => f.write(
                "candidate",
                "lib/apk/db/installed",
                b"P:libnl-tiny1\nV:2025.12.02~40493a65-r1\nA:x86_64\n\n",
                0o644,
                1000,
            ),
            2 => f.write(
                "candidate",
                "usr/lib/libnl-tiny.so.1",
                b"unexpected",
                0o644,
                1000,
            ),
            _ => f.write(
                "candidate",
                "lib/apk/packages/libnl-tiny1.list",
                b"unexpected",
                0o644,
                1000,
            ),
        }
        assert!(f.release().is_err(), "case {case}");
    }
}

#[test]
fn original_apk_record_drift_refuses_each_affected_file() {
    for (path, different) in [
        (
            "lib/apk/db/installed",
            b"P:libnl-tiny1\nV:9\nA:all\n\n".as_slice(),
        ),
        ("lib/apk/db/scripts.tar.gz", b"changed scripts"),
        ("lib/apk/db/triggers", b"changed triggers"),
        ("etc/apk/world", b"libnl-tiny1\nunrelated\n"),
        ("lib/apk/packages/libnl-tiny1.list", b"changed list"),
    ] {
        let f = Fixture::new();
        let binding = f.release().unwrap().binding();
        binding
            .verify_accounting_at(&f.plan, &f.path("installed"))
            .unwrap();
        f.write("installed", path, different, 0o644, 1000);
        assert!(
            binding
                .verify_accounting_at(&f.plan, &f.path("installed"))
                .is_err(),
            "{path}"
        );
    }
}

#[test]
fn original_accounting_hashes_persist_and_legacy_manifests_still_check_installed_database() {
    let f = Fixture::new();
    let release = f.release().unwrap();
    let mut binding = release.binding();
    let observed = binding.accounting.as_ref().unwrap();
    assert_ne!(
        observed.original_state_sha256,
        observed.candidate_state_sha256
    );
    assert_eq!(
        observed.original_list_sha256,
        observed.candidate_list_sha256
    );
    let publication = release
        .prepare_private(&f.path("target"), &f.path("journal"))
        .unwrap();
    let digest = publication.manifest_sha256().to_owned();
    drop(publication);
    let publication =
        Publication::open(&f.path("target"), &f.path("journal"), &f.plan, &digest).unwrap();
    let loaded = publication
        .report()
        .unwrap()
        .release
        .unwrap()
        .accounting
        .unwrap();
    assert_eq!(loaded.original_state_sha256, observed.original_state_sha256);
    assert_eq!(loaded.candidate_list_sha256, observed.candidate_list_sha256);
    binding.accounting = None;
    assert!(
        !serde_json::to_value(&binding)
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("accounting")
    );
    binding
        .verify_accounting_at(&f.plan, &f.path("installed"))
        .unwrap();
    f.write(
        "installed",
        "lib/apk/db/installed",
        b"P:libnl-tiny1\nV:9\nA:all\n\n",
        0o644,
        1000,
    );
    assert!(
        binding
            .verify_accounting_at(&f.plan, &f.path("installed"))
            .is_err()
    );
}
