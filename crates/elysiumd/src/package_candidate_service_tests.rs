use super::*;
use std::{
    os::unix::fs::{PermissionsExt, symlink},
    time::{SystemTime, UNIX_EPOCH},
};
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let root = std::env::var_os("ELYSIUM_BACKUP_TEST_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(format!(
                "service-config-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let f = Self(root);
        drop(Coordinator::initialize(&f.path("journal")).unwrap());
        drop(Registry::initialize(&f.path("rc"), &f.path("ri")).unwrap());
        drop(Registry::initialize_candidate(&f.path("cc"), &f.path("ci")).unwrap());
        for n in ["rr", "cr"] {
            fs::create_dir(f.path(n)).unwrap();
            fs::set_permissions(f.path(n), fs::Permissions::from_mode(0o700)).unwrap();
        }
        f
    }
    fn path(&self, n: &str) -> PathBuf {
        self.0.join(n)
    }
    fn manifest(&self) -> Manifest {
        Manifest {
            schema_version: 1,
            paths: ["journal", "rc", "ri", "rr", "cc", "ci", "cr"].map(|n| self.path(n)),
            recovery_bytes: 192 * 1024 * 1024,
            candidate_bytes: 128 * 1024 * 1024,
        }
    }
    fn open(&self) -> Service {
        let m = self.manifest();
        Service::initialize(
            &self.path("config"),
            Layout {
                journal: &m.paths[0],
                workspaces: m.workspaces(),
            },
            m.sizes(),
        )
        .unwrap()
    }
}
#[test]
fn dispatch_pins_keep_original_inodes_without_holding_service_locks() {
    let f = Fixture::new();
    let service = f.open();
    let pin = service.pin_dispatch().unwrap();
    let expected = pin.fingerprint.clone();
    drop(service);
    let service = Service::open_for_dispatch(&f.path("config"), &expected).unwrap();
    assert!(service.inspect().unwrap().is_empty());
    drop(service);
    let config = f.path("config").join(NAME);
    let bytes = fs::read(&config).unwrap();
    fs::remove_file(&config).unwrap();
    assert_eq!(pin._pins[1].metadata().unwrap().nlink(), 0);
    fs::write(&config, bytes).unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    assert_ne!(
        identity(&pin._pins[1]).unwrap(),
        identity(&File::open(&config).unwrap()).unwrap()
    );
    assert!(Service::open_for_dispatch(&f.path("config"), &expected).is_err());
    for file in &pin._pins {
        assert_eq!(
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) },
            libc::FD_CLOEXEC
        );
    }
}
#[test]
fn dispatch_selection_reopens_only_the_original_configuration() {
    let f = Fixture::new();
    let service = f.open();
    let expected = service.dispatch_fingerprint().unwrap();
    drop(service);
    let reopened = Service::open_for_dispatch(&f.path("config"), &expected).unwrap();
    assert_eq!(reopened.dispatch_fingerprint().unwrap(), expected);
    assert!(reopened.inspect().unwrap().is_empty());
    drop(reopened);
    for invalid in ["bad".to_owned(), "a".repeat(64)] {
        assert!(Service::open_for_dispatch(&f.path("config"), &invalid).is_err());
    }
    assert!(
        Service::open(&f.path("config"))
            .unwrap()
            .inspect()
            .unwrap()
            .is_empty()
    );
}
#[test]
fn dispatch_selection_refuses_identical_bytes_in_a_replaced_file_or_root() {
    for replace_root in [false, true] {
        let f = Fixture::new();
        let service = f.open();
        let expected = service.dispatch_fingerprint().unwrap();
        drop(service);
        let config = f.path("config").join(NAME);
        let bytes = fs::read(&config).unwrap();
        if replace_root {
            fs::rename(f.path("config"), f.path("held-config")).unwrap();
            fs::create_dir(f.path("config")).unwrap();
            fs::set_permissions(f.path("config"), fs::Permissions::from_mode(0o700)).unwrap();
        } else {
            fs::rename(&config, f.path("held-config-file")).unwrap();
        }
        fs::write(&config, &bytes).unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(fs::read(&config).unwrap(), bytes);
        assert!(Service::open_for_dispatch(&f.path("config"), &expected).is_err());
        assert!(
            Service::open(&f.path("config"))
                .unwrap()
                .inspect()
                .unwrap()
                .is_empty()
        );
    }
}
#[test]
fn dispatch_selection_refuses_each_replaced_workspace_or_journal() {
    for name in ["journal", "rc", "ri", "rr", "cc", "ci", "cr"] {
        let f = Fixture::new();
        let service = f.open();
        let expected = service.dispatch_fingerprint().unwrap();
        drop(service);
        fs::rename(f.path(name), f.path("held-original")).unwrap();
        fs::create_dir(f.path(name)).unwrap();
        fs::set_permissions(f.path(name), fs::Permissions::from_mode(0o700)).unwrap();
        for item in fs::read_dir(f.path("held-original")).unwrap() {
            let item = item.unwrap();
            fs::copy(item.path(), f.path(name).join(item.file_name())).unwrap();
        }
        assert!(
            Service::open_for_dispatch(&f.path("config"), &expected).is_err(),
            "{name}"
        );
        assert!(
            Service::open(&f.path("config"))
                .unwrap()
                .inspect()
                .unwrap()
                .is_empty()
        );
    }
}
#[test]
fn dispatch_selection_refuses_a_valid_manifest_edit_without_allocating() {
    let f = Fixture::new();
    let service = f.open();
    let expected = service.dispatch_fingerprint().unwrap();
    drop(service);
    let path = f.path("config").join(NAME);
    let mut manifest: Manifest = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    manifest.candidate_bytes = 192 * 1024 * 1024;
    fs::write(path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    assert!(Service::open_for_dispatch(&f.path("config"), &expected).is_err());
    let mut registry = Registry::open_candidate(&f.path("cc"), &f.path("ci")).unwrap();
    assert!(registry.inspect().unwrap().is_empty());
}
#[test]
fn recovery_open_does_not_wait_for_surviving_worker_registry_locks() {
    let f = Fixture::new();
    drop(f.open());
    let registry = Registry::open(&f.path("rc"), &f.path("ri")).unwrap();
    assert_eq!(
        Service::open(&f.path("config")).err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    let mut recovery = RecoveryService::open(&f.path("config")).unwrap();
    assert!(recovery.inspect().unwrap().is_empty());
    assert_eq!(
        recovery
            .reconstruct(&"a".repeat(64))
            .err()
            .unwrap()
            .to_string(),
        "explicit owned startup reconciliation required"
    );
    assert_eq!(
        Coordinator::open(&f.path("journal")).err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        RecoveryService::open(&f.path("config"))
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    drop(recovery);
    drop(registry);
    assert!(
        Service::open(&f.path("config"))
            .unwrap()
            .inspect()
            .unwrap()
            .is_empty()
    );
}
#[test]
fn recovery_open_keeps_original_configuration_and_journal_pins() {
    let f = Fixture::new();
    drop(f.open());
    let recovery = RecoveryService::open(&f.path("config")).unwrap();
    fs::rename(f.path("journal"), f.path("held-journal")).unwrap();
    drop(Coordinator::initialize(&f.path("journal")).unwrap());
    assert!(recovery.inspect().is_err());
    assert_eq!(
        Coordinator::open(&f.path("held-journal"))
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(recovery.service.coordinator.inspect().unwrap().is_empty());
}
#[test]
fn persistent_selection_roundtrips_and_holds_original_journal() {
    let f = Fixture::new();
    let service = f.open();
    assert!(service.inspect().unwrap().is_empty());
    assert_eq!(
        Service::open(&f.path("config")).err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        Coordinator::open(&f.path("journal")).err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(service);
    let reopened = Service::open(&f.path("config")).unwrap();
    assert!(reopened.inspect().unwrap().is_empty());
}
#[test]
fn mounted_phase_checks_original_configuration_and_other_directories() {
    let f = Fixture::new();
    let service = f.open();
    let mounted = open_directory(&f.path("rr")).unwrap();
    service.selection.validate_phase(Some(&mounted)).unwrap();
    assert!(
        service
            .selection
            .validate_phase(Some(&service.selection.pins[6]))
            .is_err()
    );
    fs::rename(f.path("cc"), f.path("original-cc")).unwrap();
    fs::create_dir(f.path("cc")).unwrap();
    fs::set_permissions(f.path("cc"), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(service.selection.validate_phase(Some(&mounted)).is_err());
}
#[test]
fn mounted_phase_retains_covered_root_and_configuration_checks() {
    let f = Fixture::new();
    let service = f.open();
    let mounted = open_directory(&f.path("rr")).unwrap();
    fs::set_permissions(f.path("rr"), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(service.selection.validate_phase(Some(&mounted)).is_err());
    fs::set_permissions(f.path("rr"), fs::Permissions::from_mode(0o700)).unwrap();
    service.selection.validate_phase(Some(&mounted)).unwrap();
    fs::write(f.path("config/unexpected"), b"retain").unwrap();
    assert!(service.selection.validate_phase(Some(&mounted)).is_err());
}
#[test]
fn configuration_rejects_unknown_entries_without_repair() {
    let f = Fixture::new();
    drop(f.open());
    fs::write(f.path("config/partial"), b"retained").unwrap();
    assert!(Service::open(&f.path("config")).is_err());
    assert_eq!(fs::read(f.path("config/partial")).unwrap(), b"retained");
    assert!(
        Service::initialize(
            &f.path("config"),
            Layout {
                journal: &f.path("journal"),
                workspaces: f.manifest().workspaces()
            },
            f.manifest().sizes()
        )
        .is_err()
    );
}
#[test]
fn named_directory_replacement_never_retargets_original_coordinator() {
    let f = Fixture::new();
    let service = f.open();
    fs::rename(f.path("journal"), f.path("retained-journal")).unwrap();
    drop(Coordinator::initialize(&f.path("journal")).unwrap());
    assert!(service.inspect().is_err());
    assert_eq!(
        Coordinator::open(&f.path("retained-journal"))
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(service.coordinator.inspect().unwrap().is_empty());
}
#[test]
fn same_bytes_replacement_and_permission_change_are_refused() {
    let f = Fixture::new();
    let service = f.open();
    let config = f.path("config/workspace-service.json");
    fs::set_permissions(&config, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(service.inspect().is_err());
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    let bytes = fs::read(&config).unwrap();
    fs::rename(&config, f.path("retained-config")).unwrap();
    fs::write(&config, bytes).unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(service.inspect().is_err());
}
#[test]
fn symlink_hardlink_oversize_and_malformed_configuration_are_refused() {
    let f = Fixture::new();
    drop(f.open());
    let path = f.path("config/workspace-service.json");
    fs::rename(&path, f.path("retained-config")).unwrap();
    symlink(f.path("retained-config"), &path).unwrap();
    assert!(Service::open(&f.path("config")).is_err());
    fs::remove_file(&path).unwrap();
    fs::hard_link(f.path("retained-config"), &path).unwrap();
    assert!(Service::open(&f.path("config")).is_err());
    fs::remove_file(&path).unwrap();
    for bytes in [
        vec![b'x'; LIMIT as usize + 1],
        b"{\"schemaVersion\":1,\"extra\":true}".to_vec(),
    ] {
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Service::open(&f.path("config")).is_err());
        fs::remove_file(&path).unwrap();
    }
}
#[test]
fn layout_keeps_journal_config_and_workspaces_distinct() {
    let f = Fixture::new();
    let mut m = f.manifest();
    m.validate(&f.path("config")).unwrap();
    for path in [
        PathBuf::from("relative"),
        PathBuf::from("/"),
        f.path("rr/journal"),
        f.path("rc"),
        f.path("config/child"),
        f.path("rr/./child"),
    ] {
        m.paths[0] = path;
        assert!(m.validate(&f.path("config")).is_err());
    }
    m = f.manifest();
    m.recovery_bytes = 31 * 1024 * 1024;
    assert!(m.validate(&f.path("config")).is_err());
    m = f.manifest();
    m.schema_version = 2;
    assert!(m.validate(&f.path("config")).is_err());
}
