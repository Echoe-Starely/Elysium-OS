use super::*;
use std::os::unix::fs::symlink;

const BOOT: &str = "00000000-0000-4000-8000-000000000001";
const NEXT: &str = "00000000-0000-4000-8000-000000000002";

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static ID: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let id = ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("elysium-app-install-{}-{id}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        fs::create_dir_all(root.join(CHAT)).unwrap();
        fs::create_dir_all(root.join(WORLD).parent().unwrap()).unwrap();
        write_code(&root.join(WORLD), b"factory", 0o755).unwrap();
        write_code(&root.join(CHAT).join("chat_archive.py"), b"original", 0o644).unwrap();
        write_code(&root.join(CHAT).join("native-jail"), b"system", 0o755).unwrap();
        Self(root)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn release(app: &str, bytes: &[u8], counter: u64) -> Release {
    Release {
        app: app.into(),
        repository: "example/app".into(),
        min_os: 1275,
        api: 1,
        counter,
        version: format!("1.0.{counter}"),
        bytes: bytes.len() as u64,
        sha256: crate::system_update_bundle::hex_sha256(bytes),
    }
}

fn apply(root: &Path, release: &Release, payload: &[u8], boot: String) -> Result<()> {
    let services = app_services::Services::mock(true, true);
    let verified = verify(release, payload.to_vec())?;
    let result = install_at(root, verified, 1275, boot, &services);
    assert_eq!(services.calls(), (usize::from(result.is_ok()), 0));
    result
}

fn archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, body) in entries {
        let mut header = tar::Header::new_ustar();
        header.as_ustar_mut().unwrap().name[..name.len()].copy_from_slice(name.as_bytes());
        header.set_size(body.len() as u64);
        header.set_mode(0o7777);
        header.set_cksum();
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(body);
        out.resize(out.len().next_multiple_of(512), 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

fn elf() -> Vec<u8> {
    // A synthetic header plus two program headers. Never executed.
    let mut body = vec![0; 208];
    body[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (offset, value) in [
        (16, 3),
        (18, 62),
        (20, 1),
        (24, 120),
        (32, 64),
        (52, 64),
        (54, 56),
        (56, 2),
        (64, 1),
        (68, 5),
        (96, 208),
        (104, 208),
        (120, 2),
        (128, 176),
        (152, 32),
    ] {
        body[offset] = value;
    }
    body
}

#[test]
fn rejects_wrong_architecture_dynamic_dependencies_and_malformed_program_headers() {
    let original = elf();
    assert!(world_elf(&original));
    for n in 0..original.len() {
        assert!(!world_elf(&original[..n]));
    }
    for (offset, value) in [
        (1, 0),
        (4, 1),
        (5, 2),
        (16, 1),
        (18, 3),
        (24, 240),
        (39, 255),
        (54, 8),
        (56, 129),
        (68, 4),
        (79, 255),
        (104, 1),
        (120, 3),
        (152, 31),
        (176, 1),
    ] {
        let mut bad = original.clone();
        bad[offset] = value;
        assert!(!world_elf(&bad), "{offset}");
    }
}

#[test]
fn full_chat_packages_can_add_and_retire_modules_but_never_replace_host_files() {
    let tmp = Fixture::new();
    let old = tmp.0.join(CHAT);
    let new = tmp.0.join("staged");
    write_code(&old.join("chat_credential_vault.py"), b"vault", 0o644).unwrap();
    let body = &b"pass\n"[..];
    let mut entries = CHAT_ENTRYPOINTS.map(|name| (name, body)).to_vec();
    for name in [
        "chat_credential_vault.py",
        "qq-native.py",
        "patch-login.py",
        "native-jail",
        "../chat_out.py",
        "chat_../out.py",
        "sitecustomize.py",
        "chat_X.py",
    ] {
        entries.push((name, body));
        assert!(modules(&archive(&entries)).is_err(), "{name}");
        entries.pop();
    }
    entries.push(("chat_extension.py", body));
    let bytes = archive(&entries);
    let mut r = release("chat", &bytes, 5);
    assert!(verify(&r, bytes.clone()).is_err());
    r.min_os = 1295;
    let verified = verify(&r, bytes.clone()).unwrap();
    stage_chat(&old, &new, &bytes, verified.files).unwrap();
    assert!(!new.join("chat_archive.py").exists());
    assert!(old.join("chat_archive.py").exists());
    assert_eq!(fs::read(new.join("chat_extension.py")).unwrap(), body);
    assert_eq!(fs::read(new.join("native-jail")).unwrap(), b"system");
    assert_eq!(
        fs::read(new.join("chat_credential_vault.py")).unwrap(),
        b"vault"
    );
    assert!(
        unchanged(
            &new,
            &open_code(&new, true).unwrap(),
            &bytes,
            &modules(&bytes).unwrap()
        )
        .unwrap()
    );
}

#[test]
fn accepts_only_direct_nonempty_unique_business_sources_in_a_single_ustar() {
    let body = b"print(1)\n";
    for name in CHAT_MODULES {
        let bytes = archive(&[(name, body)]);
        assert_eq!(&bytes[modules(&bytes).unwrap()[*name].clone()], body);
    }
    for name in [
        "../chat_archive.py",
        "./chat_archive.py",
        "/chat_archive.py",
        "work/chat_archive.py",
        "chat_archive.py\0alt",
        "chat_browser.py",
        "worker.py",
        "chat_bili_daemon.py",
        "chat_credential_vault.py",
        "patch-login.py",
        "native-jail",
    ] {
        assert_eq!(modules(&archive(&[(name, body)])), Err(INVALID), "{name}");
    }
    let valid = archive(&[("chat_archive.py", body)]);
    for n in 0..valid.len() {
        assert_eq!(modules(&valid[..n]), Err(INVALID));
    }
    for bad in [
        archive(&[]),
        archive(&[("chat_archive.py", b"")]),
        archive(&[("chat_archive.py", b"a\0")]),
        archive(&[("chat_archive.py", b"\xff")]),
        archive(&[("chat_archive.py", body), ("chat_archive.py", body)]),
        [valid.as_slice(), valid.as_slice()].concat(),
    ] {
        assert_eq!(modules(&bad), Err(INVALID));
    }
    for (offset, byte) in [
        (0, b'b'),
        (156, b'1'),
        (156, b'2'),
        (156, b'x'),
        (157, 1),
        (345, 1),
        (550, 1),
        (2047, 1),
    ] {
        let mut bad = valid.clone();
        bad[offset] = byte;
        if (156..512).contains(&offset) {
            let mut header = tar::Header::from_byte_slice(&bad[..512]).clone();
            header.set_cksum();
            bad[..512].copy_from_slice(header.as_bytes());
        }
        assert_eq!(modules(&bad), Err(INVALID));
    }
}

#[test]
fn workers_reject_incomplete_tampered_or_invalid_packages_before_install() {
    for (app, bytes) in [
        ("world", elf()),
        ("chat", archive(&[("chat_archive.py", b"hello")])),
    ] {
        let r = release(app, &bytes, 2);
        let short = bytes[1..].to_vec();
        assert_eq!(verify(&r, short).err(), Some("download_failed"));
        let mut bad = bytes;
        bad[0] ^= 1;
        assert_eq!(verify(&r, bad.clone()).err(), Some("download_failed"));
        // A matching digest does not excuse an invalid ELF or USTAR header.
        assert_eq!(verify(&release(app, &bad, 2), bad).err(), Some(INVALID));
    }
}

#[test]
fn queued_modules_keep_their_verified_ranges_and_recheck_live_version() {
    let tmp = Fixture::new();
    let chat = tmp.0.join(CHAT);
    write_code(&chat.join("chat_media.py"), b"old", 0o644).unwrap();
    let body = vec![b'x'; 513];
    let bytes = archive(&[("chat_media.py", &body), ("chat_archive.py", b"new")]);
    let mut r = release("chat", &bytes, 3);
    let queued_older = verify(&release("chat", &bytes, 2), bytes.clone()).unwrap();
    let ready =
        std::thread::scope(|scope| scope.spawn(|| verify(&r, bytes)).join().unwrap().unwrap());
    r.version = "9.9.9".into();
    let services = app_services::Services::mock(true, true);
    install_at(&tmp.0, ready, 1275, BOOT.into(), &services).unwrap();
    assert_eq!(fs::read(chat.join("chat_media.py")).unwrap(), body);
    assert_eq!(fs::read(chat.join("chat_archive.py")).unwrap(), b"new");
    assert_eq!(
        current(&chat, "chat", 1275, BOOT),
        Ok(Some((3, "1.0.3".into(), false)))
    );
    assert_eq!(
        install_at(&tmp.0, queued_older, 1275, BOOT.into(), &services),
        Err("release_changed")
    );
    assert_eq!(services.calls(), (1, 0));
}

#[test]
fn world_receipt_tracks_activation_reboot_and_factory_replacement() {
    let tmp = Fixture::new();
    let live = tmp.0.join(WORLD);
    let bytes = elf();
    let r = release("world", &bytes, 4);
    assert_eq!(current(&live, "world", 1275, BOOT), Ok(None));
    apply(&tmp.0, &r, &bytes, BOOT.into()).unwrap();
    assert_eq!(fs::read(&live).unwrap(), bytes);
    assert_eq!(live.metadata().unwrap().mode() & 0o777, 0o755);
    assert_eq!(
        current(&live, "world", 1275, BOOT),
        Ok(Some((4, "1.0.4".into(), false)))
    );
    assert_eq!(
        current(&live, "world", 1275, NEXT),
        Ok(Some((4, "1.0.4".into(), false)))
    );
    assert_eq!(
        current(&live, "world", 1276, NEXT),
        Err("app_state_unavailable")
    );
    assert_eq!(
        apply(&tmp.0, &r, &bytes, NEXT.into()),
        Err("release_changed")
    );
    fs::remove_file(&live).unwrap();
    write_code(&live, b"factory", 0o755).unwrap();
    assert_eq!(current(&live, "world", 1275, NEXT), Ok(None));
}

#[test]
fn chat_switch_preserves_permissions_and_allows_back_to_back_updates() {
    let tmp = Fixture::new();
    let live = tmp.0.join(CHAT);
    let before = File::open(&live).unwrap();
    let jail = live.join("native-jail");
    let old_ino = jail.metadata().unwrap().ino();
    symlink("native-jail", live.join("unmodified-link")).unwrap();
    let bytes = archive(&[("chat_archive.py", b"updated")]);
    let r = release("chat", &bytes, 2);
    apply(&tmp.0, &r, &bytes, BOOT.into()).unwrap();
    let old = live.parent().unwrap().join(".elysium-chat-update/slot");
    assert_eq!(
        old.metadata().unwrap().ino(),
        before.metadata().unwrap().ino()
    );
    assert_eq!(fs::read(old.join("chat_archive.py")).unwrap(), b"original");
    assert_eq!(fs::read(live.join("chat_archive.py")).unwrap(), b"updated");
    assert_eq!(
        live.join("chat_archive.py").metadata().unwrap().mode() & 0o7777,
        0o644
    );
    assert_eq!(jail.metadata().unwrap().ino(), old_ino);
    assert_eq!(jail.metadata().unwrap().mode() & 0o7777, 0o755);
    assert_eq!(
        fs::read_link(live.join("unmodified-link")).unwrap(),
        Path::new("native-jail")
    );
    let bytes = archive(&[("chat_archive.py", b"next")]);
    let next = release("chat", &bytes, 3);
    apply(&tmp.0, &next, &bytes, BOOT.into()).unwrap();
    assert_eq!(fs::read(old.join("chat_archive.py")).unwrap(), b"updated");
    assert_eq!(fs::read(live.join("chat_archive.py")).unwrap(), b"next");
    assert_eq!(
        current(&live, "chat", 1275, NEXT),
        Ok(Some((3, "1.0.3".into(), false)))
    );
    assert_eq!(
        current(&old, "chat", 1275, NEXT),
        Ok(Some((2, "1.0.2".into(), false)))
    );
    assert_eq!(jail.metadata().unwrap().nlink(), 2);
}

#[test]
fn activation_failure_restores_original_code_receipt_and_services() {
    for app in ["world", "chat"] {
        for recovered in [true, false] {
            let tmp = Fixture::new();
            let (path, bytes) = if app == "world" {
                (tmp.0.join(WORLD), elf())
            } else {
                (tmp.0.join(CHAT), archive(&[("chat_archive.py", b"first")]))
            };
            let first = release(app, &bytes, 2);
            apply(&tmp.0, &first, &bytes, BOOT.into()).unwrap();
            let inode = path.metadata().unwrap().ino();
            let next = if app == "world" {
                let mut binary = elf();
                binary.push(0);
                binary
            } else {
                archive(&[("chat_archive.py", b"next")])
            };
            let failed = app_services::Services::mock(false, recovered);
            let result = install_at(
                &tmp.0,
                verify(&release(app, &next, 3), next).unwrap(),
                1275,
                BOOT.into(),
                &failed,
            );
            assert_eq!(
                result,
                Err(if recovered {
                    "activation_failed"
                } else {
                    "service_restore_failed"
                })
            );
            assert_eq!(failed.calls(), (1, 1));
            assert_eq!(path.metadata().unwrap().ino(), inode);
            assert_eq!(
                current(&path, app, 1275, BOOT),
                Ok(Some((2, first.version, false)))
            );
            if app == "chat" {
                assert_eq!(fs::read(path.join("chat_archive.py")).unwrap(), b"first");
            } else {
                assert_eq!(fs::read(path).unwrap(), bytes);
            }
        }
    }
}

#[test]
fn identical_signed_code_updates_only_the_receipt_and_never_stops_services() {
    for app in ["world", "chat"] {
        let tmp = Fixture::new();
        let path = target(&tmp.0, app).unwrap();
        let bytes = if app == "world" {
            let code = elf();
            fs::write(&path, &code).unwrap();
            code
        } else {
            write_code(&path.join("chat_media.py"), b"media", 0o644).unwrap();
            archive(&[
                ("chat_archive.py", b"original"),
                ("chat_media.py", b"media"),
            ])
        };
        let inode = path.metadata().unwrap().ino();
        let services = app_services::Services::mock(false, false);
        for counter in [2, 3] {
            let r = release(app, &bytes, counter);
            install_at(
                &tmp.0,
                verify(&r, bytes.clone()).unwrap(),
                1275,
                BOOT.into(),
                &services,
            )
            .unwrap();
            assert_eq!(path.metadata().unwrap().ino(), inode);
            assert_eq!(
                current(&path, app, 1275, NEXT),
                Ok(Some((counter, r.version, false)))
            );
            assert_eq!(services.calls(), (0, 0));
        }
        if app == "chat" {
            let different = archive(&[
                ("chat_archive.py", b"original"),
                ("chat_media.py", b"mEdia"),
            ]);
            let r = release(app, &different, 4);
            let verified = verify(&r, different).unwrap();
            assert_eq!(
                install_at(&tmp.0, verified, 1275, BOOT.into(), &services),
                Err("service_restore_failed")
            );
            assert_eq!(services.calls(), (1, 1));
            assert_eq!(fs::read(path.join("chat_media.py")).unwrap(), b"media");
            assert_eq!(
                current(&path, app, 1275, NEXT),
                Ok(Some((3, "1.0.3".into(), false)))
            );
        }
    }
}

#[test]
fn cross_system_receipt_uses_actual_device_revision_and_rejects_repacked_version() {
    let tmp = Fixture::new();
    let path = tmp.0.join(WORLD);
    let services = app_services::Services::mock(true, true);
    let bytes = elf();
    let mut r = release("world", &bytes, 2);
    install_at(
        &tmp.0,
        verify(&r, bytes.clone()).unwrap(),
        1300,
        BOOT.into(),
        &services,
    )
    .unwrap();
    assert_eq!(
        current(&path, "world", 1300, BOOT),
        Ok(Some((2, "1.0.2".into(), false)))
    );
    r.counter = 3;
    assert_eq!(
        install_at(
            &tmp.0,
            verify(&r, bytes).unwrap(),
            1300,
            BOOT.into(),
            &services,
        ),
        Err("release_changed")
    );
    assert_eq!(services.calls(), (1, 0));
}

#[test]
fn legacy_receipt_normalizes_only_the_old_probe_and_preserves_pending_state() {
    let tmp = Fixture::new();
    let path = tmp.0.join(WORLD);
    let receipt: Receipt = serde_json::from_value(serde_json::json!({
        "app": "world", "os": 1276, "counter": 1, "version": "1.0.0-r1276.1", "boot": BOOT
    }))
    .unwrap();
    seal(&File::open(&path).unwrap(), &receipt, libc::XATTR_CREATE).unwrap();
    assert_eq!(
        current(&path, "world", 1276, BOOT),
        Ok(Some((1, "1.0.0".into(), true)))
    );
    assert_eq!(
        current(&path, "world", 1276, NEXT),
        Ok(Some((1, "1.0.0".into(), false)))
    );
}

#[test]
fn rejects_linked_target_and_unknown_or_missing_files_without_changing_the_install() {
    let tmp = Fixture::new();
    let live = tmp.0.join(CHAT);
    symlink("native-jail", live.join("chat_media.py")).unwrap();
    for name in ["chat_media.py", "chat_context.py", "worker.py"] {
        let bytes = archive(&[(name, b"rejected")]);
        assert!(apply(&tmp.0, &release("chat", &bytes, 2), &bytes, BOOT.into()).is_err());
        assert_eq!(fs::read(live.join("native-jail")).unwrap(), b"system");
        assert_eq!(current(&live, "chat", 1275, BOOT), Ok(None));
    }
    let bytes = archive(&[("chat_archive.py", b"tampered")]);
    let mut r = release("chat", &bytes, 2);
    r.sha256 = "a".repeat(64);
    assert_eq!(
        apply(&tmp.0, &r, &bytes, BOOT.into()),
        Err("download_failed")
    );
    fs::rename(&live, tmp.0.join("outside")).unwrap();
    symlink(tmp.0.join("outside"), &live).unwrap();
    assert_eq!(
        apply(&tmp.0, &release("chat", &bytes, 2), &bytes, BOOT.into()),
        Err(FAILED)
    );
    assert_eq!(fs::read(live.join("chat_archive.py")).unwrap(), b"original");
}

#[test]
fn failed_commit_check_atomically_restores_original_inode() {
    let tmp = Fixture::new();
    let path = tmp.0.join(WORLD);
    let staged = tmp.0.join(SLOT);
    write_code(&staged, b"new", 0o755).unwrap();
    let original = path.metadata().unwrap().ino();
    let parent = File::open(path.parent().unwrap()).unwrap();
    let stage = File::open(&tmp.0).unwrap();
    let result = publish(&parent, "world-core", &stage, || {
        assert_eq!(fs::read(&path).unwrap(), b"new");
        Err(FAILED)
    });
    assert_eq!(result, Err(FAILED));
    assert_eq!(path.metadata().unwrap().ino(), original);
    assert_eq!(fs::read(&path).unwrap(), b"factory");
    assert_eq!(fs::read(&staged).unwrap(), b"new");
}
