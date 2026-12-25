//! Disposable-QEMU authorization -> original durable preparation only.
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(2);
}
#[cfg(target_os = "linux")]
fn main() {
    linux::run().unwrap();
}
#[cfg(target_os = "linux")]
mod linux {
    use elysiumd::{
        auth::{
            AuthRequest, AuthenticationService, LocalAuthenticationService, PasswordCredential,
            SystemAuthClock, SystemSecureRandom,
        },
        package_candidate_service::{Layout, Service},
        package_candidate_storage::Sizes,
        package_candidate_worker::Paths,
        package_coordinator::Coordinator,
        package_dispatch_transport::{DeliveryError, Launch},
        package_native_lock::NativeApkLock,
        package_transaction::State,
        package_transaction_store::Store,
        package_workspace_registry::Registry,
    };
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::{
        fs, io,
        os::unix::fs::{MetadataExt, PermissionsExt},
        path::{Path, PathBuf},
        time::{Duration, Instant},
    };
    const ROOT: &str = "/root/package-reviewed-execution-tests/dispatch";
    fn root(name: &str) -> PathBuf {
        Path::new(ROOT).join(name)
    }
    fn guard() -> io::Result<()> {
        assert_eq!(
            std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref(),
            Ok("disposable-qemu")
        );
        let m = fs::symlink_metadata("/root/package-reviewed-execution-tests")?;
        assert!(m.is_dir() && m.uid() == 0 && m.mode() & 0o7777 == 0o700);
        assert!(fs::read_dir("/sys/block")?.filter_map(Result::ok).any(|e| {
            let p = e.path();
            fs::read_to_string(p.join("serial"))
                .unwrap_or_default()
                .trim()
                == "ely-reviewed"
                && fs::read_to_string(p.join("size"))
                    .unwrap_or_default()
                    .trim()
                    == "1048576"
                && fs::read_to_string(p.join("dev")).unwrap_or_default().trim()
                    == format!("{}:{}", libc::major(m.dev()), libc::minor(m.dev()))
        }));
        Ok(())
    }
    fn create(name: &str) -> io::Result<PathBuf> {
        let p = root(name);
        fs::create_dir(&p)?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700))?;
        let dirs = ["journal", "rc", "ri", "rr", "cc", "ci", "cr"].map(|n| p.join(n));
        drop(Coordinator::initialize(&dirs[0])?);
        drop(Registry::initialize(&dirs[1], &dirs[2])?);
        drop(Registry::initialize_candidate(&dirs[4], &dirs[5])?);
        for d in [&dirs[3], &dirs[6]] {
            fs::create_dir(d)?;
            fs::set_permissions(d, fs::Permissions::from_mode(0o700))?;
        }
        let config = p.join("config");
        drop(Service::initialize(
            &config,
            Layout {
                journal: &dirs[0],
                workspaces: Paths {
                    recovery_catalog: &dirs[1],
                    recovery_images: &dirs[2],
                    recovery_root: &dirs[3],
                    candidate_catalog: &dirs[4],
                    candidate_images: &dirs[5],
                    candidate_root: &dirs[6],
                },
            },
            Sizes {
                recovery_bytes: 192 * 1024 * 1024,
                candidate_bytes: 128 * 1024 * 1024,
            },
        )?);
        Ok(config)
    }
    fn request<'a>(path: &'a str, body: &'a [u8]) -> AuthRequest<'a> {
        AuthRequest {
            method: "POST",
            path,
            body,
            content_type: Some("application/json"),
            host: Some("router.local"),
            origin: Some("http://router.local"),
            cookie: None,
            csrf_token: None,
        }
    }
    fn native() -> io::Result<String> {
        let mut h = Sha256::new();
        for p in [
            "/etc/openwrt_release",
            "/lib/apk/db/installed",
            "/lib/apk/db/scripts.tar.gz",
            "/lib/apk/db/triggers",
            "/etc/apk/world",
        ] {
            let bytes = fs::read(p)?;
            h.update(p.as_bytes());
            h.update((bytes.len() as u64).to_le_bytes());
            h.update(bytes);
        }
        Ok(format!("{:x}", h.finalize()))
    }
    fn save(name: &str, value: &Value) -> io::Result<()> {
        let p = root(name);
        fs::write(&p, serde_json::to_vec(value)?)?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600))?;
        fs::File::open(p)?.sync_all()?;
        fs::File::open(ROOT)?.sync_all()
    }
    fn prepared(name: &str, id: &str) -> io::Result<()> {
        assert_eq!(
            Service::open(&root(name).join("config"))?.inspect()?,
            vec![(id.into(), State::Prepared)]
        );
        let store = Store::open(&root(name).join("journal").join(id))?;
        assert!(store.latest().backup.is_none() && store.latest().workload.is_none());
        for n in ["ri", "ci"] {
            let entries = fs::read_dir(root(name).join(n))?.collect::<io::Result<Vec<_>>>()?;
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].file_name(), "registry.json");
        }
        Ok(())
    }
    // QA observation only; this JSON read is never used as execution authority.
    fn await_record(name: &str, id: &str) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(40);
        let p = root(name).join("journal").join(id).join("001.json");
        loop {
            if let Ok(bytes) = fs::read(&p) {
                let record: Value = serde_json::from_slice(&bytes)?;
                assert_eq!(record["record"]["state"], "prepared");
                return Ok(());
            }
            assert!(
                Instant::now() < deadline,
                "original prepared record not observed"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    fn await_stopped(pid: u32) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            match fs::read_to_string(format!("/proc/{pid}/status")) {
                Ok(s)
                    if s.lines()
                        .any(|l| l.starts_with("State:") && l.contains('Z')) =>
                {
                    return Ok(());
                }
                // The task can exit between opening procfs and its read.
                // Keep requiring a zombie observation for this owned child;
                // a transient ESRCH is not a completed Prepared barrier.
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => (),
                Err(e) => {
                    return Err(io::Error::new(
                        e.kind(),
                        format!("lost-ack receiver status: {e}"),
                    ));
                }
                _ => (),
            }
            assert!(Instant::now() < deadline, "receiver did not finish");
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    fn observe(name: &str, id: &str) -> io::Result<Value> {
        let journal = root(name).join("journal").join(id);
        let partial = journal.join(".pending").exists();
        if partial {
            let error = Service::open(&root(name).join("config"))
                .err()
                .ok_or_else(|| io::Error::other("unfinished journal was accepted"))?;
            assert_eq!(error.to_string(), "unexpected or unfinished journal entry");
            let a = fs::metadata(journal.join("001.json"))?;
            let b = fs::metadata(journal.join(".pending"))?;
            assert_eq!((a.dev(), a.ino(), a.nlink()), (b.dev(), b.ino(), 2));
        } else {
            prepared(name, id)?;
        }
        let names: &[&str] = if partial {
            &[".pending", "001.json"]
        } else {
            &["001.json"]
        };
        assert_eq!(fs::read_dir(&journal)?.count(), names.len());
        let mut files = serde_json::Map::new();
        for n in names {
            let p = journal.join(n);
            let m = fs::symlink_metadata(&p)?;
            assert!(m.is_file() && m.uid() == 0 && m.mode() & 0o7777 == 0o600);
            files.insert((*n).into(), json!({"bytes":m.len(),"sha256":format!("{:x}", Sha256::digest(fs::read(p)?)),"inode":m.ino(),"links":m.nlink()}));
        }
        Ok(
            json!({"kind":if partial { "uncertain" } else { "prepared" },"files":files,"automaticRetry":false}),
        )
    }
    pub fn run() -> io::Result<()> {
        guard()?;
        let args: Vec<_> = std::env::args().collect();
        assert_eq!(args.len(), 3);
        let id = &args[2];
        assert!(elysiumd::package_plan_review::valid_id(id));
        let before = native()?;
        if args[1] == "reopen" {
            let seed: Value = serde_json::from_slice(&fs::read(root("seed.json"))?)?;
            assert_eq!(seed["planId"], *id);
            assert_ne!(
                seed["bootId"],
                fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim()
            );
            let mut cancelled = 0;
            let mut uncertain = 0;
            for name in ["accepted", "lost-ack", "parent-exit"] {
                let observed = observe(name, id)?;
                assert_eq!(observed, seed["histories"][name]);
                if observed["kind"] == "uncertain" {
                    uncertain += 1;
                    // No cleanup, cancellation or adoption of a partial store.
                    assert!(Service::open(&root(name).join("config")).is_err());
                    continue;
                }
                let mut service = Service::open(&root(name).join("config"))?;
                assert_eq!(service.reconcile()?, vec![(id.into(), State::Cancelled)]);
                assert_eq!(service.inspect()?, vec![(id.into(), State::Cancelled)]);
                let intent = elysiumd::package_preflight::Intent {
                    action: elysiumd::package_preflight::Action::Install,
                    package: "libxtables12".into(),
                };
                assert!(service.prepare_reviewed(intent, id).is_err());
                cancelled += 1;
            }
            assert_eq!(before, native()?);
            assert_eq!(cancelled + uncertain, 3);
            assert!(cancelled >= 2);
            let proof = json!({"status":"PASS","scope":"authenticatedOriginalPreparationOnly","planId":id,"newKernel":true,"histories":seed["histories"],"originalPreparedHistories":cancelled,"explicitlyCancelled":cancelled,"uncertainRetained":uncertain,"replayRejected":true,"nativeUnmodified":true,"packageMutation":false,"canExecute":false});
            save("reopen.json", &proof)?;
            println!("{proof}");
            return Ok(());
        }
        let credential = PasswordCredential::load("/root/package-authorization/admin.json")
            .map_err(io::Error::other)?;
        let auth =
            LocalAuthenticationService::new(credential, SystemAuthClock, SystemSecureRandom, false);
        let login = auth.handle(request(
            "/api/v1/auth/login",
            br#"{"username":"admin","password":"isolated-test-password-01"}"#,
        ));
        assert_eq!(login.status, 200);
        let cookie = login.headers[0].1.split(';').next().unwrap().to_owned();
        let csrf = login.body["csrfToken"].as_str().unwrap().to_owned();
        let body = serde_json::to_vec(
            &json!({"intent":{"action":"install","package":"libxtables12"},"expectedPlanId":id}),
        )?;
        let authorized = AuthRequest {
            cookie: Some(&cookie),
            csrf_token: Some(&csrf),
            ..request("/api/v1/ecosystem/plan-review", &body)
        };
        let source = fs::File::open("/tmp/package-review/elysiumd")?;
        let digest = format!(
            "{:x}",
            Sha256::digest(fs::read("/tmp/package-review/elysiumd")?)
        );
        if args[1] == "parent-exit-after-send" {
            let launch =
                Launch::prepare_reviewed(&source, &digest, &root("parent-exit").join("config"))?;
            let pending = launch
                .initiate(auth.prepare_package_dispatch(authorized).unwrap())
                .unwrap();
            save("orphan.json", &json!({"receiverPid":pending.id()}))?;
            await_record("parent-exit", id)?;
            // Original Prepared bytes have been observed, but no ACK was read.
            // Deliberately skip all destructors; new-kernel validation follows.
            std::process::exit(0);
        }
        assert_eq!(args[1], "prepare");
        fs::create_dir(ROOT)?;
        fs::set_permissions(ROOT, fs::Permissions::from_mode(0o700))?;
        let config = create("accepted")?;
        let launch = Launch::prepare_reviewed(&source, &digest, &config)?;
        let pid = launch.id();
        let receipt = launch
            .deliver(auth.prepare_package_dispatch(authorized).unwrap())
            .unwrap();
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
        prepared("accepted", id)?;
        let receipt_value = serde_json::to_value(&receipt)?;
        assert_eq!(receipt_value["scope"], "preparedReviewedIntentOnly");
        let original = fs::read(root("accepted").join("journal").join(id).join("001.json"))?;
        let replay = Launch::prepare_reviewed(&source, &digest, &config)?;
        assert!(matches!(
            replay.deliver(auth.prepare_package_dispatch(authorized).unwrap()),
            Err(DeliveryError::Unconfirmed(_))
        ));
        assert_eq!(
            original,
            fs::read(root("accepted").join("journal").join(id).join("001.json"))?
        );
        prepared("accepted", id)?;
        let config = create("mismatch")?;
        let bad_body = serde_json::to_vec(
            &json!({"intent":{"action":"install","package":"libxtables12"},"expectedPlanId":format!("tx-{}", "a".repeat(64))}),
        )?;
        let bad = AuthRequest {
            body: &bad_body,
            ..authorized
        };
        let launch = Launch::prepare_reviewed(&source, &digest, &config)?;
        assert!(matches!(
            launch.deliver(auth.prepare_package_dispatch(bad).unwrap()),
            Err(DeliveryError::Unconfirmed(_))
        ));
        assert!(Service::open(&config)?.inspect()?.is_empty());
        let config = create("native-busy")?;
        let launch = Launch::prepare_reviewed(&source, &digest, &config)?;
        let native_lock = NativeApkLock::acquire()?;
        assert!(matches!(
            launch.deliver(auth.prepare_package_dispatch(authorized).unwrap()),
            Err(DeliveryError::Unconfirmed(_))
        ));
        drop(native_lock);
        assert!(Service::open(&config)?.inspect()?.is_empty());
        let config = create("selection-changed")?;
        let launch = Launch::prepare_reviewed(&source, &digest, &config)?;
        let p = config.join("workspace-service.json");
        let bytes = fs::read(&p)?;
        fs::rename(&p, root("selection-changed").join("held-config"))?;
        fs::write(&p, bytes)?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600))?;
        assert!(matches!(
            launch.deliver(auth.prepare_package_dispatch(authorized).unwrap()),
            Err(DeliveryError::Unconfirmed(_))
        ));
        assert!(Service::open(&config)?.inspect()?.is_empty());
        let config = create("lost-ack")?;
        let launch = Launch::prepare_reviewed(&source, &digest, &config)?;
        let pending = launch
            .initiate(auth.prepare_package_dispatch(authorized).unwrap())
            .unwrap();
        let pending_pid = pending.id();
        await_record("lost-ack", id)?;
        // Do not read ACK. Wait for the owned receiver to finish before dropping
        // this clean-record case; a visible 001 alone is not a commit barrier.
        await_stopped(pending_pid)?;
        drop(pending);
        assert!(!Path::new(&format!("/proc/{pending_pid}")).exists());
        prepared("lost-ack", id)?;
        let mut service = Service::open(&config)?;
        let intent = elysiumd::package_preflight::Intent {
            action: elysiumd::package_preflight::Action::Install,
            package: "libxtables12".into(),
        };
        assert!(service.prepare_reviewed(intent, id).is_err());
        drop(service);
        create("parent-exit")?;
        assert!(
            std::process::Command::new(std::env::current_exe()?)
                .args(["parent-exit-after-send", id])
                .env_clear()
                .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
                .status()?
                .success()
        );
        let orphan: Value = serde_json::from_slice(&fs::read(root("orphan.json"))?)?;
        let orphan_pid = orphan["receiverPid"].as_u64().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let parent_exit_state = loop {
            match fs::read_to_string(format!("/proc/{orphan_pid}/status")) {
                // Opening a status file just before init reaps this orphan
                // can succeed while the subsequent read returns ESRCH.
                Err(e)
                    if e.kind() == io::ErrorKind::NotFound
                        || e.raw_os_error() == Some(libc::ESRCH) =>
                {
                    break "absent";
                }
                Ok(s)
                    if s.lines()
                        .any(|l| l.starts_with("State:") && l.contains('Z')) =>
                {
                    break "zombie";
                }
                Err(e) => {
                    return Err(io::Error::new(
                        e.kind(),
                        format!("parent-exit receiver status: {e}"),
                    ));
                }
                _ => (),
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        };
        let mut histories = serde_json::Map::new();
        for name in ["accepted", "lost-ack", "parent-exit"] {
            histories.insert(name.into(), observe(name, id)?);
        }
        let prepared_count = histories
            .values()
            .filter(|v| v["kind"] == "prepared")
            .count();
        let config = create("revoked")?;
        let launch = Launch::prepare_reviewed(&source, &digest, &config)?;
        let grant = auth.prepare_package_dispatch(authorized).unwrap();
        assert_eq!(
            auth.handle(AuthRequest {
                path: "/api/v1/auth/logout",
                ..authorized
            })
            .status,
            200
        );
        assert!(
            matches!(launch.deliver(grant), Err(DeliveryError::Authorization(ref e)) if e.status == 401)
        );
        assert!(Service::open(&config)?.inspect()?.is_empty());
        assert_eq!(before, native()?);
        let proof = json!({"status":"PASS","scope":"authenticatedOriginalPreparationOnly","planId":id,"productSha256":digest,"receipt":receipt,"histories":histories,"preparedHistories":prepared_count,"uncertainHistories":3-prepared_count,"receiverReaped":true,"replayRejected":true,"mismatchedPlanRefused":true,"nativeBusyRefused":true,"replacedSelectionRefused":true,"revokedBeforeSend":true,"lostAckPreparedRetained":true,"parentExitHistoryRetained":true,"parentExitState":parent_exit_state,"nativeUnmodified":true,"allocationsAbsent":true,"packageMutation":false,"canExecute":false,"bootId":fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim()});
        save("seed.json", &proof)?;
        println!("{proof}");
        Ok(())
    }
}
