// Disposable integration of the original package.write grant and shared task.
use super::*;
use elysiumd::{
    auth::{
        AuthRequest, AuthenticationService, LocalAuthenticationService, PasswordCredential,
        SystemAuthClock, SystemSecureRandom,
    },
    package_dispatch_task::Task,
    package_dispatch_transport::{ActiveReceipt, ActiveTask, ActiveWorker, DeliveryError, Launch},
    package_plan_review::Review,
    package_preflight::{Action, Intent, local_preflight},
    package_task_queue::{Queue, SubmitError, TaskSnapshot, TaskStatus},
    package_transaction_store::Store,
};
use std::{fs::File, sync::Arc};

fn request<'a>(endpoint: &'a str, body: &'a [u8]) -> AuthRequest<'a> {
    AuthRequest {
        method: "POST",
        path: endpoint,
        body,
        content_type: Some("application/json"),
        host: Some("router.local"),
        origin: Some("http://router.local"),
        cookie: None,
        csrf_token: None,
    }
}
fn work(error: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!("{error:?}"))
}

fn start_task_status_api(queue: Arc<Queue>) -> io::Result<()> {
    use elysiumd::{
        network_gateway::DisabledNetworkBusinessGateway,
        package_recovery::{DisabledRecovery, TaskStatusProvider},
        provider::RuntimeSource,
        server,
    };
    let credential =
        PasswordCredential::create_admin(b"isolated-api-password", &SystemSecureRandom)
            .map_err(work)?;
    let auth = Arc::new(LocalAuthenticationService::new(
        credential,
        SystemAuthClock,
        SystemSecureRandom,
        false,
    ));
    let provider = Arc::new(TaskStatusProvider::new(queue, Arc::new(DisabledRecovery)));
    thread::Builder::new()
        .name("isolated-task-status".into())
        .spawn(move || {
            if let Err(error) = server::serve_with_recovery(
                "127.0.0.1:9080",
                RuntimeSource::Openwrt,
                Arc::new(DisabledNetworkBusinessGateway),
                auth,
                provider,
            ) {
                eprintln!("isolated task status failed: {error}");
            }
        })?;
    Ok(())
}

fn await_status(queue: &Queue, id: &str) -> io::Result<TaskSnapshot> {
    let deadline = Instant::now() + Duration::from_secs(245);
    loop {
        let snapshot = queue
            .status(id)?
            .ok_or_else(|| io::Error::other("queued task disappeared"))?;
        if snapshot.state != TaskStatus::Running {
            return Ok(snapshot);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other("queued task did not complete"));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn interrupt_native(queue: &Queue, id: &str, worker: u32, owned: File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let activation = Path::new("/etc/elysium/service-release/activation.json");
    let read = || -> io::Result<Value> { Ok(serde_json::from_slice(&fs::read(activation)?)?) };
    let deadline = Instant::now() + Duration::from_secs(220);
    loop {
        if queue
            .status(id)?
            .is_none_or(|task| task.state != TaskStatus::Running)
            || Instant::now() >= deadline
        {
            return Err(io::Error::other(
                "native task did not reach the interruption window",
            ));
        }
        if read()?["pending"].is_string() && installed_rpcd()? == "2026.07.19~e37ed9d8-r1" {
            let result = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    owned.as_raw_fd(),
                    libc::SIGSTOP,
                    ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            if result != 0 {
                return Err(io::Error::last_os_error());
            }
            let stopped = Instant::now() + Duration::from_secs(2);
            while Instant::now() < stopped {
                if fs::read_to_string(format!("/proc/{worker}/status"))?
                    .lines()
                    .any(|line| line.starts_with("State:\tT"))
                {
                    let state = read()?;
                    if state["active"] != ORIGINAL
                        || !state["pending"].is_string()
                        || Path::new(MIGRATION).exists()
                    {
                        return Err(io::Error::other(
                            "native task passed the safe interruption window",
                        ));
                    }
                    for dir in [
                        "/etc/elysium/service-release",
                        "/lib/apk/db",
                        "/lib/apk/packages",
                        "/etc/apk",
                    ] {
                        File::open(dir)?.sync_all()?;
                    }
                    save(
                        "native-before-commit.json",
                        &json!({"taskId":id,"workerPid":worker,"state":state,"installedRpcd":installed_rpcd()?,"migrationAbsent":true}),
                    )?;
                    thread::sleep(Duration::from_secs(60));
                    return Err(io::Error::other(
                        "guest did not reboot during native pending switch",
                    ));
                }
                thread::sleep(Duration::from_millis(10));
            }
            return Err(io::Error::other(
                "native worker did not stop in the fixture",
            ));
        }
        thread::sleep(Duration::from_millis(10));
    }
}

pub(super) fn run_native() -> io::Result<()> {
    guard()?;
    let p = paths();
    let journal_root = Path::new("/etc/elysium/package-transactions");
    assert!(fs::read_dir(journal_root)?.next().is_none());
    drop(Registry::initialize(&p[1], &p[2])?);
    drop(Registry::initialize_candidate(&p[4], &p[5])?);
    for root in [&p[3], &p[6]] {
        fs::DirBuilder::new().mode(0o700).create(root)?;
    }
    drop(super::super::Service::initialize(
        &path("config"),
        super::super::Layout {
            journal: journal_root,
            workspaces: workspaces(&p),
        },
        super::super::Sizes {
            recovery_bytes: 192 * 1024 * 1024,
            candidate_bytes: 128 * 1024 * 1024,
        },
    )?);
    fs::write(
        "/sys/fs/cgroup/cgroup.subtree_control",
        b"+cpu +memory +pids",
    )?;
    fs::write(
        "/sys/fs/cgroup/elysium-packages/cgroup.subtree_control",
        b"+cpu +memory +pids",
    )?;
    let review = Review::from_preflight(local_preflight(Intent {
        action: Action::Upgrade,
        package: "rpcd".into(),
    }));
    let plan_id = review
        .plan_id
        .ok_or_else(|| work(&review.preflight.blockers))?;
    let mut credential =
        PasswordCredential::create_admin(b"isolated-task-password", &SystemSecureRandom)
            .map_err(work)?;
    credential.capabilities.push("package.write".into());
    if std::env::var_os("ELYSIUM_NATIVE_HTTP").as_deref() == Some("1".as_ref()) {
        fs::DirBuilder::new().mode(0o700).create("/etc/elysium/auth")?;
        credential.write_new(Path::new("/etc/elysium/auth/admin.json")).map_err(work)?;
        let proof = json!({"status":"PASS","planId":plan_id,"configuration":path("config"),"cache":"/root/package-artifact-cache","stagingParent":ROOT});
        save("native-http-prepared.json", &proof)?;
        println!("{proof}");
        return Ok(());
    }
    let auth =
        LocalAuthenticationService::new(credential, SystemAuthClock, SystemSecureRandom, false);
    let login = auth.handle(request(
        "/api/v1/auth/login",
        br#"{"username":"Elysium","password":"isolated-task-password"}"#,
    ));
    assert_eq!(login.status, 200);
    let cookie = login.headers[0].1.split(';').next().unwrap();
    let csrf = login.body["csrfToken"].as_str().unwrap();
    let body = serde_json::to_vec(
        &json!({"intent":{"action":"upgrade","package":"rpcd"},"expectedPlanId":plan_id}),
    )?;
    let program = "/usr/sbin/elysiumd";
    let source = File::open(program)?;
    let code = format!("{:x}", Sha256::digest(fs::read(program)?));
    let launch = Launch::prepare_active(ActiveWorker {
        worker: &source,
        worker_sha256: &code,
        product: &source,
        product_sha256: &code,
        configuration: &path("config"),
        cache: Path::new("/root/package-artifact-cache"),
        staging_parent: Path::new(ROOT),
    })?;
    let worker = launch.id();
    let interruption = if std::env::var_os("ELYSIUM_NATIVE_INTERRUPTION").as_deref()
        == Some("1".as_ref())
    {
        use std::os::fd::FromRawFd;
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, worker as libc::pid_t, 0) } as i32;
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Some(unsafe { File::from_raw_fd(fd) })
    } else {
        None
    };
    let queue = Queue::default();
    let grant = auth
        .prepare_package_dispatch(AuthRequest {
            cookie: Some(cookie),
            csrf_token: Some(csrf),
            ..request("/api/v1/ecosystem/plan-review", &body)
        })
        .map_err(work)?;
    assert_eq!(
        queue.submit(launch, grant).map_err(work)?.state,
        TaskStatus::Running
    );
    if let Some(owned) = interruption {
        return interrupt_native(&queue, &plan_id, worker, owned);
    }
    let task = await_status(&queue, &plan_id)?;
    if task.state != TaskStatus::Succeeded {
        return Err(io::Error::other(format!(
            "native worker task ended as {:?}",
            task.state
        )));
    }
    let record = Store::open(&journal_root.join(&plan_id))?.latest().clone();
    assert_eq!(record.state, State::Succeeded);
    assert_eq!(
        task.transaction.as_ref().unwrap().record_sha256,
        record.digest()
    );
    assert!(!Path::new(MIGRATION).exists());
    let proof = json!({"status":"PASS","scope":"nativeProcdReviewedUpgrade","task":task,"workerPid":worker,
        "dispatcherPid":std::process::id(),"runningObserved":true,"receiptMatchesJournal":true,"migrationAlreadyApplied":true,
        "installedRpcd":installed_rpcd()?,"productSha256":code});
    save("native-task.json", &proof)?;
    println!("{proof}");
    Ok(())
}

fn clear_socket(root: &Path) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt;
    let socket = root.join("ubus.sock");
    match fs::symlink_metadata(&socket) {
        Ok(metadata) if metadata.file_type().is_socket() => fs::remove_file(socket),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(io::Error::other("unexpected private ubus socket object")),
    }
}

pub(super) fn run_worker(task: ActiveTask<'_>) -> io::Result<ActiveReceipt> {
    let root = path("rpcd-release");
    let activation = Activation::open(&root)?;
    let (_bus, mut adapter) = private_service(root)?;
    let mode = fs::read_to_string(path("worker-test-mode"))?;
    match mode.as_str() {
        "success" => adapter.inject_health_failure = false,
        "failHealth" => adapter.inject_health_failure = true,
        "beforeCommit" => {
            adapter.inject_health_failure = false;
            adapter.pause_before_commit = true;
        }
        _ => return Err(io::Error::other("invalid isolated worker test mode")),
    }
    assert_eq!(activation.start_committed(&mut adapter)?, ORIGINAL);
    adapter.markers("baseline")?;
    save(
        "worker-process.json",
        &json!({"pid":std::process::id(),"parentPid":unsafe {libc::getppid()}}),
    )?;
    task.complete(&activation, &mut adapter)
}

pub(super) fn run(queued: bool) -> io::Result<()> {
    guard()?;
    assert!(accounting() && finalizing());
    let p = paths();
    drop(Coordinator::initialize(&p[0])?);
    drop(Registry::initialize(&p[1], &p[2])?);
    drop(Registry::initialize_candidate(&p[4], &p[5])?);
    for root in [&p[3], &p[6]] {
        fs::DirBuilder::new().mode(0o700).create(root)?;
    }
    drop(super::super::Service::initialize(
        &path("config"),
        super::super::Layout {
            journal: &p[0],
            workspaces: workspaces(&p),
        },
        super::super::Sizes {
            recovery_bytes: 192 * 1024 * 1024,
            candidate_bytes: 128 * 1024 * 1024,
        },
    )?);
    let root = path("rpcd-release");
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    let (bus, mut adapter) = private_service(root.clone())?;
    adapter.inject_health_failure = failing_health();
    adapter.pause_before_commit =
        std::env::var_os("ELYSIUM_RPCD_RESTART_TRIAL").as_deref() == Some("1".as_ref());
    let original = adapter.configuration(ORIGINAL);
    fs::DirBuilder::new().mode(0o700).create(&original)?;
    let baseline = b"\nconfig sample 'elysium_probe'\n\toption marker 'baseline'\n";
    let system_config = fs::read("/etc/config/rpcd")?;
    let mut config = system_config.clone();
    config.extend_from_slice(baseline);
    fs::write(original.join("rpcd"), &config)?;
    fs::write(original.join(SAMPLE), baseline)?;
    adapter.sync_configuration(ORIGINAL)?;
    let activation = Activation::open(&root)?;
    activation.initialize(ORIGINAL)?;
    adapter.start(ORIGINAL)?;
    adapter.check_health(ORIGINAL)?;
    adapter.markers("baseline")?;
    let original_apk = native()?;
    let review = Review::from_preflight(local_preflight(Intent {
        action: Action::Upgrade,
        package: "rpcd".into(),
    }));
    let plan_id = review
        .plan_id
        .ok_or_else(|| work(&review.preflight.blockers))?;
    let source = File::open("/tmp/package-review/elysiumd")?;
    let code = format!(
        "{:x}",
        Sha256::digest(fs::read("/tmp/package-review/elysiumd")?)
    );
    let capture = || {
        Task::capture(
            &source,
            &code,
            &path("config"),
            Path::new("/root/package-artifact-cache"),
            Path::new(ROOT),
        )
    };
    let worker = File::open("/proc/self/exe")?;
    let worker_code = format!("{:x}", Sha256::digest(fs::read("/proc/self/exe")?));
    let capture_worker = || {
        Launch::prepare_active(ActiveWorker {
            worker: &worker,
            worker_sha256: &worker_code,
            product: &source,
            product_sha256: &code,
            configuration: &path("config"),
            cache: Path::new("/root/package-artifact-cache"),
            staging_parent: Path::new(ROOT),
        })
    };
    let queue = Arc::new(Queue::default());
    let body = serde_json::to_vec(
        &json!({"intent":{"action":"upgrade","package":"rpcd"},"expectedPlanId":plan_id}),
    )?;
    let mut credential =
        PasswordCredential::create_admin(b"isolated-task-password", &SystemSecureRandom)
            .map_err(work)?;
    let read_only = LocalAuthenticationService::new(
        credential.clone(),
        SystemAuthClock,
        SystemSecureRandom,
        false,
    );
    let session = read_only.handle(request(
        "/api/v1/auth/login",
        br#"{"username":"Elysium","password":"isolated-task-password"}"#,
    ));
    assert_eq!(session.status, 200);
    assert_eq!(
        read_only
            .prepare_package_dispatch(AuthRequest {
                cookie: Some(session.headers[0].1.split(';').next().unwrap()),
                csrf_token: Some(session.body["csrfToken"].as_str().unwrap()),
                ..request("/api/v1/ecosystem/plan-review", &body)
            })
            .err()
            .unwrap()
            .status,
        403
    );
    assert!(fs::read_dir(&p[0])?.next().is_none());
    assert_eq!(native()?, original_apk);
    // Provision only this disposable fixture. Product default credentials keep
    // their original explicit policy and never acquire package.write here.
    credential.capabilities.push("package.write".into());
    let auth =
        LocalAuthenticationService::new(credential, SystemAuthClock, SystemSecureRandom, false);
    let login = || {
        auth.handle(request(
            "/api/v1/auth/login",
            br#"{"username":"Elysium","password":"isolated-task-password"}"#,
        ))
    };
    // An actual grant loses its authority if the original session logs out.
    let session = login();
    assert_eq!(session.status, 200);
    let cookie = session.headers[0].1.split(';').next().unwrap();
    let csrf = session.body["csrfToken"].as_str().unwrap();
    let authorized = AuthRequest {
        cookie: Some(cookie),
        csrf_token: Some(csrf),
        ..request("/api/v1/ecosystem/plan-review", &body)
    };
    let grant = auth.prepare_package_dispatch(authorized).map_err(work)?;
    let refused_worker = queued.then(capture_worker).transpose()?;
    let task = (!queued).then(capture).transpose()?;
    assert_eq!(
        auth.handle(AuthRequest {
            cookie: Some(cookie),
            csrf_token: Some(csrf),
            ..request("/api/v1/auth/logout", b"{}")
        })
        .status,
        200
    );
    if let Some(launch) = refused_worker {
        assert!(
            matches!(queue.submit(launch, grant), Err(SubmitError::Dispatch(DeliveryError::Authorization(response))) if response.status==401)
        );
        assert!(queue.status(&plan_id)?.is_none());
    } else {
        assert!(
            matches!(task.unwrap().initiate(grant),Err(DeliveryError::Authorization(response)) if response.status==401)
        );
    }
    assert!(fs::read_dir(&p[0])?.next().is_none());
    assert_eq!(native()?, original_apk);
    let session = login();
    assert_eq!(session.status, 200);
    let cookie = session.headers[0].1.split(';').next().unwrap();
    let csrf = session.body["csrfToken"].as_str().unwrap();
    // Recompute and reject stale review before creating Prepared or running APK.
    for (action, id) in [
        ("upgrade", format!("tx-{}", "f".repeat(64))),
        ("install", plan_id.clone()),
    ] {
        let invalid = serde_json::to_vec(
            &json!({"intent":{"action":action,"package":"rpcd"},"expectedPlanId":id}),
        )?;
        let grant = auth
            .prepare_package_dispatch(AuthRequest {
                cookie: Some(cookie),
                csrf_token: Some(csrf),
                ..request("/api/v1/ecosystem/plan-review", &invalid)
            })
            .map_err(work)?;
        if queued {
            let rejected = Queue::default();
            let submitted = rejected.submit(capture_worker()?, grant);
            if action == "upgrade" {
                let submitted = submitted.map_err(work)?;
                let status = await_status(&rejected, &submitted.task_id)?;
                assert_eq!(status.state, TaskStatus::Unconfirmed);
                assert!(status.transaction.is_none());
            } else {
                assert!(matches!(
                    submitted,
                    Err(SubmitError::Dispatch(DeliveryError::Transport(_)))
                ));
            }
        } else {
            assert!(
                capture()?
                    .initiate(grant)
                    .map_err(work)?
                    .complete_rpcd(&activation, &mut adapter)
                    .is_err()
            );
        }
        assert!(fs::read_dir(&p[0])?.next().is_none());
        assert_eq!(native()?, original_apk);
    }
    let _controllers = super::super::provision()?;
    let grant = auth
        .prepare_package_dispatch(AuthRequest {
            cookie: Some(cookie),
            csrf_token: Some(csrf),
            ..request("/api/v1/ecosystem/plan-review", &body)
        })
        .map_err(work)?;
    let mut worker_pid = None;
    let pending = if queued {
        adapter.stop()?;
        drop(bus);
        drop(activation);
        clear_socket(&root)?;
        let mode = if failing_health() {
            "failHealth"
        } else if adapter.pause_before_commit {
            "beforeCommit"
        } else {
            "success"
        };
        fs::write(path("worker-test-mode"), mode)?;
        let launch = capture_worker()?;
        worker_pid = Some(launch.id());
        assert_ne!(worker_pid, Some(std::process::id()));
        let status = queue.submit(launch, grant).map_err(work)?;
        assert_eq!(status.task_id, plan_id);
        assert_eq!(status.state, TaskStatus::Running);
        assert!(status.transaction.is_none());
        let observed = queue.status(&plan_id)?.unwrap();
        assert_eq!(observed.state, TaskStatus::Running);
        assert!(observed.transaction.is_none());
        assert!(queue.status(&format!("tx-{}", "e".repeat(64)))?.is_none());
        save(
            "queue-running.json",
            &json!({"status":observed,"workerPid":worker_pid,"parentPid":std::process::id()}),
        )?;
        if std::env::var_os("ELYSIUM_RPCD_TASK_STATUS_API").as_deref() == Some("1".as_ref()) {
            start_task_status_api(Arc::clone(&queue))?;
        }
        None
    } else {
        Some((capture()?.initiate(grant).map_err(work)?, bus, activation))
    };
    // Initiation consumes the authorization once. Later logout does not cancel
    // a package operation already admitted by the trusted task scheduler.
    assert_eq!(
        auth.handle(AuthRequest {
            cookie: Some(cookie),
            csrf_token: Some(csrf),
            ..request("/api/v1/auth/logout", b"{}")
        })
        .status,
        200
    );
    let (task, _bus, activation) = if let Some((pending, bus, activation)) = pending {
        let task = pending
            .complete_rpcd(&activation, &mut adapter)
            .map_err(work)?;
        (serde_json::to_value(task)?, bus, activation)
    } else {
        let task = await_status(&queue, &plan_id)?;
        let expected = if failing_health() {
            TaskStatus::RolledBack
        } else {
            TaskStatus::Succeeded
        };
        assert_eq!(task.state, expected);
        let witness: Value = serde_json::from_slice(&fs::read(path("worker-process.json"))?)?;
        assert_eq!(witness["pid"], worker_pid.unwrap());
        assert_eq!(witness["parentPid"], std::process::id());
        clear_socket(&root)?;
        // The dispatcher reuses its stopped adapter and its original scratch
        // sequence. Only the private bus needs a new process after the worker.
        let (bus, _) = private_service(root.clone())?;
        (serde_json::to_value(task)?, bus, Activation::open(&root)?)
    };
    assert_eq!(task["taskId"], plan_id);
    if !queued {
        assert_eq!(task["planId"], plan_id);
        assert_eq!(task["candidate"]["upgradedChanges"], 1);
        assert_eq!(task["candidate"]["transactionFinalized"], false);
        assert_eq!(task["transactionFinalized"], true);
    }
    let selected = if failing_health() {
        ORIGINAL.to_owned()
    } else {
        activation.active_release()?
    };
    let marker = if failing_health() {
        "baseline"
    } else {
        "committed"
    };
    assert_eq!(activation.start_committed(&mut adapter)?, selected);
    adapter.markers(marker)?;
    assert_eq!(fs::read("/etc/config/rpcd")?, system_config);
    assert_eq!(fs::read(original.join("rpcd"))?, config);
    assert_eq!(fs::read(original.join(SAMPLE))?, baseline);
    let mut journal = Store::open(&p[0].join(&plan_id))?;
    let terminal = journal.latest().clone();
    assert_eq!(
        terminal.state,
        if failing_health() {
            State::RolledBack
        } else {
            State::Succeeded
        }
    );
    assert_eq!(task["transaction"]["recordSha256"], terminal.digest());
    adapter.stop()?;
    assert!(
        activation
            .finalize_transaction(&mut journal, &mut adapter)
            .is_err()
    );
    assert_eq!(journal.latest(), &terminal);
    assert_eq!(activation.start_committed(&mut adapter)?, selected);
    assert_eq!(
        activation.finalize_transaction(&mut journal, &mut adapter)?,
        terminal.state
    );
    assert_eq!(journal.latest(), &terminal);
    drop(journal);
    let before_repeat = native()?;
    let session = login();
    assert_eq!(session.status, 200);
    let cookie = session.headers[0].1.split(';').next().unwrap();
    let csrf = session.body["csrfToken"].as_str().unwrap();
    let grant = auth
        .prepare_package_dispatch(AuthRequest {
            cookie: Some(cookie),
            csrf_token: Some(csrf),
            ..request("/api/v1/ecosystem/plan-review", &body)
        })
        .map_err(work)?;
    if queued {
        assert!(matches!(
            queue.submit(capture_worker()?, grant),
            Err(SubmitError::AlreadyKnown)
        ));
    } else {
        assert!(
            capture()?
                .initiate(grant)
                .map_err(work)?
                .complete_rpcd(&activation, &mut adapter)
                .is_err()
        );
    }
    assert_eq!(native()?, before_repeat);
    assert_eq!(Store::open(&p[0].join(&plan_id))?.latest(), &terminal);
    if failing_health() {
        assert_eq!(native()?, original_apk);
        assert!(!Path::new(MIGRATION).exists());
    } else {
        assert_ne!(native()?, original_apk);
        assert!(Path::new(MIGRATION).is_file());
    }
    let state: Value = serde_json::from_slice(&fs::read(root.join("activation.json"))?)?;
    let candidate = state["transaction"]["candidate"].as_str().unwrap();
    let executable = format!(
        "{:x}",
        Sha256::digest(fs::read(adapter.running_executable())?)
    );
    let module = format!("{:x}", Sha256::digest(fs::read(adapter.module(&selected))?));
    save("package-task.json", &task)?;
    publish_evidence(
        &root,
        "committed.json",
        &json!({"bootId":adapter.boot_id,"state":state,"candidateRelease":candidate,
        "originalFiles":config_hashes(&original)?,"candidateFiles":config_hashes(&adapter.configuration(candidate))?,
        "executableSha256":executable,"moduleSha256":module,"apkAccounting":true,"originalApkSha256":original_apk,
        "candidateApkSha256":native()?,"installedRpcd":installed_rpcd()?}),
    )?;
    let proof = json!({"status":"PASS","scope":"reviewedPackageTaskActivationOnly","packageTask":task,"transactionFinalized":true,"canExecute":false,
        "workerPid":worker_pid,"dispatcherPid":std::process::id(),"queueRunningObserved":queued,
        "checks":{"actualSignedUpgrade":true,"candidatePreparationKeptNativeState":true,"sourceConfigurationRestored":true,
            "activeApkCommitted":!failing_health(),"defaultPackageWriteRefused":true,"logoutBeforeInitiationRefused":true,"logoutAfterInitiationDoesNotCancel":true,"staleReviewRefusedBeforePrepared":true,"unsupportedActiveActionRefused":true},
        "signedActivation":{"release":candidate,"runningExecutableSha256":executable,"runningModuleSha256":module,"apkAccounting":true,
            "unhealthyFinalizationRefused":true,"idempotentFinalization":true,"transaction":terminal,"rollbackConfigAndData":failing_health(),"terminalReuseRefused":true}});
    save("seed-proof.json", &proof)?;
    println!("{proof}");
    Ok(())
}
