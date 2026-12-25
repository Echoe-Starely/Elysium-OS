//! Disposable-guest proof that a restored candidate can run real ubusd/rpcd.
//! No host service activation, live rollback, or product execution permission.
use elysiumd::{
    package_backup::Backup,
    package_candidate_state::CandidateState,
    package_transaction::{Record, State},
    package_transaction_store::Store,
};
use serde_json::{Value, json};
use std::{
    ffi::CString,
    fs,
    os::unix::fs::DirBuilderExt,
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub(super) struct Daemon(pub(super) Child);
impl Daemon {
    pub(super) fn start(program: &str, args: &[&str]) -> Result<Self, String> {
        Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .map(Self)
            .map_err(|e| e.to_string())
    }
    pub(super) fn stop(&mut self) -> Result<(), String> {
        self.0.kill().map_err(|e| e.to_string())?;
        self.0.wait().map_err(|e| e.to_string())?;
        Ok(())
    }
}
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

const SOCKET: &str = "/tmp/recovered-ubus.sock";

fn recovery_record(manifest: &str, plan: &str) -> Result<Option<Record>, String> {
    if !Path::new("/root/package-candidate-store/journal")
        .try_exists()
        .map_err(|e| e.to_string())?
    {
        return Ok(None);
    }
    let store = Store::open(&super::persistence::journal_path(plan)).map_err(|e| e.to_string())?;
    let record = store.latest();
    let binding = record
        .backup
        .as_ref()
        .ok_or("service recovery backup missing")?;
    if record.state != State::RecoveryRequired
        || binding.manifest_sha256 != manifest
        || binding.plan_sha256 != plan
    {
        return Err("service recovery journal binding/state mismatch".into());
    }
    let service_binding = binding
        .service_observation
        .as_ref()
        .ok_or("service recovery observation binding missing")?;
    let baseline = elysiumd::package_service_state::store::Stored::open(
        Path::new("/root/package-candidate-store/service-baseline"),
        &service_binding.file_sha256,
        &service_binding.plan_sha256,
    )
    .map_err(str::to_owned)?;
    if baseline.binding().bytes != service_binding.bytes {
        return Err("service recovery observation size mismatch".into());
    }
    Ok(Some(record.clone()))
}

fn ubus(args: &[&str]) -> Result<Value, String> {
    let output = Command::new("/bin/ubus")
        .args(["-s", SOCKET, "-t", "2"])
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() || output.stdout.len() > 65536 {
        return Err(format!(
            "private ubus rejected request: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    if output.stdout.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())
}

fn ready(daemon: &mut Daemon) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        if let Some(status) = daemon.0.try_wait().map_err(|e| e.to_string())? {
            return Err(format!("restored rpcd exited early: {status}"));
        }
        if ubus(&["call", "session", "list", "{}"]).is_ok() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err("restored rpcd readiness timeout".into())
}

pub fn payload() -> Result<Value, String> {
    let status = fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
    if !status.contains("NoNewPrivs:\t1")
        || !status.contains("Seccomp:\t2")
        || !status.contains("CapEff:\t0000000000000000")
    {
        return Err("service sandbox lost capabilities or filter boundary".into());
    }
    let write_error = fs::write("/etc/recovery-service-write-test", b"forbidden").err();
    if write_error.as_ref().and_then(|e| e.raw_os_error()) != Some(libc::EROFS) {
        return Err(format!(
            "recovered service root did not reject writes as read-only: {write_error:?}; mounts={}",
            fs::read_to_string("/proc/self/mountinfo").unwrap_or_default()
        ));
    }
    if Path::new("/var/run/ubus/ubus.sock").exists() {
        return Err("unexpected outer ubus socket visible".into());
    }
    fs::create_dir_all("/tmp/run").map_err(|e| e.to_string())?;
    let mut bus = Daemon::start("/sbin/ubusd", &["-s", SOCKET])?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !Path::new(SOCKET).exists() {
        if let Some(status) = bus.0.try_wait().map_err(|e| e.to_string())? {
            return Err(format!("private ubusd exited early: {status}"));
        }
        if Instant::now() >= deadline {
            return Err("private ubus socket timeout".into());
        }
        thread::sleep(Duration::from_millis(20));
    }
    let mut rpc = Daemon::start("/sbin/rpcd", &["-s", SOCKET])?;
    ready(&mut rpc)?;
    // Exercise the real RPC session lifecycle, not a daemon process-name check.
    let created = ubus(&["call", "session", "create", "{\"timeout\":30}"])?;
    let id = created["ubus_rpc_session"]
        .as_str()
        .ok_or("rpcd session missing")?;
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid private session".into());
    }
    let request = serde_json::to_string(&json!({"ubus_rpc_session":id})).unwrap();
    ubus(&["call", "session", "get", &request])?;
    rpc.stop()?;
    let mut restarted = Daemon::start("/sbin/rpcd", &["-s", SOCKET])?;
    ready(&mut restarted)?;
    if ubus(&["call", "session", "get", &request]).is_ok() {
        return Err("killed daemon session unexpectedly survived".into());
    }
    let created = ubus(&["call", "session", "create", "{\"timeout\":30}"])?;
    let request =
        serde_json::to_string(&json!({"ubus_rpc_session":created["ubus_rpc_session"]})).unwrap();
    ubus(&["call", "session", "destroy", &request])?;
    if ubus(&["call", "session", "get", &request]).is_ok() {
        return Err("destroyed session remained usable".into());
    }
    restarted.stop()?;
    bus.stop()?;
    let application = if std::env::var("ELYSIUM_RECOVERED_APPLICATION").as_deref() == Ok("1") {
        {
            let mut report = super::app_health::verify()?;
            report["procd"] = super::procd_health::verify()?;
            Some(report)
        }
    } else {
        None
    };
    let mut namespaces = serde_json::Map::new();
    for name in ["mnt", "pid", "net", "ipc", "uts", "cgroup", "user"] {
        namespaces.insert(
            name.into(),
            json!(fs::read_link(format!("/proc/self/ns/{name}")).map_err(|e| e.to_string())?),
        );
    }
    Ok(
        json!({"kind":"restoredServicesPayload","realUbusRpcd":true,"sessionLifecycle":true,"daemonRestart":true,"volatileSessionInvalidated":true,"readonlyRoot":true,"noCapabilities":true,"seccomp":true,"namespaces":namespaces,"application":application}),
    )
}

pub fn run(manifest: &str, plan: &str, phase: &str) -> Result<Value, String> {
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu")
        || !["before", "after"].contains(&phase)
    {
        return Err("disposable guest and fixed phase required".into());
    }
    let journal_before = recovery_record(manifest, plan)?;
    let mut outer_namespaces = std::collections::BTreeMap::new();
    for name in ["mnt", "pid", "net", "ipc", "uts", "cgroup", "user"] {
        outer_namespaces.insert(
            name,
            fs::read_link(format!("/proc/self/ns/{name}")).map_err(|e| e.to_string())?,
        );
    }
    let bundle = format!("/tmp/elysium-candidate-services-{phase}");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&bundle)
        .map_err(|e| e.to_string())?;
    // The frozen ujail's root remount omits inherited mount flags. A root
    // copied under OpenWrt /tmp retains locked nosuid/nodev/noatime flags in
    // the new user namespace and is not made read-only. Give this supervisor
    // its own private namespace and a bounded staging mount instead; never
    // change the guest's /tmp flags. The child must still prove EROFS.
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    if unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let staging = Path::new(&bundle).join("staging");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .map_err(|e| e.to_string())?;
    let target = CString::new(staging.as_os_str().as_encoded_bytes()).unwrap();
    if unsafe {
        libc::mount(
            c"tmpfs".as_ptr(),
            target.as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_STRICTATIME,
            c"mode=0700,size=128m,nr_inodes=32768".as_ptr().cast(),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let root = staging.join("rootfs");
    let (receipt, recovery_inputs) = if let Some(record) = journal_before.as_ref() {
        let journal =
            Store::open(&super::persistence::journal_path(plan)).map_err(|e| e.to_string())?;
        if journal.latest() != record {
            return Err("service recovery journal changed".into());
        }
        drop(journal);
        let (receipt, verified) = super::persistence::reconstruct_bound(plan, &root, None)?;
        (receipt, Some(verified))
    } else {
        let backup = Backup::open(
            Path::new("/root/package-candidate-store/backup"),
            manifest,
            plan,
        )
        .map_err(str::to_owned)?;
        (backup.reconstruct(&root).map_err(str::to_owned)?, None)
    };
    let before = CandidateState::capture(&root).map_err(|e| e.to_string())?;
    let service_snapshot = || -> Result<Value, String> {
        let result = Command::new("/bin/ubus")
            .args(["call", "service", "list"])
            .output()
            .map_err(|e| e.to_string())?;
        if !result.status.success() {
            return Err("outer services unavailable".into());
        }
        serde_json::from_slice(&result.stdout).map_err(|e| e.to_string())
    };
    let outer_before = service_snapshot()?;
    let observed_services =
        elysiumd::package_service_state::capture(plan).map_err(str::to_owned)?;
    let mut config = super::native::profile(root.to_str().unwrap(), "");
    config["root"]["readonly"] = json!(true);
    config["process"]["args"] = json!(["/probe", "--candidate-services-payload"]);
    config["process"]["env"] = json!(["PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"]);
    let with_application = root
        .join("usr/sbin/elysiumd")
        .try_exists()
        .map_err(|e| e.to_string())?;
    if with_application {
        // Frozen ujail has a hook-list cleanup defect. Prepare a new netns in
        // this test supervisor instead; the service inherits it with no caps.
        // Never modify the original guest network or grant the child NET_ADMIN.
        if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        super::app_health::loopback(&outer_namespaces["net"].to_string_lossy())?;
        config["linux"]["namespaces"]
            .as_array_mut()
            .unwrap()
            .retain(|namespace| namespace["type"] != "network");
        config["process"]["env"]
            .as_array_mut()
            .unwrap()
            .push(json!("ELYSIUM_RECOVERED_APPLICATION=1"));
    }
    config["linux"]["cgroupsPath"] = json!("/elysium-package-probe-candidate");
    config["linux"]["resources"]["unified"]["memory.max"] = json!("268435456");
    config["linux"]["resources"]["unified"]["pids.max"] = json!("64");
    config["linux"]["seccomp"]["syscalls"][0]["names"]
        .as_array_mut()
        .unwrap()
        .extend(
            [
                "epoll_create1",
                "epoll_ctl",
                "epoll_wait",
                "epoll_pwait",
                "eventfd2",
                "accept",
                "accept4",
                // The restored Rust server identifies its HTTP worker thread.
                "gettid",
                // Resume an interrupted blocking wait; native procd and the
                // supervising probe receive child-exit signals during lifecycle.
                "restart_syscall",
                // Frozen procd initializes its private hotplug directory watch.
                "inotify_init1",
                "inotify_add_watch",
                // musl synchronizes threads when rpcd loads its plugins.
                "membarrier",
            ]
            .into_iter()
            .map(|s| json!(s)),
        );
    let mounts = config["mounts"].as_array_mut().unwrap();
    mounts.push(json!({"destination":"/tmp","type":"tmpfs","source":"tmpfs","options":["rw","nosuid","nodev","noexec","size=16m","mode=1777"]}));
    for name in ["null", "zero", "random", "urandom"] {
        let device = format!("/dev/{name}");
        mounts.push(json!({"destination":device,"source":device,"type":"bind","options":["bind","rw","nosuid","noexec"]}));
    }
    fs::write(
        format!("{bundle}/config.json"),
        serde_json::to_vec_pretty(&config).unwrap(),
    )
    .map_err(|e| e.to_string())?;
    let controllers = super::resources::Controllers::enable_for_disposable_guest()?;
    let group = super::resources::CandidateGroup::new()?;
    let stdout = fs::File::create(format!("{bundle}/stdout.log")).map_err(|e| e.to_string())?;
    let stderr = fs::File::create(format!("{bundle}/stderr.log")).map_err(|e| e.to_string())?;
    let trace = std::env::var("ELYSIUM_CANDIDATE_TRACE").as_deref() == Ok("1");
    let mut command = Command::new(if trace { "/sbin/utrace" } else { "/sbin/ujail" });
    command.env_clear();
    if trace {
        command
            .args(["-f", &format!("{bundle}/trace.json"), "/sbin/ujail"])
            .env("TRACE_DEBUG", "1");
    }
    let mut child = command
        .args(["-E", "-i", "-n", "elysium-restored-services", "-J", &bundle])
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .map_err(|e| e.to_string())?;
    let deadline = Instant::now() + Duration::from_secs(40);
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status;
        }
        if Instant::now() >= deadline {
            group.kill()?;
            let _ = child.kill();
            let _ = child.wait();
            return Err("restored service timeout".into());
        }
        thread::sleep(Duration::from_millis(20));
    };
    group.remove()?;
    let controllers = controllers.finish()?;
    if !status.success() {
        return Err(format!(
            "restored services failed: {status}; {}",
            fs::read_to_string(format!("{bundle}/stderr.log")).unwrap_or_default()
        ));
    }
    // ujail (and optional utrace) also writes diagnostics to stdout. Require
    // one complete, typed payload record; a wrapper's exit 0 is insufficient.
    let output = fs::read_to_string(format!("{bundle}/stdout.log")).map_err(|e| e.to_string())?;
    let reports: Vec<Value> = output
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|value| value["kind"] == "restoredServicesPayload")
        .collect();
    if reports.len() != 1 {
        return Err(format!(
            "expected exactly one restored service payload; {}",
            fs::read_to_string(format!("{bundle}/stderr.log")).unwrap_or_default()
        ));
    }
    let report = &reports[0];
    if with_application && report["application"]["healthAfterRestart"] != true {
        return Err("restored application health evidence missing".into());
    }
    if with_application {
        let managed = &report["application"]["procd"];
        for key in [
            "managedStart",
            "crashRespawn",
            "managedRestart",
            "managedStop",
            "listenerClosed",
            "emptyRegistry",
            "privateBus",
            "standaloneNonPid1",
            "failedReplacementRejected",
            "configurationRestored",
        ] {
            if managed[key] != true {
                return Err(format!("restored procd evidence missing: {key}"));
            }
        }
        if managed["canExecute"] != false {
            return Err("restored procd incorrectly claims execution authority".into());
        }
    }
    for key in [
        "realUbusRpcd",
        "sessionLifecycle",
        "daemonRestart",
        "volatileSessionInvalidated",
        "readonlyRoot",
        "noCapabilities",
        "seccomp",
    ] {
        if report[key] != true {
            return Err(format!("service payload did not prove {key}"));
        }
    }
    for name in ["mnt", "pid", "net", "ipc", "uts", "cgroup", "user"] {
        let host = &outer_namespaces[name];
        if report["namespaces"][name]
            .as_str()
            .is_none_or(str::is_empty)
            || report["namespaces"][name] == json!(host)
        {
            return Err(format!("service shared outer {name} namespace"));
        }
    }
    if outer_before != service_snapshot()?
        || !before.same_state(&CandidateState::capture(&root).map_err(|e| e.to_string())?)
    {
        return Err("service changed outer service state or candidate APK state".into());
    }
    let service_comparison = observed_services
        .compare(&elysiumd::package_service_state::capture(plan).map_err(str::to_owned)?)
        .map_err(str::to_owned)?;
    if !service_comparison.matches_except_process_ids || service_comparison.restarted_instances != 0
    {
        return Err("product service observation detected outer service changes".into());
    }
    let recovery_journal = if let Some(record) = journal_before {
        let mut store =
            Store::open(&super::persistence::journal_path(plan)).map_err(|e| e.to_string())?;
        let fingerprint = &record.plan.before_fingerprint;
        if store.latest() != &record
            || store.record_verified_success(fingerprint.clone()).is_ok()
            || store.record_applying(fingerprint).is_ok()
        {
            return Err("service recovery cleared the transaction gate".into());
        }
        drop(store);
        if recovery_record(manifest, plan)?.as_ref() != Some(&record) {
            return Err("service recovery changed durable history".into());
        }
        json!({"state":"recoveryRequired","unchanged":true,"successAndReplayBlocked":true})
    } else {
        if recovery_record(manifest, plan)?.is_some() {
            return Err("service recovery unexpectedly created a journal".into());
        }
        Value::Null
    };
    Ok(
        json!({"scope":if with_application { "isolatedRestoredRpcdAndElysiumdOnly" } else { "isolatedRestoredRpcdOnly" },"phase":phase,"manifestSha256":receipt.manifest_sha256,"payload":report,"controllerSettings":controllers,"outerServicesUnchanged":true,"outerServiceObservation":observed_services.receipt(),"outerServiceComparison":service_comparison,"candidateApkStateUnchanged":true,"recoveryJournal":recovery_journal,"recoveryInputs":recovery_inputs,"canExecute":false}),
    )
}
