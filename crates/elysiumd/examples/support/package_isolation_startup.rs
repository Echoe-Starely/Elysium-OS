//! Actual product startup/HTTP recovery gate, only in a disposable guest.
use elysiumd::{
    auth::{PasswordCredential, SystemSecureRandom},
    package_coordinator::Coordinator,
    package_service_state::{Snapshot, store::Stored},
    package_transaction::{Plan, State},
    package_transaction_store::Store,
    package_workload::Workload,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
const GROUP: &str = "/sys/fs/cgroup/elysium-packages";
const ROOT: &str = "/root/package-startup-workload";
const BINARY: &str = "/tmp/package-startup-elysiumd";
const PASSWORD: &[u8] = b"isolated-startup-password-01";
fn check(ok: bool, reason: &str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(reason))
    }
}
struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn credential(root: &Path) -> io::Result<()> {
    PasswordCredential::create_admin(PASSWORD, &SystemSecureRandom)
        .map_err(io::Error::other)?
        .write_new(root.join("admin.json"))
        .map_err(io::Error::other)
}
fn command(root: &Path, port: u16) -> io::Result<Command> {
    let mut cmd = Command::new(BINARY);
    cmd.env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("ELYSIUMD_SOURCE", "openwrt")
        .env("ELYSIUMD_AUTH_CREDENTIAL", root.join("admin.json"))
        .env("ELYSIUMD_PACKAGE_JOURNAL_ROOT", root.join("journal"))
        .env("ELYSIUMD_PACKAGE_WORKLOAD_RECOVERY", "1")
        .env("ELYSIUMD_BIND", format!("127.0.0.1:{port}"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(
            fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(root.join("product-server.log"))?,
        );
    Ok(cmd)
}
fn port() -> io::Result<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}
fn refused(mut cmd: Command, port: u16) -> io::Result<()> {
    let mut child = ChildGuard(cmd.spawn()?);
    let end = Instant::now() + Duration::from_secs(8);
    loop {
        check(
            TcpStream::connect(("127.0.0.1", port)).is_err(),
            "refused startup listened",
        )?;
        if let Some(status) = child.0.try_wait()? {
            return check(
                status.code() == Some(2),
                "startup did not refuse with exit 2",
            );
        }
        check(Instant::now() < end, "startup refusal timed out")?;
        std::thread::sleep(Duration::from_millis(20));
    }
}
fn start(root: &Path, port: u16) -> io::Result<ChildGuard> {
    let mut child = ChildGuard(command(root, port)?.spawn()?);
    let end = Instant::now() + Duration::from_secs(8);
    loop {
        check(child.0.try_wait()?.is_none(), "product startup exited")?;
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return Ok(child);
        }
        check(Instant::now() < end, "product startup did not listen")?;
        std::thread::sleep(Duration::from_millis(20));
    }
}
fn request(
    port: u16,
    method: &str,
    path: &str,
    cookie: &str,
    body: &str,
    csrf: Option<&str>,
) -> io::Result<(u16, String, Value)> {
    let mut socket = TcpStream::connect(("127.0.0.1", port))?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    let cookie_header = if cookie.is_empty() {
        String::new()
    } else {
        format!("Cookie: {cookie}\r\n")
    };
    let csrf_header = csrf
        .map(|value| format!("{}: {value}\r\n", elysiumd::auth::CSRF_HEADER_NAME))
        .unwrap_or_default();
    write!(
        socket,
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\n{cookie_header}{csrf_header}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    let mut response = String::new();
    socket.take(65537).read_to_string(&mut response)?;
    check(response.len() <= 65536, "HTTP response too large")?;
    let (header, body) = response
        .split_once("\r\n\r\n")
        .ok_or_else(|| io::Error::other("invalid HTTP response"))?;
    let status = header
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::other("invalid HTTP status"))?;
    let cookie = header
        .lines()
        .find_map(|line| line.strip_prefix("Set-Cookie: "))
        .and_then(|line| line.split(';').next())
        .unwrap_or_default()
        .to_owned();
    Ok((status, cookie, serde_json::from_str(body)?))
}
fn login(port: u16) -> io::Result<(String, String)> {
    let (status, cookie, body) = request(
        port,
        "POST",
        "/api/v1/auth/login",
        "",
        "{\"username\":\"admin\",\"password\":\"isolated-startup-password-01\"}",
        None,
    )?;
    check(status == 200 && !cookie.is_empty(), "startup login failed")?;
    let csrf = body["csrfToken"]
        .as_str()
        .ok_or_else(|| io::Error::other("missing login verification"))?
        .to_owned();
    Ok((cookie, csrf))
}
fn status(port: u16, cookie: &str, expected: u16) -> io::Result<Value> {
    let (code, _, body) = request(port, "GET", "/api/v1/ecosystem/recovery", cookie, "", None)?;
    check(
        code == expected,
        &format!("recovery HTTP expected {expected}, got {code}: {body}"),
    )?;
    if expected == 200 {
        check(
            body["recoveryRequired"] == 1
                && body["incomplete"] == 0
                && body["canExecute"] == false
                && body["readOnly"] == true,
            "recovery status not closed",
        )?;
    }
    Ok(body)
}
fn history(path: &Path) -> io::Result<Vec<(String, Vec<u8>)>> {
    let mut result = Vec::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        result.push((
            entry.file_name().to_string_lossy().into_owned(),
            fs::read(entry.path())?,
        ));
    }
    result.sort();
    Ok(result)
}
pub fn run() -> Result<Value, String> {
    inner().map_err(|e| e.to_string())
}
fn inner() -> io::Result<Value> {
    check(
        std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() == Ok("disposable-qemu"),
        "disposable guest required",
    )?;
    let root = Path::new(ROOT);
    fs::DirBuilder::new().mode(0o700).create(root)?;
    credential(root)?;
    fs::create_dir(GROUP)?;
    fs::set_permissions(GROUP, fs::Permissions::from_mode(0o700))?;
    fs::write(
        format!("{GROUP}/cgroup.subtree_control"),
        b"+cpu +memory +pids",
    )?;
    let plan: Plan = serde_json::from_value(
        json!({"action":"install","package":"sample","beforeFingerprint":"c".repeat(64),"changes":[{"action":"install","package":"sample","fromVersion":null,"toVersion":"3-r0"}]}),
    )?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(root.join("source"))?;
    fs::write(root.join("source/data"), b"before-startup")?;
    let backup = elysiumd::package_candidate_tree::capture(
        &root.join("source"),
        &root.join("backup"),
        plan.digest(),
    )
    .map_err(io::Error::other)?;
    let snapshot = Snapshot::parse(&plan.digest(), b"{}").map_err(io::Error::other)?;
    let services = Stored::create(&root.join("services"), &snapshot).map_err(io::Error::other)?;
    let mut coordinator = Coordinator::initialize(&root.join("journal"))?;
    coordinator.begin(plan.clone())?;
    coordinator.bind_recovery(&backup, &services)?;
    drop(coordinator);
    drop(backup);
    drop(services);
    let path = root.join("journal").join(format!("tx-{}", plan.digest()));
    let mut store = Store::open(&path)?;
    let owned = Workload::create(&plan)?;
    let binding = owned.binding().clone();
    store.record_applying_with_workload(&plan.before_fingerprint, binding.clone())?;
    let mut cmd = Command::new("/bin/sleep");
    cmd.arg("300")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    owned.configure(&mut store, &mut cmd)?;
    let mut workload = ChildGuard(cmd.spawn()?);
    let group = format!("{GROUP}/run-{}", binding.run_id);
    drop(owned);
    drop(store);
    let original = history(&path)?;
    let port = port()?;
    for case in [
        "disabled",
        "invalid",
        "missing-journal",
        "unauthenticated",
        "fixture",
        "baseline",
    ] {
        let mut cmd = command(root, port)?;
        match case {
            "disabled" => {
                cmd.env_remove("ELYSIUMD_PACKAGE_WORKLOAD_RECOVERY");
            }
            "invalid" => {
                cmd.env("ELYSIUMD_PACKAGE_WORKLOAD_RECOVERY", "0");
            }
            "missing-journal" => {
                cmd.env_remove("ELYSIUMD_PACKAGE_JOURNAL_ROOT");
            }
            "unauthenticated" => {
                cmd.env_remove("ELYSIUMD_AUTH_CREDENTIAL");
            }
            "fixture" => {
                cmd.env("ELYSIUMD_SOURCE", "mock");
            }
            _ => {
                cmd.env("ELYSIUMD_OPENWRT_BASELINE", "/tmp/untrusted-baseline");
            }
        }
        refused(cmd, port)?;
        check(
            workload.0.try_wait()?.is_none() && history(&path)? == original,
            "configuration rejection mutated workload/history",
        )?;
    }
    fs::create_dir(format!("{GROUP}/unknown"))?;
    refused(command(root, port)?, port)?;
    check(
        workload.0.try_wait()?.is_none() && history(&path)? == original,
        "unknown inventory killed known workload",
    )?;
    fs::remove_dir(format!("{GROUP}/unknown"))?;
    let server = start(root, port)?;
    check(
        workload.0.wait()?.code().is_none()
            && fs::read_to_string(format!("{group}/cgroup.procs"))?
                .trim()
                .is_empty(),
        "startup did not stop owned work",
    )?;
    status(port, "", 401)?;
    let (cookie, csrf) = login(port)?;
    let report = status(port, &cookie, 200)?;
    check(
        Coordinator::open(&root.join("journal"))
            .err()
            .is_some_and(|e| e.kind() == io::ErrorKind::WouldBlock),
        "startup released coordinator",
    )?;
    let reconciled = history(&path)?;
    let (code, _, _) = request(
        port,
        "POST",
        "/api/v1/ecosystem/recovery",
        &cookie,
        "{}",
        Some(&csrf),
    )?;
    check(code == 405, "recovery admitted HTTP mutation")?;
    fs::create_dir(format!("{GROUP}/unknown"))?;
    status(port, &cookie, 503)?;
    check(
        Path::new(&format!("{GROUP}/unknown")).is_dir(),
        "HTTP removed unknown group",
    )?;
    fs::remove_dir(format!("{GROUP}/unknown"))?;
    fs::write(format!("{group}/cgroup.freeze"), b"0")?;
    let mut live = ChildGuard(
        Command::new("/bin/sleep")
            .arg("300")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    fs::write(format!("{group}/cgroup.procs"), live.0.id().to_string())?;
    status(port, &cookie, 503)?;
    check(
        live.0.try_wait()?.is_none()
            && fs::read_to_string(format!("{group}/cgroup.freeze"))?.trim() == "0"
            && history(&path)? == reconciled,
        "status performed recovery",
    )?;
    drop(server);
    let server = start(root, port)?;
    let (cookie, _) = login(port)?;
    status(port, &cookie, 200)?;
    check(
        live.0.wait()?.code().is_none() && history(&path)? == reconciled,
        "restart changed terminal history",
    )?;
    drop(server);
    let store = Store::open(&path)?;
    check(
        store.latest().state == State::RecoveryRequired && store.latest().workload == Some(binding),
        "startup lost ownership",
    )?;
    drop(store);
    fs::remove_dir(&group)?;
    fs::remove_dir(GROUP)?;
    let provision = provision(root, port)?;
    Ok(
        json!({"scope":"disposableProductStartupWorkloadRecovery","configurationRefusals":6,
        "unknownInventoryPreservedBeforeSignal":true,"ownedWorkStoppedBeforeListen":true,
        "coordinatorHeld":true,"authenticatedReadOnlyStatus":true,"httpDidNotSignalOrReconcile":true,
        "restartIdempotent":true,"immutableOwnershipPreserved":true,"report":report,
        "rootProvision":provision,"canExecute":false}),
    )
}

fn provision(original_root: &Path, port: u16) -> io::Result<Value> {
    let root = original_root.join("provision");
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    credential(&root)?;
    let controllers = fs::read("/sys/fs/cgroup/cgroup.subtree_control")?;
    // Missing persistent history is never initialized to justify a new root.
    refused(command(&root, port)?, port)?;
    check(
        !root.join("journal").exists() && !Path::new(GROUP).exists(),
        "missing history created workload root",
    )?;
    drop(Coordinator::initialize(&root.join("journal"))?);
    let mut unauthenticated = command(&root, port)?;
    unauthenticated.env_remove("ELYSIUMD_AUTH_CREDENTIAL");
    refused(unauthenticated, port)?;
    check(
        !Path::new(GROUP).exists(),
        "unauthenticated startup provisioned root",
    )?;
    let server = start(&root, port)?;
    let first = fs::metadata(GROUP)?;
    check(
        first.uid() == 0 && first.mode() & 0o777 == 0o700,
        "new root is not private",
    )?;
    check(
        fs::read_to_string(format!("{GROUP}/cgroup.subtree_control"))?
            .trim()
            .is_empty(),
        "startup enabled workload controllers",
    )?;
    let (cookie, _) = login(port)?;
    let (code, _, body) = request(port, "GET", "/api/v1/ecosystem/recovery", &cookie, "", None)?;
    check(
        code == 200 && body["transactions"] == 0 && body["canExecute"] == false,
        "empty configured recovery status differs",
    )?;
    drop(server);
    fs::set_permissions(GROUP, fs::Permissions::from_mode(0o777))?;
    refused(command(&root, port)?, port)?;
    check(
        fs::metadata(GROUP)?.mode() & 0o777 == 0o777,
        "unsafe existing root silently repaired",
    )?;
    fs::set_permissions(GROUP, fs::Permissions::from_mode(0o700))?;
    let mut unowned = ChildGuard(
        Command::new("/bin/sleep")
            .arg("300")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    fs::write(format!("{GROUP}/cgroup.procs"), unowned.0.id().to_string())?;
    refused(command(&root, port)?, port)?;
    check(
        unowned.0.try_wait()?.is_none(),
        "root member was killed without ownership",
    )?;
    drop(unowned);
    let server = start(&root, port)?;
    let last = fs::metadata(GROUP)?;
    check(
        (first.dev(), first.ino()) == (last.dev(), last.ino()),
        "restart replaced existing root",
    )?;
    drop(server);
    let history_path = fs::read_dir(original_root.join("journal"))?
        .next()
        .ok_or_else(|| io::Error::other("original transaction missing"))??
        .path();
    let before = history(&history_path)?;
    refused(command(original_root, port)?, port)?;
    check(
        history(&history_path)? == before,
        "missing same-boot run changed history",
    )?;
    check(
        fs::read("/sys/fs/cgroup/cgroup.subtree_control")? == controllers,
        "provision changed global controllers",
    )?;
    fs::remove_dir(GROUP)?;
    Ok(
        json!({"missingHistoryNotCreated":true,"authenticationBeforeProvision":true,
        "privateRootCreated":true,"unsafeRootNotRepaired":true,"unownedRootMemberPreserved":true,
        "rootRetainedOnRestart":true,"sameBootMissingRunRejected":true,"globalControllersUnchanged":true}),
    )
}

pub fn after_reboot(root: &Path) -> io::Result<Value> {
    credential(root)?;
    let port = port()?;
    let server = start(root, port)?;
    let (cookie, _) = login(port)?;
    let report = status(port, &cookie, 200)?;
    drop(server);
    Ok(report)
}
