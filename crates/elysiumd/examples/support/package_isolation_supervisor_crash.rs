//! Disposable execution-supervisor SIGKILL while actual APK remains in its hook.
//! The preparation coordinator survives and never cleans on the guardian's behalf.
use elysiumd::package_transaction::Plan;
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        process::ExitStatusExt,
    },
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
const ROOT: &str = "/tmp/elysium-package-candidate/rootfs";
const REPORT: &str = "/tmp/elysium-package-candidate/crash-guardian.json";
const READY: &str = "/tmp/elysium-package-candidate/crash-worker.json";
const BLOCKED: &str = "/tmp/elysium-package-candidate/crash-blocked.json";
pub fn enabled() -> bool {
    std::env::var("ELYSIUM_SUPERVISOR_INTERRUPT").as_deref() == Ok("1")
}
fn guard() -> Result<(), String> {
    if !enabled()
        || std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu")
        || std::env::var("ELYSIUM_CANDIDATE_FAULT").as_deref() != Ok("postCommitWorkerKill")
        || !super::durable::enabled()
    {
        return Err("execution supervisor crash requires disposable registered fault".into());
    }
    Ok(())
}
fn create(path: &str) -> Result<File, String> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| e.to_string())
}
pub fn create_report() -> Result<File, String> {
    guard()?;
    create(REPORT)
}
fn write(path: &str, value: &Value) -> Result<(), String> {
    create(path)?
        .write_all(&serde_json::to_vec(value).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())
}
pub fn save_ready(value: &Value) -> Result<(), String> {
    guard()?;
    write(READY, value)
}
pub fn blocked() -> Result<(), String> {
    guard()?;
    write(
        BLOCKED,
        &json!({"actualApkHookBlocked":true,"ujailStillRunning":true}),
    )?;
    // Observer kills only its owned supervisor child. This worker and actual
    // APK must be killed by the independent guardian, never by this observer.
    loop {
        unsafe {
            libc::pause();
        }
    }
}
fn read(path: &str) -> Result<Value, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o777 != 0o600 || meta.len() > 65536 {
        return Err("invalid bounded supervisor observation".into());
    }
    let mut bytes = Vec::new();
    file.take(65537)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}
struct Owned(Child);
impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
pub fn owner(plan: &str, descriptor: &str) -> Result<Value, String> {
    guard()?;
    if std::env::var("ELYSIUM_CRASH_OWNER").as_deref() != Ok("1") {
        return Err("missing owned supervisor marker".into());
    }
    let bound = super::prepared_plan::receive(descriptor, plan)?;
    if elysiumd::package_native_lock::NativeApkLock::acquire()
        .err()
        .is_none_or(|e| e.kind() != std::io::ErrorKind::WouldBlock)
    {
        return Err("preparation coordinator no longer holds native lock".into());
    }
    super::private_candidate::run_prepared(&bound)
}
pub fn run(plan: &Plan) -> Result<Value, String> {
    guard()?;
    for path in [REPORT, READY, BLOCKED] {
        if fs::symlink_metadata(path).is_ok() {
            return Err("supervisor crash observations already exist".into());
        }
    }
    super::private_candidate::detach_view(&plan.digest())?;
    let covered = fs::metadata(ROOT).map_err(|e| e.to_string())?;
    let namespace = fs::metadata("/proc/self/ns/mnt")
        .map_err(|e| e.to_string())?
        .ino();
    let before =
        fs::read_to_string("/sys/fs/cgroup/cgroup.subtree_control").map_err(|e| e.to_string())?;
    let mut command = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    command
        .env_clear()
        .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
        .env("ELYSIUM_RESERVED_WORKSPACE", "1")
        .env("ELYSIUM_DURABLE_CANDIDATE", "1")
        .env("ELYSIUM_CANDIDATE_FAULT", "postCommitWorkerKill")
        .env("ELYSIUM_SUPERVISOR_INTERRUPT", "1")
        .env("ELYSIUM_CRASH_OWNER", "1")
        .args(["--candidate-crash-owner", &plan.digest()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(create("/tmp/elysium-package-candidate/crash-owner.stderr")?);
    if std::env::var("ELYSIUM_CANDIDATE_TRACE").as_deref() == Ok("1") {
        command.env("ELYSIUM_CANDIDATE_TRACE", "1");
    }
    let _transport =
        super::prepared_plan::prepare(plan, &mut command).map_err(|e| e.to_string())?;
    let mut child = Owned(command.spawn().map_err(|e| e.to_string())?);
    let deadline = Instant::now() + Duration::from_secs(110);
    loop {
        if let Some(status) = child.0.try_wait().map_err(|e| e.to_string())? {
            return Err(format!("supervisor exited before real APK hook: {status}"));
        }
        if let Ok(value) = read(BLOCKED) {
            if value["actualApkHookBlocked"] != true || value["ujailStillRunning"] != true {
                return Err("invalid APK interruption checkpoint".into());
            }
            break;
        }
        if Instant::now() >= deadline {
            return Err("actual APK supervisor checkpoint timeout".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut report = read(READY)?;
    child.0.kill().map_err(|e| e.to_string())?;
    let status = child.0.wait().map_err(|e| e.to_string())?;
    if status.signal() != Some(libc::SIGKILL) {
        return Err("execution supervisor was not killed".into());
    }
    let deadline = Instant::now() + Duration::from_secs(12);
    let guardian = loop {
        if let Ok(value) = read(REPORT) {
            break value;
        }
        if Instant::now() >= deadline {
            return Err("independent guardian did not finish actual APK cleanup".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let cleanup = &guardian["cleanup"];
    if guardian["ownerDeathConfirmedByPidfd"] != true
        || guardian["canExecute"] != false
        || cleanup["allGroupsRemoved"] != true
        || cleanup["pinnedIdentityVerified"] != true
        || cleanup["alreadyRemovedByOwner"] != false
        || cleanup["controllerSettings"]["restored"] != true
        || Path::new("/sys/fs/cgroup/elysium-package-probe-supervised").exists()
        || fs::read_to_string("/sys/fs/cgroup/cgroup.subtree_control").map_err(|e| e.to_string())?
            != before
    {
        return Err("independent guardian cleanup incomplete".into());
    }
    report["supervisorSignal"] = json!(libc::SIGKILL);
    // Worker exit status is not observable here; do not fabricate it.
    report["controllerSettings"] = cleanup["controllerSettings"].clone();
    report["diagnosticTrace"] =
        json!(std::env::var("ELYSIUM_CANDIDATE_TRACE").as_deref() == Ok("1"));
    report["privateExecution"]["supervisorCleanup"] = cleanup.clone();
    report["privateExecution"]["supervisorControllers"] = cleanup["controllerSettings"].clone();
    report["privateExecution"]["coordinatorSurvivedSupervisor"] = json!(true);
    report["privateExecution"]["guardian"] = guardian;
    super::private_candidate::finish_report(&plan.digest(), true, covered, namespace, true, report)
}

/// The caller retains the original preparation and does not signal the workload
/// on the guardian's behalf. Observe real kernel quiescence before scope.finish.
pub fn run_owned(
    command: &mut Command,
    scope: &mut elysiumd::package_workload::Candidate<'_>,
) -> Result<Value, String> {
    guard()?;
    for path in [REPORT, READY, BLOCKED] {
        if fs::symlink_metadata(path).is_ok() {
            return Err("owned interruption evidence exists".into());
        }
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(create("/tmp/elysium-package-candidate/crash-owner.stderr")?);
    let mut child = Owned(command.spawn().map_err(|e| e.to_string())?);
    let deadline = Instant::now() + Duration::from_secs(110);
    loop {
        if let Some(status) = child.0.try_wait().map_err(|e| e.to_string())? {
            return Err(format!("owned supervisor exited before APK hook: {status}"));
        }
        if let Ok(value) = read(BLOCKED) {
            if value["actualApkHookBlocked"] != true || value["ujailStillRunning"] != true {
                return Err("owned APK checkpoint differs".into());
            }
            break;
        }
        if Instant::now() >= deadline {
            return Err("owned APK hook wait timed out".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut report = read(READY)?;
    // Capture the original journal generation while parent still owns all locks.
    let record = scope.admitted_record().map_err(|e| e.to_string())?;
    child.0.kill().map_err(|e| e.to_string())?;
    if child.0.wait().map_err(|e| e.to_string())?.signal() != Some(libc::SIGKILL) {
        return Err("owned supervisor SIGKILL missing".into());
    }
    if super::coordinator_crash::enabled() {
        super::coordinator_crash::leave(&record, &report)?;
    }
    let deadline = Instant::now() + Duration::from_secs(12);
    let guardian = loop {
        if let Ok(report) = read(REPORT) {
            break report;
        }
        if Instant::now() >= deadline {
            return Err("owned independent guardian did not finish".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    if guardian["ownerDeathConfirmedByPidfd"] != true
        || guardian["cleanup"]["pinnedIdentityVerified"] != true
        || guardian["cleanup"]["kernelQuiescent"] != true
        || guardian["cleanup"]["allGroupsRemoved"] != false
    {
        return Err("owned independent guardian evidence differs".into());
    }
    // Read-only proof: the observer must not perform guardian cleanup itself.
    elysiumd::package_workload::Quiescent::observe(&record)
        .map_err(|e| e.to_string())?
        .verify(&record)
        .map_err(|e| e.to_string())?;
    report["supervisorSignal"] = json!(libc::SIGKILL);
    report["privateExecution"]["guardian"] = guardian;
    report["privateExecution"]["coordinatorSurvivedSupervisor"] = json!(true);
    report["privateExecution"]["guardianQuiescenceObservedBeforeParentSignal"] = json!(true);
    Ok(report)
}
