//! Disposable actual-APK recovery after every original coordinator has exited.
//! Observers hold no original workload handles and never signal on startup's behalf.
use elysiumd::{
    package_coordinator::Coordinator,
    package_native_lock::NativeApkLock,
    package_transaction::{Record, State},
    package_transaction_store::Store,
    package_workload::{Quiescent, Workload},
};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};
const ROOT: &str = "/tmp/elysium-package-candidate";
const STORE: &str = "/root/package-candidate-store";
pub fn enabled() -> bool {
    std::env::var("ELYSIUM_COORDINATOR_INTERRUPT").as_deref() == Ok("1")
}
pub fn guard() -> Result<(), String> {
    if !enabled()
        || !super::owned_execution::enabled()
        || !super::durable::enabled()
        || !super::supervisor_crash::enabled()
        || std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu")
        || std::env::var("ELYSIUM_CANDIDATE_FAULT").as_deref() != Ok("postCommitWorkerKill")
    {
        return Err("coordinator interruption requires disposable owned APK hook fixture".into());
    }
    Ok(())
}
fn save(name: &str, value: &Value) -> Result<(), String> {
    guard()?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(format!("{ROOT}/{name}"))
        .map_err(|e| e.to_string())?;
    file.write_all(&serde_json::to_vec(value).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())
}
fn read(name: &str) -> Result<Value, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(format!("{ROOT}/{name}"))
        .map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file()
        || meta.uid() != 0
        || meta.nlink() != 1
        || meta.mode() & 0o777 != 0o600
        || meta.len() > 65536
    {
        return Err("invalid coordinator checkpoint".into());
    }
    let mut bytes = Vec::new();
    file.take(65537)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}
pub fn save_baseline(value: &Value) -> Result<(), String> {
    save("abandoned-baseline.json", value)
}
pub fn guardian_stopped() -> Result<(), String> {
    save("abandoned-guardian.json", &json!({"signal":libc::SIGKILL}))
}
pub fn leave(record: &Record, ready: &Value) -> Result<(), String> {
    guard()?;
    if read("abandoned-guardian.json")?["signal"] != libc::SIGKILL {
        return Err("guardian not confirmed dead".into());
    }
    save(
        "abandoned-owner.json",
        &json!({"record":record,"ready":ready,"supervisorSignal":libc::SIGKILL}),
    )?;
    // Simulate abrupt coordinator death: no Rust destructors, cleanup or replay.
    unsafe { libc::_exit(79) }
}
fn apk_pidfd(group: &str) -> Result<File, String> {
    for pid in fs::read_to_string(format!("{group}/payload/cgroup.procs"))
        .map_err(|e| e.to_string())?
        .lines()
    {
        let pid: i32 = pid.parse().map_err(|_| "bad workload PID")?;
        if fs::read_to_string(format!("/proc/{pid}/comm")).is_ok_and(|s| s.trim() == "apk") {
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let file = unsafe { File::from_raw_fd(fd as i32) };
            let member =
                fs::read_to_string(format!("/proc/{pid}/cgroup")).map_err(|e| e.to_string())?;
            if member.trim() != format!("0::{}/payload", group.trim_start_matches("/sys/fs/cgroup"))
            {
                return Err("APK membership changed".into());
            }
            if exited(&file)? {
                return Err("APK already exited".into());
            }
            return Ok(file);
        }
    }
    Err("no live actual APK in persisted payload".into())
}
fn exited(file: &File) -> Result<bool, String> {
    let mut p = libc::pollfd {
        fd: file.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    if unsafe { libc::poll(&mut p, 1, 0) } < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(p.revents & libc::POLLIN != 0)
}
pub fn run() -> Result<Value, String> {
    guard()?;
    let before = super::candidate::hashes("/")?;
    let services = super::candidate::services()?;
    let controllers = super::resources::Controllers::enable_for_disposable_guest()?;
    let mut command = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    command
        .env_clear()
        .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
        .env("ELYSIUM_RESERVED_WORKSPACE", "1")
        .env("ELYSIUM_DURABLE_CANDIDATE", "1")
        .env("ELYSIUM_CANDIDATE_RECOVER", "1")
        .env("ELYSIUM_OWNED_CANDIDATE", "1")
        .env("ELYSIUM_CANDIDATE_FAULT", "postCommitWorkerKill")
        .env("ELYSIUM_SUPERVISOR_INTERRUPT", "1")
        .env("ELYSIUM_COORDINATOR_INTERRUPT", "1")
        .arg("--candidate")
        .stdin(Stdio::null());
    let output =
        elysiumd::package_command::capture(&mut command, 65536, Duration::from_secs(150), false)
            .map_err(|e| e.to_string())?;
    if output.status.code() != Some(79) {
        return Err(format!(
            "coordinator did not exit abruptly: {} {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let checkpoint = read("abandoned-owner.json")?;
    if checkpoint["supervisorSignal"] != 9 || read("abandoned-guardian.json")?["signal"] != 9 {
        return Err("original owners survived".into());
    }
    let original: Record =
        serde_json::from_value(checkpoint["record"].clone()).map_err(|e| e.to_string())?;
    let plan = original.plan.digest();
    let path = super::persistence::journal_path(&plan);
    let journal = Store::open(&path).map_err(|e| e.to_string())?;
    if journal.latest() != &original || original.state != State::Applying {
        return Err("abandoned Applying differs".into());
    }
    drop(journal);
    // No inherited coordination/native/history locks survive coordinator exit.
    drop(NativeApkLock::acquire().map_err(|e| e.to_string())?);
    drop(Coordinator::open(&Path::new(STORE).join("journal")).map_err(|e| e.to_string())?);
    let binding = original
        .workload
        .as_ref()
        .ok_or("missing original ownership")?;
    drop(Workload::reopen(&original).map_err(|e| e.to_string())?);
    let group = format!("/sys/fs/cgroup/elysium-packages/run-{}", binding.run_id);
    if fs::read_to_string(format!("{group}/cgroup.freeze"))
        .map_err(|e| e.to_string())?
        .trim()
        != "0"
        || !fs::read_to_string(format!("{group}/cgroup.events"))
            .map_err(|e| e.to_string())?
            .lines()
            .any(|l| l == "populated 1")
        || Quiescent::observe(&original).is_ok()
    {
        return Err("abandoned workload not live".into());
    }
    let apk = apk_pidfd(&group)?;
    let saved = read("abandoned-baseline.json")?;
    // Real product process, not a probe call to reconcile: listen only after stop.
    let startup = super::startup::after_reboot(Path::new(STORE)).map_err(|e| e.to_string())?;
    if !exited(&apk)? {
        return Err("product startup left APK alive".into());
    }
    let journal = Store::open(&path).map_err(|e| e.to_string())?;
    let recovered = journal.latest().clone();
    if recovered.state != State::RecoveryRequired
        || recovered.workload != original.workload
        || recovered.backup != original.backup
    {
        return Err("startup did not preserve original recovery bindings".into());
    }
    drop(journal);
    let proof = Quiescent::observe(&recovered).map_err(|e| e.to_string())?;
    let device = checkpoint["ready"]["privateExecution"]["mountedRoot"]["device"]
        .as_u64()
        .ok_or("candidate mount missing")?;
    if !super::reserved::loop_detached(libc::minor(device))? {
        return Err("abandoned candidate mount survived".into());
    }
    let restored = super::owned_execution::Root::finish_recovered(&recovered, controllers)?;
    let manifest = saved["receipt"]["manifestSha256"]
        .as_str()
        .ok_or("manifest missing")?;
    let service = saved["serviceBinding"]["fileSha256"]
        .as_str()
        .ok_or("services missing")?;
    let recovery = super::persistence::reopen(manifest, &plan, service)?;
    proof.verify(&recovered).map_err(|e| e.to_string())?;
    if super::candidate::hashes("/")? != before || super::candidate::services()? != services {
        return Err("outer state changed".into());
    }
    Ok(
        json!({"scope":"actualApkRecoveryAfterAllOwnersExit","coordinatorExitCode":79,"supervisorSignal":9,"guardianSignal":9,
        "actualApkAliveAfterOwnersExit":true,"nativeAndHistoryLocksReleased":true,"applyingBeforeStartup":true,
        "productStartup":startup,"actualApkStoppedByProduct":true,"originalOwnershipPreserved":true,
        "candidateLoopDetached":true,"persistedWorkload":binding,"planSha256":plan,"recovery":recovery,
        "controllerSettings":restored,"outerStateUnchanged":true,"canExecute":false}),
    )
}
