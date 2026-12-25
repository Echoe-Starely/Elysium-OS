//! Controlled abrupt-worker failures exercising the same supervisor as real APK.
//! Both surviving descendants retain the private mount namespace until cleanup.
use super::resources::{CandidateGroup, SupervisorGroup};
use elysiumd::package_workspace_mount::private::Namespace;
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt},
        process::ExitStatusExt,
    },
    path::PathBuf,
    process::{Command, Stdio},
    time::Duration,
};
fn target(mode: &str) -> Result<PathBuf, String> {
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu")
        || ![
            "exit",
            "kill",
            "timeout",
            "owner-exit",
            "owner-kill",
            "owner-cleaned-kill",
            "owner-restored-kill",
        ]
        .contains(&mode)
    {
        return Err("invalid supervisor failure fixture".into());
    }
    Ok(PathBuf::from(format!("/tmp/elysium-supervision-{mode}")))
}
fn member(expected: &str) -> Result<(), String> {
    if fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| e.to_string())?
        .trim()
        != format!("0::/elysium-package-probe-supervised/{expected}")
    {
        return Err("supervised membership mismatch".into());
    }
    Ok(())
}
pub fn holder(mode: &str, kind: &str) -> Result<Value, String> {
    let root = target(mode)?;
    if kind == "payload" {
        fs::OpenOptions::new()
            .write(true)
            .open("/sys/fs/cgroup/elysium-package-probe-supervised/payload/cgroup.procs")
            .and_then(|mut f| f.write_all(b"0"))
            .map_err(|e| e.to_string())?;
    } else if kind != "worker" {
        return Err("invalid supervised holder".into());
    }
    member(kind)?;
    let held = fs::File::open(root).map_err(|e| e.to_string())?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    use std::os::fd::AsRawFd;
    if unsafe { libc::fstatfs(held.as_raw_fd(), &mut stat) } != 0
        || i128::from(stat.f_type) != i128::from(libc::TMPFS_MAGIC)
    {
        return Err("holder not in private tmpfs".into());
    }
    if unsafe { libc::setsid() } < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    std::io::stdout()
        .write_all(b"R")
        .map_err(|e| e.to_string())?;
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    loop {
        unsafe { libc::pause() };
    }
}
pub fn worker(mode: &str) -> Result<Value, String> {
    let root = target(mode)?;
    member("worker")?;
    let _namespace = Namespace::enter().map_err(|e| e.to_string())?;
    let path =
        std::ffi::CString::new(root.as_os_str().as_encoded_bytes()).map_err(|e| e.to_string())?;
    if unsafe {
        libc::mount(
            c"tmpfs".as_ptr(),
            path.as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            c"size=1m,nr_inodes=32,mode=0700".as_ptr().cast(),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let _payload = CandidateGroup::new()?;
    let mut pids = Vec::new();
    for kind in ["worker", "payload"] {
        let mut child = Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
            .env_clear()
            .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
            .args(["--supervision-holder", mode, kind])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())?;
        let mut ready = [0];
        child
            .stdout
            .take()
            .ok_or("holder pipe missing")?
            .read_exact(&mut ready)
            .map_err(|e| e.to_string())?;
        if ready != *b"R" {
            return Err("holder readiness missing".into());
        }
        pids.push(child.id());
        // Deliberately orphan only controlled holders; the outer owned cgroup
        // must terminate them even though each detached its process session.
    }
    println!(
        "{}",
        json!({"ready":true,"mode":mode,"holders":pids,"privateDevice":fs::metadata(&root).map_err(|e|e.to_string())?.dev(),"privateNamespace":fs::metadata("/proc/self/ns/mnt").map_err(|e|e.to_string())?.ino()})
    );
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    match mode {
        "exit" => std::process::exit(17),
        "kill" => {
            unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
            Err("SIGKILL returned".into())
        }
        "timeout" | "owner-exit" | "owner-kill" | "owner-cleaned-kill" | "owner-restored-kill" => {
            loop {
                unsafe { libc::pause() };
            }
        }
        _ => unreachable!(),
    }
}
pub fn owner(mode: &str) -> Result<Value, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let root = target(mode)?;
    if ![
        "owner-exit",
        "owner-kill",
        "owner-cleaned-kill",
        "owner-restored-kill",
    ]
    .contains(&mode)
    {
        return Err("invalid owner crash fixture".into());
    }
    let controls = super::resources::Controllers::enable_for_disposable_guest()?;
    let group = SupervisorGroup::new()?;
    let report = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.with_extension("guardian.json"))
        .map_err(|e| e.to_string())?;
    let _guardian = super::guardian::Guardian::start(&group, &controls, Some(&report))?;
    let output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.with_extension("worker.json"))
        .map_err(|e| e.to_string())?;
    let mut command = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    command
        .env_clear()
        .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
        .args(["--supervision-worker", mode])
        .stdin(Stdio::null())
        .stdout(output)
        .stderr(Stdio::null());
    group.configure(&mut command)?;
    let mut child = command.spawn().map_err(|e| e.to_string())?;
    let deadline = std::time::Instant::now() + Duration::from_secs(8);
    let ready = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return Err(format!("supervised holder died early {status}"));
        }
        if let Ok(bytes) = fs::read(root.with_extension("worker.json"))
            && let Ok(value) = serde_json::from_slice::<Value>(&bytes)
        {
            break value;
        }
        if std::time::Instant::now() >= deadline {
            return Err("owner fixture readiness timeout".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    if ready["ready"] != true || ready["holders"].as_array().is_none_or(|p| p.len() != 2) {
        return Err("owner crash lacks live descendants".into());
    }
    println!("{}", ready);
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    // Exit without running group, controller or guardian destructors. The test
    // caller observes only; cleanup must be done by the independent guardian.
    if matches!(mode, "owner-cleaned-kill" | "owner-restored-kill") {
        group.finish()?;
    }
    if mode == "owner-restored-kill" {
        controls.finish()?;
    }
    if mode == "owner-exit" {
        unsafe {
            libc::_exit(17);
        }
    }
    unsafe {
        libc::kill(libc::getpid(), libc::SIGKILL);
    }
    Err("owner crash returned".into())
}
pub fn owner_failures() -> Result<Value, String> {
    let mut results = serde_json::Map::new();
    for mode in [
        "owner-exit",
        "owner-kill",
        "owner-cleaned-kill",
        "owner-restored-kill",
    ] {
        let root = target(mode)?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|e| e.to_string())?;
        let original = fs::metadata(&root).map_err(|e| e.to_string())?;
        let namespace = fs::metadata("/proc/self/ns/mnt")
            .map_err(|e| e.to_string())?
            .ino();
        let controllers = fs::read_to_string("/sys/fs/cgroup/cgroup.subtree_control")
            .map_err(|e| e.to_string())?;
        let output = elysiumd::package_command::capture(
            Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
                .env_clear()
                .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
                .args(["--supervision-owner", mode]),
            16384,
            Duration::from_secs(20),
            false,
        )
        .map_err(|e| e.to_string())?;
        if (mode == "owner-exit" && output.status.code() != Some(17))
            || (mode != "owner-exit" && output.status.signal() != Some(libc::SIGKILL))
        {
            return Err(format!(
                "owner did not crash: {} {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        let ready: Value = serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())?;
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let report = loop {
            if let Ok(bytes) = fs::read(root.with_extension("guardian.json"))
                && let Ok(value) = serde_json::from_slice::<Value>(&bytes)
            {
                break value;
            }
            if std::time::Instant::now() >= deadline {
                return Err("independent guardian report missing".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        if (matches!(mode, "owner-cleaned-kill" | "owner-restored-kill")
            && report["cleanup"]["alreadyRemovedByOwner"] != true)
            || report["ownerDeathConfirmedByPidfd"] != true
            || report["cleanup"]["allGroupsRemoved"] != true
            || report["cleanup"]["pinnedIdentityVerified"] != true
            || report["cleanup"]["controllerSettings"]["restored"] != true
            || std::path::Path::new("/sys/fs/cgroup/elysium-package-probe-supervised").exists()
        {
            return Err("orphan supervisor cleanup incomplete".into());
        }
        let after = fs::metadata(&root).map_err(|e| e.to_string())?;
        if (after.dev(), after.ino()) != (original.dev(), original.ino())
            || fs::read_dir(&root)
                .map_err(|e| e.to_string())?
                .next()
                .is_some()
            || fs::metadata("/proc/self/ns/mnt")
                .map_err(|e| e.to_string())?
                .ino()
                != namespace
            || fs::read_to_string("/sys/fs/cgroup/cgroup.subtree_control")
                .map_err(|e| e.to_string())?
                != controllers
            || ready["privateDevice"] == original.dev()
            || ready["privateNamespace"] == namespace
        {
            return Err("owner death leaked namespace or controller state".into());
        }
        fs::remove_dir(root).map_err(|e| e.to_string())?;
        results.insert(mode.into(),json!({"ready":ready,"guardian":report,"parentNamespaceUnchanged":true,"canExecute":false}));
    }
    Ok(
        json!({"scope":"disposableAbruptSupervisorCleanupOnly","checks":4,"failures":results,"canExecute":false}),
    )
}
pub fn run() -> Result<Value, String> {
    let mut results = serde_json::Map::new();
    for mode in ["exit", "kill", "timeout"] {
        let root = target(mode)?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|e| e.to_string())?;
        let original = fs::metadata(&root).map_err(|e| e.to_string())?;
        let namespace = fs::metadata("/proc/self/ns/mnt")
            .map_err(|e| e.to_string())?
            .ino();
        let group = SupervisorGroup::new()?;
        let mut command = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
        command
            .env_clear()
            .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
            .args(["--supervision-worker", mode]);
        group.configure(&mut command)?;
        let outcome =
            elysiumd::package_command::capture(&mut command, 16384, Duration::from_secs(8), false);
        let cleanup = group.finish()?;
        let bytes = match outcome {
            Ok(output)
                if (mode == "exit" && output.status.code() == Some(17))
                    || (mode == "kill" && output.status.signal() == Some(libc::SIGKILL)) =>
            {
                output.stdout
            }
            Err(error)
                if mode == "timeout"
                    && matches!(error.failure, elysiumd::package_command::Failure::Timeout) =>
            {
                error.stdout
            }
            other => return Err(format!("unexpected supervised failure: {other:?}")),
        };
        let ready: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if ready["ready"] != true
            || ready["mode"] != mode
            || ready["holders"].as_array().is_none_or(|p| p.len() != 2)
            || ready["privateDevice"] == original.dev()
            || ready["privateNamespace"] == namespace
        {
            return Err("supervised failure did not reach private holders".into());
        }
        let after = fs::metadata(&root).map_err(|e| e.to_string())?;
        if (original.dev(), original.ino()) != (after.dev(), after.ino())
            || fs::read_dir(&root)
                .map_err(|e| e.to_string())?
                .next()
                .is_some()
            || fs::metadata("/proc/self/ns/mnt")
                .map_err(|e| e.to_string())?
                .ino()
                != namespace
        {
            return Err("supervision mount leaked".into());
        }
        fs::remove_dir(root).map_err(|e| e.to_string())?;
        results.insert(mode.into(),json!({"ready":ready,"cleanup":cleanup,"parentNamespaceUnchanged":true,"canExecute":false}));
    }
    Ok(
        json!({"scope":"disposableAbruptWorkerCleanupOnly","failures":results,"checks":3,"canExecute":false}),
    )
}
