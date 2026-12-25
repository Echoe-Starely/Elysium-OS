//! Negative workspace orchestration checks in the disposable admitted worker.
use elysiumd::{
    package_candidate_worker::{Paths, Worker},
    package_workload_handoff::Context,
    package_workspace_registry::Registry,
};
use serde_json::{Value, json};
use std::{
    cell::Cell,
    fs, io,
    os::{
        fd::AsRawFd,
        unix::{
            fs::MetadataExt,
            process::{CommandExt, ExitStatusExt},
        },
    },
    process::{Command, Stdio},
};

pub fn verify(context: &Context, paths: Paths<'_>) -> io::Result<Value> {
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu") {
        return Err(io::Error::other("disposable worker checks required"));
    }
    let called = Cell::new(false);
    let wrong_role = Paths {
        recovery_catalog: paths.candidate_catalog,
        recovery_images: paths.candidate_images,
        candidate_catalog: paths.recovery_catalog,
        candidate_images: paths.recovery_images,
        ..paths
    };
    if Worker::enter(context, wrong_role)?
        .run(|_, _| {
            called.set(true);
            Ok(())
        })
        .is_ok()
        || called.get()
    {
        return Err(io::Error::other("wrong workspace role reached callback"));
    }
    let covered = fs::metadata(paths.candidate_root)?;
    let mut child = None;
    let mut mounted_device = None;
    let failed = Worker::enter(context, paths)?.run(|_, mounted| -> io::Result<()> {
        if Registry::open(paths.recovery_catalog, paths.recovery_images)
            .err()
            .is_none_or(|e| e.kind() != io::ErrorKind::WouldBlock)
            || Registry::open_candidate(paths.candidate_catalog, paths.candidate_images)
                .err()
                .is_none_or(|e| e.kind() != io::ErrorKind::WouldBlock)
        {
            return Err(io::Error::other("workspace locks not held during callback"));
        }
        let payload = context.payload_path()?;
        let member = fs::OpenOptions::new()
            .write(true)
            .open(format!("/sys/fs/cgroup{payload}/cgroup.procs"))?;
        let mut command = Command::new("/bin/sleep");
        command
            .env_clear()
            .arg("300")
            .current_dir(paths.candidate_root)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            command.pre_exec(move || {
                if libc::write(member.as_raw_fd(), b"0".as_ptr().cast(), 1) != 1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        child = Some(command.spawn()?);
        if !fs::read_to_string(format!("/proc/{}/cgroup", child.as_ref().unwrap().id()))?
            .lines()
            .any(|s| s == format!("0::{payload}"))
        {
            return Err(io::Error::other(
                "negative callback child outside original payload",
            ));
        }
        mounted_device = Some(mounted.device);
        Err(io::Error::other("deliberate workspace callback failure"))
    });
    if child.is_none() {
        return Err(failed
            .err()
            .unwrap_or_else(|| io::Error::other("callback child absent")));
    }
    let child = child.as_mut().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other("product retained callback child"));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    if failed
        .err()
        .is_none_or(|e| e.to_string() != "deliberate workspace callback failure")
        || status.signal() != Some(libc::SIGKILL)
    {
        return Err(io::Error::other(
            "workspace failure lost error or retained payload",
        ));
    }
    let after = fs::metadata(paths.candidate_root)?;
    if (covered.dev(), covered.ino()) != (after.dev(), after.ino())
        || fs::read_dir(paths.candidate_root)?.next().is_some()
        || !super::reserved::loop_detached(libc::minor(
            mounted_device.ok_or_else(|| io::Error::other("callback mount absent"))?,
        ))
        .map_err(io::Error::other)?
    {
        return Err(io::Error::other("workspace callback failure leaked mount"));
    }
    // Reopen both roles after the failed run; no journal or tree was changed.
    let _recovery = Registry::open(paths.recovery_catalog, paths.recovery_images)?;
    let _candidate = Registry::open_candidate(paths.candidate_catalog, paths.candidate_images)?;
    Ok(
        json!({"wrongRoleBeforeCallback":true,"registeredLocksHeld":true,
        "callbackErrorPreserved":true,"payloadSignal":libc::SIGKILL,
        "candidateUnmounted":true,"loopDetached":true,"catalogsReopen":true,"canExecute":false}),
    )
}
