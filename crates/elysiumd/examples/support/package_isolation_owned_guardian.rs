//! Disposable fault injection around the production guardian lifecycle.
use super::owned_handoff::Context;
use elysiumd::package_guardian_client;
use serde_json::Value;
use std::{
    fs::File,
    io,
    os::{fd::FromRawFd, unix::net::UnixStream},
    path::Path,
};

pub struct Guardian<'a>(package_guardian_client::Guardian<'a>);
pub fn start<'a>(context: &'a Context, report: Option<&File>) -> Result<Guardian<'a>, String> {
    package_guardian_client::Guardian::start(
        context,
        Path::new("/tmp/package-startup-elysiumd"),
        report,
    )
    .map(Guardian)
    .map_err(|e| e.to_string())
}
impl Guardian<'_> {
    pub fn refuse_disarm_for_recovery_test(&mut self) -> Result<(), String> {
        if self.0.request_disarm().map_err(|e| e.to_string())?
            || !self.0.is_running().map_err(|e| e.to_string())?
        {
            return Err("product guardian did not preserve premature disarm".into());
        }
        Ok(())
    }
    pub fn interrupt_for_recovery_test(self) -> Result<(), String> {
        super::coordinator_crash::guard()?;
        // The owned, unreaped child prevents PID reuse during this deliberate
        // disposable fault. No product API bypasses normal quiescent retirement.
        let pid = self.0.id() as libc::pid_t;
        if unsafe { libc::kill(pid, libc::SIGKILL) } != 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        std::mem::forget(self); // Deliberately bypass product Drop for this crash.
        let mut status = 0;
        loop {
            if unsafe { libc::waitpid(pid, &mut status, 0) } == pid {
                break;
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error.to_string());
            }
        }
        if !libc::WIFSIGNALED(status) || libc::WTERMSIG(status) != libc::SIGKILL {
            return Err("product guardian interruption was not SIGKILL".into());
        }
        super::coordinator_crash::guardian_stopped()
    }
    pub fn run_worker(
        self,
        command: std::process::Command,
    ) -> Result<package_guardian_client::StoppedWorker, String> {
        self.0
            .run_worker(command, 65536, std::time::Duration::from_secs(120))
            .map_err(|e| e.to_string())
    }
}

pub fn lifecycle_probe(plan: &str, mode: &str, raw: &[String]) -> Result<Value, String> {
    let context = Context::observer(plan, raw).map_err(|e| e.to_string())?;
    match mode {
        "guardianDrop" => {
            let guardian = start(&context, None)?;
            drop(guardian);
        }
        "guardianStartupFailure" => {
            if package_guardian_client::Guardian::start(&context, Path::new("/bin/false"), None)
                .is_ok()
            {
                return Err("unready guardian accepted".into());
            }
        }
        "guardianWorkerFailure" | "guardianWorkerLimit" => {
            let guardian = package_guardian_client::Guardian::start(
                &context,
                Path::new("/tmp/package-startup-elysiumd"),
                None,
            )
            .map_err(|e| e.to_string())?;
            let script = if mode == "guardianWorkerFailure" {
                "setsid /bin/sleep 300 >/dev/null 2>&1 & echo deliberate-worker-failure >&2; exit 7"
            } else {
                "setsid /bin/sleep 300 >/dev/null 2>&1 & while :; do printf 0123456789abcdef; done"
            };
            let mut command = std::process::Command::new("/bin/sh");
            command.env_clear().args(["-c", script]);
            let result = guardian
                .run_worker(command, 1024, std::time::Duration::from_secs(5))
                .map_err(|e| e.to_string())?;
            if result.guardian["normalDisarmVerified"] != true {
                return Err("worker guardian not retired".into());
            }
            if mode == "guardianWorkerFailure" {
                let output = result.output.map_err(|e| e.to_string())?;
                if output.status.code() != Some(7)
                    || output.stderr != b"deliberate-worker-failure\n"
                {
                    return Err("worker failure diagnostics lost".into());
                }
            } else {
                let error = result.output.err().ok_or("worker output limit accepted")?;
                if !matches!(
                    error.failure,
                    elysiumd::package_command::Failure::OutputLimit
                ) || error.stdout.len() != 1024
                {
                    return Err("bounded worker diagnostics lost".into());
                }
            }
            context.observe_stopped().map_err(|e| e.to_string())?;
            drop(result.quiescent);
        }
        _ => return Err("unknown guardian lifecycle probe".into()),
    }
    context.observe_stopped().map_err(|e| e.to_string())?;
    Ok(serde_json::json!({"mode":mode,"productCleanupBeforeReturn":true,"canExecute":false}))
}
pub fn worker(plan: &str, owner: &str, channel: &str, handles: &[String]) -> Result<Value, String> {
    let owner = owner.parse::<i32>().map_err(|_| "invalid guardian pidfd")?;
    let channel = channel
        .parse::<i32>()
        .map_err(|_| "invalid guardian channel")?;
    if owner <= 2
        || channel <= 2
        || owner == channel
        || handles.iter().any(|s| {
            s.parse::<i32>()
                .is_ok_and(|fd| fd == owner || fd == channel)
        })
    {
        return Err("guardian descriptor collision".into());
    }
    for fd in [owner, channel] {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error().to_string());
        }
    }
    let context = Context::observer(plan, handles).map_err(|e| e.to_string())?;
    elysiumd::package_workload_guardian::watch(
        unsafe { File::from_raw_fd(owner) },
        unsafe { UnixStream::from_raw_fd(channel) },
        context.into_inner(),
    )
    .map_err(|e| e.to_string())
}
