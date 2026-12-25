//! Parent-side lifecycle for the product guardian; no package execution authority.
use crate::package_workload_handoff::Context;
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    path::Path,
    process::{Child, Command, ExitStatus, Output, Stdio},
    time::{Duration, Instant},
};
const TIMEOUT: Duration = Duration::from_secs(8);

/// Keeps the original observer alive until its independent guardian is released.
/// Dropping an unfinished session stops its workload before terminating the watcher.
pub struct Guardian<'a> {
    context: &'a Context,
    child: Child,
    channel: UnixStream,
    finished: bool,
    disarmed: bool,
}
/// A stopped trusted worker, not a successful package transaction. A capture
/// error or nonzero exit remains inspectable only after kernel quiescence.
pub struct StoppedWorker {
    pub output: Result<Output, crate::package_command::CaptureError>,
    pub quiescent: crate::package_workload::Quiescent,
    pub guardian: Value,
}
impl<'a> Guardian<'a> {
    /// `executable` is the trusted product binary selected by the launcher, never
    /// a path supplied by a package, web request or inherited environment.
    pub fn start(
        context: &'a Context,
        executable: &Path,
        report: Option<&File>,
    ) -> io::Result<Self> {
        context.verify_observer()?;
        if !executable.is_absolute() {
            return Err(io::Error::other("guardian executable must be absolute"));
        }
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let owner = unsafe { File::from_raw_fd(raw as i32) };
        let (channel, child_channel) = UnixStream::pair()?;
        channel.set_read_timeout(Some(TIMEOUT))?;
        channel.set_write_timeout(Some(TIMEOUT))?;
        let mut command = Command::new(executable);
        command
            .env_clear()
            .args(["--package-guardian", &context.plan().digest()])
            .args([
                owner.as_raw_fd().to_string(),
                child_channel.as_raw_fd().to_string(),
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        command.stdout(match report {
            Some(file) => Stdio::from(file.try_clone()?),
            None => Stdio::null(),
        });
        context.forward(&mut command, false)?;
        // Command owns these descriptors as well as the sealed Context copies.
        // No integer-only pre_exec closure can outlive the actual File owners.
        unsafe {
            command.pre_exec(move || {
                for fd in [owner.as_raw_fd(), child_channel.as_raw_fd()] {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let child = command.spawn()?;
        drop(command); // Close parent's duplicate of the child's socket endpoint.
        let mut guardian = Self {
            context,
            child,
            channel,
            finished: false,
            disarmed: false,
        };
        if guardian.read_byte()? != b'R' || !guardian.is_running()? {
            return Err(io::Error::other("product guardian not ready"));
        }
        Ok(guardian)
    }
    fn read_byte(&mut self) -> io::Result<u8> {
        let mut byte = [0];
        self.channel.read_exact(&mut byte)?;
        Ok(byte[0])
    }
    /// Informational child identity. The Child stays owned and unreaped until
    /// this session observes its exit; production cleanup never signals this id.
    pub fn id(&self) -> u32 {
        self.child.id()
    }
    pub fn is_running(&mut self) -> io::Result<bool> {
        Ok(self.child.try_wait()?.is_none())
    }
    /// A refusal preserves the session and the independent watcher's protection.
    pub fn request_disarm(&mut self) -> io::Result<bool> {
        if self.disarmed {
            return Ok(true);
        }
        self.channel.write_all(b"D")?;
        match self.read_byte()? {
            b'D' => {
                self.disarmed = true;
                Ok(true)
            }
            b'F' => Ok(false),
            _ => Err(io::Error::other("invalid product guardian response")),
        }
    }
    /// Consume its command, launch one trusted worker in the original branch and retain protection
    /// through bounded capture, recursive stop and guardian retirement. The
    /// caller still holds the coordinator/preparation and validates package
    /// effects; this API grants no script sandbox, artifact trust or activation.
    pub fn run_worker(
        mut self,
        mut command: Command,
        limit: usize,
        timeout: Duration,
    ) -> io::Result<StoppedWorker> {
        if self.disarmed || !self.is_running()? || !Path::new(command.get_program()).is_absolute() {
            return Err(io::Error::other(
                "live product guardian and absolute trusted worker required",
            ));
        }
        self.context.forward(&mut command, true)?;
        // Do not propagate capture failures until all original descendants stop.
        let output = crate::package_command::capture(&mut command, limit, timeout, false);
        drop(command); // No admitted command can be reused after the returned proof.
        let quiescent = self.context.stop_owned()?;
        self.context.observe_stopped()?;
        let guardian = self.finish()?;
        Ok(StoppedWorker {
            output,
            quiescent,
            guardian,
        })
    }
    /// Normal release requires both local kernel proof and guardian confirmation.
    pub fn finish(mut self) -> io::Result<Value> {
        self.context.observe_stopped()?;
        if !self.request_disarm()? {
            return Err(io::Error::other("product guardian refused normal disarm"));
        }
        let status = wait_exit(&mut self.child)?;
        if !status.success() {
            return Err(io::Error::other(format!(
                "product guardian exited {status}"
            )));
        }
        self.finished = true;
        Ok(
            json!({"scope":"persistedProductGuardian", "normalDisarmVerified":true, "canExecute":false}),
        )
    }
}
impl Drop for Guardian<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        // Never retire the watcher before the original pinned workload is empty.
        // If proof fails, leave the independent watcher alive for owner death;
        // dropping Child does not kill it. Journal state is never marked success.
        if let Ok(proof) = self.context.stop_owned() {
            if self.context.observe_stopped().is_ok() {
                let _ = self.child.kill();
                let _ = wait_exit(&mut self.child);
            }
            drop(proof);
        }
    }
}

fn wait_exit(child: &mut Child) -> io::Result<ExitStatus> {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other("product guardian exit timeout"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
