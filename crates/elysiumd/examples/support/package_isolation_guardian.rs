//! Independent live guardian for the disposable supervisor; no persistent adoption.
//! pidfd avoids PID reuse; a pinned cgroup prevents directory-identity reuse.
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
fn wait_byte(stream: &mut UnixStream, timeout: Duration) -> Result<u8, String> {
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    let mut byte = [0];
    stream.read_exact(&mut byte).map_err(|e| e.to_string())?;
    Ok(byte[0])
}
pub struct Guardian {
    child: Child,
    channel: UnixStream,
    finished: bool,
}
impl Guardian {
    pub fn start(
        group: &super::resources::SupervisorGroup,
        controllers: &super::resources::Controllers,
        report: Option<&File>,
    ) -> Result<Self, String> {
        if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu") {
            return Err("guardian requires disposable guest".into());
        }
        let pin = group.pin()?;
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) };
        if raw < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let owner = unsafe { File::from_raw_fd(raw as i32) };
        let (channel, child_channel) = UnixStream::pair().map_err(|e| e.to_string())?;
        let fds = [
            owner.as_raw_fd(),
            pin.as_raw_fd(),
            child_channel.as_raw_fd(),
        ];
        let mut command = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
        command
            .env_clear()
            .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
            .arg("--supervisor-guardian")
            .args(fds.map(|fd| fd.to_string()))
            .arg(controllers.original())
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        if let Some(report) = report {
            command.stdout(report.try_clone().map_err(|e| e.to_string())?);
        } else {
            command.stdout(Stdio::null());
        }
        unsafe {
            command.pre_exec(move || {
                for fd in fds {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        Self::launch(&mut command, channel)
    }
    pub(super) fn launch(command: &mut Command, channel: UnixStream) -> Result<Self, String> {
        let child = command.spawn().map_err(|e| e.to_string())?;
        let mut guardian = Self {
            child,
            channel,
            finished: false,
        };
        if wait_byte(&mut guardian.channel, Duration::from_secs(8))? != b'R' {
            return Err("guardian not ready".into());
        }
        Ok(guardian)
    }
    pub fn finish(mut self) -> Result<Value, String> {
        self.channel.write_all(b"D").map_err(|e| e.to_string())?;
        if wait_byte(&mut self.channel, Duration::from_secs(8))? != b'D' {
            return Err("guardian refused normal disarm".into());
        }
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            if let Some(status) = self.child.try_wait().map_err(|e| e.to_string())? {
                if !status.success() {
                    return Err(format!("guardian exited {status}"));
                }
                self.finished = true;
                return Ok(
                    json!({"scope":"disposableLiveSupervisorGuardianOnly","normalDisarmVerified":true,"canExecute":false}),
                );
            }
            if Instant::now() >= deadline {
                return Err("guardian disarm timeout".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
impl Drop for Guardian {
    fn drop(&mut self) {
        if !self.finished {
            // A live supervisor retains its own cleanup path. Do not leave a
            // stalled watcher after setup/disarm errors. SIGKILL owner bypasses
            // this destructor, so the independent guardian remains alive.
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
pub fn worker(owner: &str, pin: &str, channel: &str, before: &str) -> Result<Value, String> {
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu") {
        return Err("guardian requires disposable guest".into());
    }
    let raw: [i32; 3] = [owner, pin, channel].map(|s| s.parse::<i32>().unwrap_or(-1));
    if raw.iter().any(|fd| *fd <= 2) || raw[0] == raw[1] || raw[0] == raw[2] || raw[1] == raw[2] {
        return Err("invalid guardian handles".into());
    }
    for fd in raw {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
    }
    if std::fs::read_link(format!("/proc/self/fd/{}", raw[0]))
        .map_err(|e| e.to_string())?
        .as_os_str()
        != "anon_inode:[pidfd]"
    {
        return Err("guardian owner handle not pidfd".into());
    }
    let owner = unsafe { File::from_raw_fd(raw[0]) };
    let pin = unsafe { File::from_raw_fd(raw[1]) };
    let channel = unsafe { UnixStream::from_raw_fd(raw[2]) };
    if std::fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| e.to_string())?
        .contains("/elysium-package-probe-supervised")
    {
        return Err("guardian entered workload group".into());
    }
    watch(owner, channel, || {
        super::resources::recover_supervisor(&pin, before)
    })
}
pub(super) fn watch(
    owner: File,
    mut channel: UnixStream,
    cleanup: impl FnOnce() -> Result<Value, String>,
) -> Result<Value, String> {
    if std::fs::read_link(format!("/proc/self/fd/{}", owner.as_raw_fd()))
        .map_err(|e| e.to_string())?
        .as_os_str()
        != "anon_inode:[pidfd]"
    {
        return Err("guardian owner handle not pidfd".into());
    }
    channel.write_all(b"R").map_err(|e| e.to_string())?;
    let mut polling = [
        libc::pollfd {
            fd: owner.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: channel.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    loop {
        let result = unsafe { libc::poll(polling.as_mut_ptr(), 2, -1) };
        if result < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.to_string());
        }
        if polling[0].revents & libc::POLLIN != 0 {
            let cleanup = cleanup()?;
            return Ok(
                json!({"ownerDeathConfirmedByPidfd":true,"cleanup":cleanup,"canExecute":false}),
            );
        }
        if polling[0].revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
            return Err("invalid guardian pidfd poll".into());
        }
        if polling[1].revents != 0 {
            let byte = wait_byte(&mut channel, Duration::from_secs(1));
            if byte == Ok(b'D') {
                channel.write_all(b"D").map_err(|e| e.to_string())?;
                return Ok(json!({"normalDisarm":true,"canExecute":false}));
            }
            // Unexpected closure never grants permission to forget workloads.
            // Recheck pidfd on the next poll; owner may still be exiting.
            polling[1].fd = -1;
        }
    }
}
