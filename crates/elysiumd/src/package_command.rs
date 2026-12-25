//! Bounded Linux command output, not an execution authorization or sandbox.
//! Callers still own authorization, immutable inputs and descendant/cgroup cleanup.
use std::{
    fmt, io,
    io::Read,
    os::fd::AsRawFd,
    process::{Child, Command, ExitStatus, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

#[derive(Debug)]
pub enum Failure {
    InvalidLimits,
    Io(io::Error),
    Timeout,
    OutputLimit,
}

#[derive(Debug)]
pub struct CaptureError {
    pub failure: Failure,
    /// Partial bytes remain bounded and are diagnostic evidence, not success.
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}
impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "bounded command failed: {:?}", self.failure)
    }
}
impl std::error::Error for CaptureError {}

#[path = "package_command_trace.rs"]
mod trace;
pub use trace::{TraceRefusal, TraceRefusalKind};
#[path = "package_command_sigsys.rs"]
mod sigsys;
pub use sigsys::SigsysTermination;

#[path = "package_command_guard.rs"]
mod guard;
pub use guard::{ExecStop, capture_guarded, capture_guarded_observed};

struct Running {
    child: Child,
    reaped: bool,
}
impl Drop for Running {
    fn drop(&mut self) {
        // Only the child owned by this invocation. The sandbox supervisor must
        // separately terminate escaped or pipe-holding descendants via cgroup.
        if !self.reaped {
            let _ = self.child.kill();
            // A traced child can report a stop even without WUNTRACED.
            // Never treat that as reaping, or signal an already reaped PID.
            loop {
                let mut status = 0;
                let result = unsafe { libc::waitpid(self.child.id() as i32, &mut status, 0) };
                if result < 0 {
                    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                    break;
                }
                if libc::WIFSTOPPED(status) && status >> 16 == libc::PTRACE_EVENT_EXIT {
                    // TRACEEXIT stops even a killed leader before final reaping.
                    // At this stop exit is irreversible; continuing it cannot
                    // re-enter user code. Other stops are never resumed here.
                    unsafe {
                        libc::ptrace(
                            libc::PTRACE_CONT as _,
                            self.child.id() as i32,
                            std::ptr::null_mut::<libc::c_void>(),
                            std::ptr::null_mut::<libc::c_void>(),
                        );
                    }
                }
            }
        }
    }
}

fn nonblocking(stream: &impl AsRawFd) -> Result<(), Failure> {
    let fd = stream.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(Failure::Io(io::Error::last_os_error()));
    }
    Ok(())
}

fn drain(stream: &mut impl Read, bytes: &mut Vec<u8>, limit: usize) -> Result<bool, Failure> {
    let mut buffer = [0; 8192];
    // Bound work per stream so continuous stdout cannot starve stderr/deadline.
    for _ in 0..8 {
        let remaining = limit - bytes.len();
        let count = buffer.len().min(remaining + 1);
        match stream.read(&mut buffer[..count]) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                bytes.extend_from_slice(&buffer[..n.min(remaining)]);
                if n > remaining {
                    return Err(Failure::OutputLimit);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Failure::Io(e)),
        }
    }
    Ok(false)
}

/// Capture each stream up to `limit` bytes, including output after child exit.
/// No reader threads or blocking joins; inherited pipes also obey the deadline.
/// Overrides stdin/stdout/stderr; leaves command, environment and sandbox intact.
pub fn capture(
    command: &mut Command,
    limit: usize,
    timeout: Duration,
    discard_stdout: bool,
) -> Result<Output, CaptureError> {
    capture_observed(command, limit, timeout, discard_stdout, |_| Ok(()))
}

/// World geographic databases have a separately validated 24 MiB body budget.
/// curl also captures at most 16 KiB of HTTP headers and the separator.
/// Keep ordinary commands on the existing 16 MiB ceiling.
pub(crate) fn capture_world_download(
    command: &mut Command,
    limit: usize,
    timeout: Duration,
) -> Result<Output, CaptureError> {
    capture_polled_with_limit(
        24 * 1024 * 1024 + 16 * 1024 + 4,
        command,
        limit,
        timeout,
        false,
        |_| Ok(()),
        |child, reaped, _| {
            let status = child.try_wait()?;
            *reaped |= status.is_some();
            Ok(status)
        },
        None,
    )
}

/// Trusted, nonblocking observer only. `running` refers to the direct child;
/// it is not proof of descendant liveness or quiescence. Observer errors use
/// the same direct-child cleanup and bounded diagnostic path as I/O failures.
pub fn capture_observed(
    command: &mut Command,
    limit: usize,
    timeout: Duration,
    discard_stdout: bool,
    observe: impl FnMut(bool) -> io::Result<()>,
) -> Result<Output, CaptureError> {
    capture_polled(
        command,
        limit,
        timeout,
        discard_stdout,
        observe,
        |child, reaped, _| {
            let status = child.try_wait()?;
            *reaped |= status.is_some();
            Ok(status)
        },
        None,
    )
}

#[derive(Clone, Copy)]
pub(crate) enum Stream {
    Stdout,
    Stderr,
}
type Forward<'a> = dyn FnMut(Stream, &[u8]) -> io::Result<usize> + 'a;

/// Trusted nonblocking sink only; return the number of bytes actually sent.
/// Capture retains its original per-stream limit and whole-operation deadline,
/// including queued forwarding. Returned bytes are only the unforwarded tail,
/// so a caller can report failure without printing already-forwarded data twice.
pub(crate) fn capture_forwarded(
    command: &mut Command,
    limit: usize,
    timeout: Duration,
    mut forward: impl FnMut(Stream, &[u8]) -> io::Result<usize>,
) -> Result<Output, CaptureError> {
    capture_polled(
        command,
        limit,
        timeout,
        false,
        |_| Ok(()),
        |child, reaped, _| {
            let status = child.try_wait()?;
            *reaped |= status.is_some();
            Ok(status)
        },
        Some(&mut forward),
    )
}

fn forward_ready(
    sink: &mut Forward<'_>,
    stream: Stream,
    bytes: &[u8],
    sent: &mut usize,
) -> Result<(), Failure> {
    let pending = &bytes[*sent..];
    if !pending.is_empty() {
        let count = sink(stream, pending).map_err(Failure::Io)?;
        if count > pending.len() {
            return Err(Failure::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "forwarded byte count exceeds pending output",
            )));
        }
        *sent += count;
    }
    Ok(())
}
fn capture_polled(
    command: &mut Command,
    limit: usize,
    timeout: Duration,
    discard_stdout: bool,
    observe: impl FnMut(bool) -> io::Result<()>,
    poll: impl FnMut(&mut Child, &mut bool, Instant) -> io::Result<Option<ExitStatus>>,
    forward: Option<&mut Forward<'_>>,
) -> Result<Output, CaptureError> {
    capture_polled_with_limit(
        16 * 1024 * 1024,
        command,
        limit,
        timeout,
        discard_stdout,
        observe,
        poll,
        forward,
    )
}

fn capture_polled_with_limit(
    maximum: usize,
    command: &mut Command,
    limit: usize,
    timeout: Duration,
    discard_stdout: bool,
    mut observe: impl FnMut(bool) -> io::Result<()>,
    mut poll: impl FnMut(&mut Child, &mut bool, Instant) -> io::Result<Option<ExitStatus>>,
    mut forward: Option<&mut Forward<'_>>,
) -> Result<Output, CaptureError> {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out_sent = 0;
    let mut err_sent = 0;
    let result = (|| {
        if limit == 0 || limit > maximum || timeout.is_zero() || timeout > Duration::from_secs(300)
        {
            return Err(Failure::InvalidLimits);
        }
        let deadline = Instant::now() + timeout;
        let mut child = Running {
            child: command
                .stdin(Stdio::null())
                .stdout(if discard_stdout {
                    Stdio::null()
                } else {
                    Stdio::piped()
                })
                .stderr(Stdio::piped())
                .spawn()
                .map_err(Failure::Io)?,
            reaped: false,
        };
        let mut out = child.child.stdout.take();
        let mut err = child.child.stderr.take().expect("configured stderr pipe");
        if let Some(out) = &out {
            nonblocking(out)?;
        }
        nonblocking(&err)?;
        let mut out_done = discard_stdout;
        let mut err_done = false;
        let mut status = None;
        loop {
            if Instant::now() >= deadline {
                return Err(Failure::Timeout);
            }
            if !out_done {
                out_done = drain(out.as_mut().expect("stdout pipe"), &mut stdout, limit)?;
            }
            if !err_done {
                err_done = drain(&mut err, &mut stderr, limit)?;
            }
            if let Some(sink) = forward.as_deref_mut() {
                forward_ready(sink, Stream::Stdout, &stdout, &mut out_sent)?;
                forward_ready(sink, Stream::Stderr, &stderr, &mut err_sent)?;
            }
            if status.is_none() {
                status = poll(&mut child.child, &mut child.reaped, deadline).map_err(|e| {
                    if e.kind() == io::ErrorKind::TimedOut {
                        Failure::Timeout
                    } else {
                        Failure::Io(e)
                    }
                })?;
            }
            observe(!child.reaped).map_err(Failure::Io)?;
            // Observers are trusted and bounded, but a late return cannot turn
            // an expired capture into success, including after final pipe EOF.
            if Instant::now() >= deadline {
                return Err(Failure::Timeout);
            }
            if out_done
                && err_done
                && (forward.is_none() || (out_sent == stdout.len() && err_sent == stderr.len()))
                && let Some(status) = status
            {
                return Ok(status);
            }
            thread::sleep(Duration::from_millis(2));
        }
    })();
    if forward.is_some() {
        stdout.drain(..out_sent);
        stderr.drain(..err_sent);
    }
    match result {
        Ok(status) => Ok(Output {
            status,
            stdout,
            stderr,
        }),
        Err(failure) => Err(CaptureError {
            failure,
            stdout,
            stderr,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn forwarded_streams_are_visible_before_exit_with_partial_writes_and_no_duplicates() {
        use std::{
            fs,
            sync::atomic::{AtomicUsize, Ordering},
        };
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "elysium-forward-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_file(self.0.join("ack"));
                let _ = fs::remove_dir(&self.0);
            }
        }
        let cleanup = Cleanup(root);
        let ack = cleanup.0.join("ack");
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                "printf abc; printf DEF >&2; while [ ! -f \"$1\" ]; do :; done; exit 7",
                "forward-test",
            ])
            .arg(&ack);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let result = capture_forwarded(&mut command, 3, Duration::from_secs(2), |stream, bytes| {
            match stream {
                Stream::Stdout => out.push(bytes[0]),
                Stream::Stderr => err.push(bytes[0]),
            }
            if out == b"abc" && err == b"DEF" {
                fs::write(&ack, b"forwarded")?;
            }
            Ok(1)
        })
        .unwrap();
        assert_eq!(result.status.code(), Some(7));
        assert_eq!(out, b"abc");
        assert_eq!(err, b"DEF");
        assert!(result.stdout.is_empty() && result.stderr.is_empty());
    }
    #[test]
    fn forwarded_backpressure_obeys_deadline_and_returns_only_unsent_tail() {
        let mut sent = Vec::new();
        let result = capture_forwarded(
            Command::new("/bin/sh").args(["-c", "printf 1234; while :; do :; done"]),
            4,
            Duration::from_millis(100),
            |stream, bytes| {
                assert!(matches!(stream, Stream::Stdout));
                if sent.is_empty() {
                    sent.extend_from_slice(&bytes[..2]);
                    Ok(2)
                } else {
                    Ok(0)
                }
            },
        )
        .unwrap_err();
        assert!(matches!(result.failure, Failure::Timeout));
        assert_eq!(sent, b"12");
        assert_eq!(result.stdout, b"34");
        assert!(result.stderr.is_empty());
    }
    #[test]
    fn forwarded_output_still_enforces_original_stream_limit() {
        let mut sent = Vec::new();
        let result = capture_forwarded(
            Command::new("/bin/sh").args(["-c", "printf 12345"]),
            4,
            Duration::from_secs(1),
            |_, bytes| {
                sent.extend_from_slice(bytes);
                Ok(bytes.len())
            },
        )
        .unwrap_err();
        assert!(matches!(result.failure, Failure::OutputLimit));
        sent.extend_from_slice(&result.stdout);
        assert_eq!(sent, b"1234");
        assert!(result.stderr.is_empty());
    }
    fn shell(script: &str, limit: usize, timeout: Duration) -> Result<Output, CaptureError> {
        capture(
            Command::new("/bin/sh").args(["-c", script]),
            limit,
            timeout,
            false,
        )
    }
    #[test]
    fn exact_limit_and_nonzero_exit_are_preserved() {
        let result = shell(
            "printf 1234; printf abcd >&2; exit 7",
            4,
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(result.stdout, b"1234");
        assert_eq!(result.stderr, b"abcd");
        assert_eq!(result.status.code(), Some(7));
    }
    #[test]
    fn either_stream_overflow_is_rejected_with_bounded_evidence() {
        for script in [
            "while :; do printf 12345678; done",
            "while :; do printf 12345678 >&2; done",
        ] {
            let error = shell(script, 32, Duration::from_secs(2)).unwrap_err();
            assert!(matches!(error.failure, Failure::OutputLimit));
            assert!(error.stdout.len() <= 32 && error.stderr.len() <= 32);
            assert_eq!(error.stdout.len().max(error.stderr.len()), 32);
        }
    }
    #[test]
    fn silent_child_is_killed_at_deadline() {
        let start = Instant::now();
        let error = shell("exec sleep 30", 32, Duration::from_millis(60)).unwrap_err();
        assert!(matches!(error.failure, Failure::Timeout));
        assert!(start.elapsed() < Duration::from_secs(3));
    }
    #[test]
    fn inherited_pipe_cannot_block_after_leader_exit() {
        // Short-lived descendant holds stdout after the shell exits. No blocked
        // reader survives capture; the test descendant expires by itself.
        let start = Instant::now();
        let error = shell("sleep 1 & exit 0", 32, Duration::from_millis(60)).unwrap_err();
        assert!(matches!(error.failure, Failure::Timeout));
        assert!(start.elapsed() < Duration::from_millis(900));
    }
    #[test]
    fn discarded_stdout_does_not_discard_stderr_limit() {
        let output = capture(
            Command::new("/bin/sh").args(["-c", "printf 12345678; printf ok >&2"]),
            2,
            Duration::from_secs(2),
            true,
        )
        .unwrap();
        assert!(output.stdout.is_empty());
        assert_eq!(output.stderr, b"ok");
        let error = capture(
            Command::new("/bin/sh").args(["-c", "printf 123 >&2"]),
            2,
            Duration::from_secs(2),
            true,
        )
        .unwrap_err();
        assert!(matches!(error.failure, Failure::OutputLimit));
    }
    #[test]
    fn invalid_limits_do_not_spawn() {
        let error = capture(
            &mut Command::new("/definitely-not-a-program"),
            0,
            Duration::from_secs(1),
            false,
        )
        .unwrap_err();
        assert!(matches!(error.failure, Failure::InvalidLimits));
        let error = capture(
            &mut Command::new("/definitely-not-a-program"),
            16 * 1024 * 1024 + 1,
            Duration::from_secs(1),
            false,
        )
        .unwrap_err();
        assert!(matches!(error.failure, Failure::InvalidLimits));
    }
    #[test]
    fn geographic_download_accepts_body_and_headers_but_rejects_larger_capture() {
        let maximum = 24 * 1024 * 1024 + 16 * 1024 + 4;
        let output = capture_world_download(
            Command::new("/bin/sh").args(["-c", "printf ok"]),
            maximum,
            Duration::from_secs(2),
        )
        .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"ok");
        let error = capture_world_download(
            &mut Command::new("/definitely-not-a-program"),
            maximum + 1,
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(matches!(error.failure, Failure::InvalidLimits));
        let error = capture(
            &mut Command::new("/definitely-not-a-program"),
            maximum,
            Duration::from_secs(1),
            false,
        )
        .unwrap_err();
        assert!(matches!(error.failure, Failure::InvalidLimits));
    }
    #[test]
    fn observer_failure_reaps_direct_child() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "elysium-observer-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut pid = None;
        let result = capture_observed(
            Command::new("/bin/sh")
                .args(["-c", "echo $$ > \"$1\"; exec sleep 30", "observer"])
                .arg(&path),
            32,
            Duration::from_secs(2),
            false,
            |running| {
                assert!(running);
                if let Ok(text) = std::fs::read_to_string(&path)
                    && let Ok(value) = text.trim().parse::<i32>()
                {
                    pid = Some(value);
                    return Err(io::Error::other("observer rejected"));
                }
                Ok(())
            },
        )
        .unwrap_err();
        assert!(matches!(result.failure, Failure::Io(_)));
        let pid = pid.expect("child wrote its identity");
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn late_observer_cannot_accept_completed_command_after_deadline() {
        let mut called = false;
        let result = capture_observed(
            &mut Command::new("/bin/true"),
            32,
            Duration::from_millis(80),
            false,
            |running| {
                if !running {
                    called = true;
                    thread::sleep(Duration::from_millis(120));
                }
                Ok(())
            },
        )
        .unwrap_err();
        assert!(called);
        assert!(matches!(result.failure, Failure::Timeout));
    }
}
