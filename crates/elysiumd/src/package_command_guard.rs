//! Trusted synchronous exec-stop supervision sharing the bounded capture loop.
//! This is not a package policy, sandbox or execution authorization.
use super::trace::{MAX_EVENTS, MAX_TASKS};
use super::{
    CaptureError, Failure, SigsysTermination, TraceRefusal, TraceRefusalKind, capture_polled,
};
use std::{
    collections::BTreeMap,
    fs::File,
    io,
    os::unix::process::{CommandExt, ExitStatusExt},
    process::{Child, Command, ExitStatus, Output},
    time::{Duration, Instant},
};

const OPTIONS: i32 = libc::PTRACE_O_TRACEFORK
    | libc::PTRACE_O_TRACEVFORK
    | libc::PTRACE_O_TRACECLONE
    | libc::PTRACE_O_TRACEEXEC
    | libc::PTRACE_O_TRACEEXIT
    | libc::PTRACE_O_EXITKILL;

/// Exists only during a kernel exec stop, before the new program's user code.
/// No public constructor/clone; observations never grant execution authority.
pub struct ExecStop {
    pid: u32,
    parent: Option<u32>,
    executable: File,
}
impl ExecStop {
    pub fn pid(&self) -> u32 {
        self.pid
    }
    /// Kernel fork-event lineage, not a claim read from package environment.
    pub fn parent(&self) -> Option<u32> {
        self.parent
    }
    pub fn executable(&self) -> &File {
        &self.executable
    }
}
fn invalid() -> io::Error {
    io::Error::other("synchronous exec supervision refused")
}
fn trace(request: i32, pid: u32, data: usize) -> io::Result<()> {
    if unsafe {
        libc::ptrace(
            request as _,
            pid as i32,
            std::ptr::null_mut::<libc::c_void>(),
            data as *mut libc::c_void,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
fn event_value(pid: u32) -> io::Result<libc::c_ulong> {
    let mut value: libc::c_ulong = 0;
    if unsafe {
        libc::ptrace(
            libc::PTRACE_GETEVENTMSG as _,
            pid as i32,
            std::ptr::null_mut::<libc::c_void>(),
            &mut value as *mut _,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(value)
}
fn message(pid: u32) -> io::Result<u32> {
    u32::try_from(event_value(pid)?)
        .ok()
        .filter(|p| *p > 0 && *p <= i32::MAX as u32)
        .ok_or_else(invalid)
}
#[cfg(target_arch = "x86_64")]
fn terminal_syscall(pid: u32) -> io::Result<u64> {
    let mut registers = std::mem::MaybeUninit::<libc::user_regs_struct>::uninit();
    if unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGS as _,
            pid as i32,
            std::ptr::null_mut::<libc::c_void>(),
            registers.as_mut_ptr(),
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { registers.assume_init() }.orig_rax)
}
struct Task {
    parent: Option<u32>,
    initial: bool,
}
struct Trace<F> {
    root: Option<u32>,
    status: Option<ExitStatus>,
    tasks: BTreeMap<u32, Task>,
    events: usize,
    check: F,
}
impl<F: FnMut(&ExecStop) -> io::Result<()>> Trace<F> {
    fn refusal(&self, kind: TraceRefusalKind, pid: u32, status: i32) -> io::Error {
        TraceRefusal::from_observation(kind, pid, status, self.events, self.tasks.len())
            .map_or_else(invalid, io::Error::other)
    }
    fn poll(
        &mut self,
        child: &mut Child,
        reaped: &mut bool,
        deadline: Instant,
    ) -> io::Result<Option<ExitStatus>> {
        if self.root.is_none() {
            self.root = Some(child.id());
            self.tasks.insert(
                child.id(),
                Task {
                    parent: None,
                    initial: true,
                },
            );
        }
        // Fixed work per poll preserves stream and deadline fairness. Wait only
        // on this trace's known tasks, never consume unrelated child statuses.
        for pid in self.tasks.keys().copied().collect::<Vec<_>>() {
            let mut status = 0;
            let result =
                unsafe { libc::waitpid(pid as i32, &mut status, libc::__WALL | libc::WNOHANG) };
            if result < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(io::Error::last_os_error());
            }
            if result == 0 {
                continue;
            }
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                self.tasks.remove(&pid);
                if Some(pid) == self.root {
                    *reaped = true;
                    self.status = Some(ExitStatus::from_raw(status));
                }
                continue;
            }
            self.events += 1;
            if self.events > MAX_EVENTS {
                return Err(self.refusal(TraceRefusalKind::EventLimit, pid, status));
            }
            if !libc::WIFSTOPPED(status) {
                return Err(self.refusal(TraceRefusalKind::WaitStatus, pid, status));
            }
            let event = status >> 16;
            let signal = libc::WSTOPSIG(status);
            let task = self.tasks.get_mut(&pid).ok_or_else(invalid)?;
            let initial = std::mem::replace(&mut task.initial, false);
            let parent = task.parent;
            let mut deliver = signal;
            if initial {
                if event != 0
                    || signal
                        != if parent.is_none() {
                            libc::SIGTRAP
                        } else {
                            libc::SIGSTOP
                        }
                {
                    return Err(self.refusal(TraceRefusalKind::InitialStop, pid, status));
                }
                trace(libc::PTRACE_SETOPTIONS as libc::c_int, pid, OPTIONS as usize)?;
                if parent.is_none() {
                    self.check_exec(pid, parent)?;
                }
                deliver = 0;
            } else {
                match event {
                    libc::PTRACE_EVENT_EXIT => {
                        if signal != libc::SIGTRAP {
                            return Err(self.refusal(TraceRefusalKind::ExitSignal, pid, status));
                        }
                        let status = event_value(pid)? as i32;
                        if libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSYS {
                            #[cfg(target_arch = "x86_64")]
                            {
                                let syscall = terminal_syscall(pid)?;
                                let termination = SigsysTermination::from_observation(
                                    pid,
                                    status,
                                    syscall,
                                    self.events,
                                    self.tasks.len(),
                                )?;
                                // This is irreversible exit, never exec admission.
                                trace(libc::PTRACE_CONT as libc::c_int, pid, 0)?;
                                return Err(io::Error::other(termination));
                            }
                            #[cfg(not(target_arch = "x86_64"))]
                            return Err(invalid());
                        }
                        deliver = 0;
                    }
                    libc::PTRACE_EVENT_FORK
                    | libc::PTRACE_EVENT_VFORK
                    | libc::PTRACE_EVENT_CLONE => {
                        if signal != libc::SIGTRAP {
                            return Err(self.refusal(TraceRefusalKind::BirthSignal, pid, status));
                        }
                        if self.tasks.len() >= MAX_TASKS {
                            return Err(self.refusal(TraceRefusalKind::TaskLimit, pid, status));
                        }
                        let new = message(pid)?;
                        if self.tasks.contains_key(&new) {
                            return Err(self.refusal(
                                TraceRefusalKind::DuplicateBirth,
                                pid,
                                status,
                            ));
                        }
                        self.tasks.insert(
                            new,
                            Task {
                                parent: Some(pid),
                                initial: true,
                            },
                        );
                        deliver = 0;
                    }
                    libc::PTRACE_EVENT_EXEC => {
                        // Nonleader exec changes TID and task lineage. Refuse
                        // unsupported transitions instead of silently losing it.
                        if signal != libc::SIGTRAP {
                            return Err(self.refusal(TraceRefusalKind::ExecSignal, pid, status));
                        }
                        if message(pid)? != pid {
                            return Err(self.refusal(TraceRefusalKind::NonleaderExec, pid, status));
                        }
                        self.check_exec(pid, parent)?;
                        deliver = 0;
                    }
                    0 => {
                        // Group stops require a separate job-control design.
                        // Signal-delivery stops (including SIGTRAP) are forwarded.
                        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::uninit();
                        if unsafe {
                            libc::ptrace(
                                libc::PTRACE_GETSIGINFO as _,
                                pid as i32,
                                std::ptr::null_mut::<libc::c_void>(),
                                info.as_mut_ptr(),
                            )
                        } < 0
                        {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    _ => return Err(self.refusal(TraceRefusalKind::UnknownEvent, pid, status)),
                }
            }
            // A slow trusted check must not resume an image after its deadline.
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "exec check exceeded capture deadline",
                ));
            }
            trace(libc::PTRACE_CONT as libc::c_int, pid, deliver as usize)?;
        }
        Ok(if self.tasks.is_empty() {
            self.status
        } else {
            None
        })
    }
    fn check_exec(&mut self, pid: u32, parent: Option<u32>) -> io::Result<()> {
        let executable = File::open(format!("/proc/{pid}/exe"))?;
        (self.check)(&ExecStop {
            pid,
            parent,
            executable,
        })
    }
}

/// Trusted callback runs at each successful exec stop, including the initial
/// program, before new userspace runs. Err/panic/timeout never detach a task.
/// Uses a scoped tracer thread so kernel EXITKILL covers pending/unseen births
/// on every return/panic path; existing output and wall-clock limits are shared.
/// The callback must be bounded, inspect trusted expectations, and never resume
/// or manipulate tasks itself. Caller still owns sandbox/cgroup cleanup.
pub fn capture_guarded<F>(
    command: Command,
    limit: usize,
    timeout: Duration,
    discard_stdout: bool,
    check: F,
) -> Result<Output, CaptureError>
where
    F: FnMut(&ExecStop) -> io::Result<()> + Send,
{
    capture_guarded_observed(command, limit, timeout, discard_stdout, |_| Ok(()), check)
}

/// Guarded capture with a trusted observer kept on the calling thread. The
/// observer need not be Send: worker mount tokens and thread-affine state stay
/// with their original owner. `running` describes only the direct child, even
/// while live descendants prevent capture from completing. Both callbacks must
/// be bounded; an observer panic unwinds the caller after trace cleanup, while
/// a guard panic is a capture error. No callback may wait for the other one.
pub fn capture_guarded_observed<F>(
    command: Command,
    limit: usize,
    timeout: Duration,
    discard_stdout: bool,
    mut observe: impl FnMut(bool) -> io::Result<()>,
    check: F,
) -> Result<Output, CaptureError>
where
    F: FnMut(&ExecStop) -> io::Result<()> + Send,
{
    std::thread::scope(|scope| {
        // Zero-capacity rendezvous: no queued observations, detached worker or
        // shared mutable observer. On caller unwind both endpoints drop before
        // scope joins, unblocking the tracer into its ordinary error cleanup.
        let (requests, receive) = std::sync::mpsc::sync_channel(0);
        let (responses, answers) = std::sync::mpsc::sync_channel(0);
        let worker = std::thread::Builder::new()
            .name("elysium-exec-guard".into())
            .spawn_scoped(scope, move || {
                let mut command = command;
                unsafe {
                    command.pre_exec(|| {
                        // Async-signal-safe child setup only. No stop before exec: the
                        // exec-error pipe must close before Command::spawn can return.
                        trace(libc::PTRACE_TRACEME as libc::c_int, 0, 0)
                    });
                }
                let mut tracing = Trace {
                    root: None,
                    status: None,
                    tasks: BTreeMap::new(),
                    events: 0,
                    check,
                };
                // Running reaps its owned leader. Thread exit then lets the kernel
                // kill all remaining tracees, including pending/unseen fork births;
                // no raw PID signals after leader reaping, and never PTRACE_DETACH.
                capture_polled(
                    &mut command,
                    limit,
                    timeout,
                    discard_stdout,
                    |running| {
                        requests.send(running).map_err(|_| io::Error::other("synchronous exec supervision refused: observer request channel closed"))?;
                        answers.recv().map_err(|_| io::Error::other("synchronous exec supervision refused: observer response channel closed"))?
                    },
                    |child, reaped, deadline| tracing.poll(child, reaped, deadline),
                    None,
                )
            })
            .map_err(|error| CaptureError {
                failure: Failure::Io(error),
                stdout: vec![],
                stderr: vec![],
            })?;
        while let Ok(running) = receive.recv() {
            if responses.send(observe(running)).is_err() {
                break;
            }
        }
        worker.join().unwrap_or_else(|_| {
            Err(CaptureError {
                failure: Failure::Io(io::Error::other(
                    "synchronous exec supervision refused: trusted guard thread panicked",
                )),
                stdout: vec![],
                stderr: vec![],
            })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::{fd::AsRawFd, unix::fs::MetadataExt},
        sync::atomic::{AtomicU64, Ordering},
        thread,
        time::Instant,
    };
    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "elysium-exec-guard-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fn stopped(pid: u32) -> bool {
        fs::read_to_string(format!("/proc/{pid}/status"))
            .unwrap()
            .lines()
            .any(|line| line.starts_with("State:") && line.contains('t'))
    }
    fn ended(pid: u32) -> bool {
        fs::read_to_string(format!("/proc/{pid}/status")).map_or(true, |s| {
            s.lines()
                .any(|l| l.starts_with("State:") && l.contains('Z'))
        })
    }
    #[test]
    fn rejection_at_initial_exec_prevents_userspace_side_effect_and_reaps_leader() {
        let f = Fixture::new();
        let marker = f.0.join("marker");
        let mut pid = None;
        let result = capture_guarded(
            {
                let mut c = Command::new("/bin/sh");
                c.args(["-c", "printf bad > \"$1\"", "guard"]).arg(&marker);
                c
            },
            1024,
            Duration::from_secs(3),
            false,
            |event| {
                assert!(stopped(event.pid()));
                assert!(event.parent().is_none());
                assert!(event.executable().metadata()?.is_file());
                assert!(!marker.exists());
                pid = Some(event.pid());
                Err(invalid())
            },
        )
        .unwrap_err();
        assert!(matches!(result.failure, Failure::Io(_)));
        assert!(!marker.exists());
        assert!(result.stdout.is_empty() && result.stderr.is_empty());
        assert!(!Path::new(&format!("/proc/{}", pid.unwrap())).exists());
    }
    use std::path::Path;
    #[test]
    fn approved_execs_preserve_lineage_output_and_exit_code() {
        let mut events = Vec::new();
        let mut c = Command::new("/bin/sh");
        c.args(["-c", "/bin/sh -c 'printf child; printf error >&2'; exit 7"]);
        let output = capture_guarded(c, 1024, Duration::from_secs(3), false, |event| {
            assert!(stopped(event.pid()));
            events.push((event.pid(), event.parent()));
            Ok(())
        })
        .unwrap();
        assert_eq!(output.status.code(), Some(7));
        assert_eq!(output.stdout, b"child");
        assert_eq!(output.stderr, b"error");
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].1, Some(events[0].0));
        assert_ne!(events[0].0, events[1].0);
    }
    #[test]
    fn descendant_exec_refusal_never_detaches_into_script_code() {
        let f = Fixture::new();
        let marker = f.0.join("marker");
        let mut children = Vec::new();
        let mut c = Command::new("/bin/sh");
        c.args([
            "-c",
            "/bin/sh -c 'printf bad > \"$1\"' guard \"$1\" & wait",
            "guard",
        ])
        .arg(&marker);
        let result = capture_guarded(c, 1024, Duration::from_secs(3), false, |event| {
            if event.parent().is_some() {
                assert!(!marker.exists());
                children.push(event.pid());
                Err(invalid())
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        assert!(matches!(result.failure, Failure::Io(_)));
        assert!(!marker.exists());
        assert_eq!(children.len(), 1);
        let until = Instant::now() + Duration::from_secs(2);
        while children.iter().any(|p| !ended(*p)) && Instant::now() < until {
            thread::sleep(Duration::from_millis(2));
        }
        assert!(children.iter().all(|p| ended(*p)));
    }
    #[test]
    fn deadline_output_limit_and_callback_panic_preserve_fail_closed_cleanup() {
        for mode in ["timeout", "output", "panic", "late-check"] {
            let mut pid = None;
            let mut c = Command::new("/bin/sh");
            c.args([
                "-c",
                if mode == "output" {
                    "while :; do printf 12345678; done"
                } else {
                    "exec sleep 30"
                },
            ]);
            let result = capture_guarded(c, 32, Duration::from_millis(80), false, |event| {
                pid = Some(event.pid());
                if mode == "panic" {
                    panic!("trusted guard panic fixture");
                }
                if mode == "late-check" {
                    thread::sleep(Duration::from_millis(120));
                }
                Ok(())
            })
            .unwrap_err();
            match mode {
                "timeout" | "late-check" => assert!(matches!(result.failure, Failure::Timeout)),
                "output" => assert!(matches!(result.failure, Failure::OutputLimit)),
                _ => assert!(matches!(result.failure, Failure::Io(_))),
            }
            assert!(result.stdout.len() <= 32 && result.stderr.len() <= 32);
            assert!(
                !Path::new(&format!("/proc/{}", pid.unwrap())).exists(),
                "{mode}"
            );
        }
    }
    #[test]
    fn unrelated_child_status_is_never_consumed_and_signal_exit_is_preserved() {
        let mut unrelated = Command::new("/bin/sh")
            .args(["-c", "exit 19"])
            .spawn()
            .unwrap();
        let mut c = Command::new("/bin/sh");
        c.args(["-c", "kill -TERM $$"]);
        let output = capture_guarded(c, 1024, Duration::from_secs(3), false, |_| Ok(())).unwrap();
        assert_eq!(output.status.signal(), Some(libc::SIGTERM));
        assert_eq!(unrelated.wait().unwrap().code(), Some(19));
    }
    #[test]
    fn sigsys_exit_reports_original_syscall_without_resuming_following_code() {
        let fixture = Fixture::new();
        let marker = fixture.0.join("after");
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "kill -SYS $$; : > \"$1\"", "guard"])
            .arg(&marker);
        let mut origin = None;
        let error = capture_guarded(command, 1024, Duration::from_secs(3), false, |stop| {
            origin.get_or_insert(stop.pid());
            Ok(())
        })
        .unwrap_err();
        assert!(
            matches!(error.failure,Failure::Io(ref e) if e.to_string().contains("SIGSYS") && e.to_string().contains("syscall="))
        );
        let Failure::Io(ref error) = error.failure else {
            unreachable!()
        };
        let observed = error
            .get_ref()
            .unwrap()
            .downcast_ref::<SigsysTermination>()
            .unwrap();
        assert_eq!(Some(observed.pid()), origin);
        assert_eq!(libc::WTERMSIG(observed.terminal_status()), libc::SIGSYS);
        assert!(observed.events() <= 4096 && observed.tasks() <= 64);
        assert!(!marker.exists());
    }
    #[test]
    fn silent_descendants_remain_supervised_after_leader_exit() {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", "/bin/sh -c 'exec sleep 30' >/dev/null 2>&1 & exit 0"]);
        let mut tasks = Vec::new();
        let result = capture_guarded(c, 1024, Duration::from_millis(120), false, |event| {
            tasks.push(event.pid());
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(result.failure, Failure::Timeout));
        let until = Instant::now() + Duration::from_secs(2);
        while tasks.iter().any(|p| !ended(*p)) && Instant::now() < until {
            thread::sleep(Duration::from_millis(2));
        }
        assert!(tasks.iter().all(|p| ended(*p)));
    }
    #[test]
    fn observer_stays_on_caller_thread_and_sees_reaped_leader_with_live_descendant() {
        use std::{cell::Cell, rc::Rc, sync::atomic::AtomicU32};
        let caller = thread::current().id();
        let fixture = Fixture::new();
        let release = fixture.0.join("release");
        let seen = Rc::new(Cell::new(false));
        let child = AtomicU32::new(0);
        let mut c = Command::new("/bin/sh");
        // An explicit shell guarantees a child exec even when BusyBox runs
        // sleep as an applet without exec. The observer releases it only after
        // seeing the reaped leader: no fixed lifetime or scheduling assumption.
        c.args([
            "-c",
            "/bin/sh -c 'while [ ! -f \"$1\" ]; do :; done' guard \"$1\" >/dev/null 2>&1 & printf done; exit 7",
            "guard",
        ])
        .arg(&release);
        let output = capture_guarded_observed(
            c,
            32,
            Duration::from_secs(3),
            false,
            |running| {
                assert_eq!(thread::current().id(), caller);
                let pid = child.load(Ordering::Relaxed);
                if !running && pid != 0 && !ended(pid) {
                    seen.set(true);
                    fs::write(&release, b"release")?;
                }
                Ok(())
            },
            |event| {
                assert_ne!(thread::current().id(), caller);
                if event.parent().is_some() {
                    child.store(event.pid(), Ordering::Relaxed);
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(output.status.code(), Some(7));
        assert_eq!(output.stdout, b"done");
        assert!(output.stderr.is_empty());
        assert!(seen.get());
        assert!(ended(child.load(Ordering::Relaxed)));
    }
    #[test]
    fn observer_refusal_keeps_partial_output_and_kills_live_descendants() {
        use std::sync::atomic::AtomicU32;
        let f = Fixture::new();
        let ready = f.0.join("ready");
        let root = AtomicU32::new(0);
        let descendant = AtomicU32::new(0);
        let mut ready_seen = false;
        let mut c = Command::new("/bin/sh");
        c.args([
            "-c",
            "/bin/sh -c 'printf partial; printf error >&2; : > \"$1\"; exec sleep 30' guard \"$1\" & wait",
            "guard",
        ])
        .arg(&ready);
        let result = capture_guarded_observed(
            c,
            32,
            Duration::from_secs(3),
            false,
            |_| {
                // The child can publish ready after this iteration's drain.
                // Observe it once, then allow the next drain before refusal.
                if ready_seen {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "observer refusal",
                    ))
                } else {
                    ready_seen = ready.exists();
                    Ok(())
                }
            },
            |event| {
                if event.parent().is_none() {
                    root.store(event.pid(), Ordering::Relaxed);
                } else {
                    descendant.store(event.pid(), Ordering::Relaxed);
                }
                Ok(())
            },
        )
        .unwrap_err();
        assert!(
            matches!(result.failure, Failure::Io(ref e) if e.kind() == io::ErrorKind::PermissionDenied)
        );
        assert_eq!(result.stdout, b"partial");
        assert_eq!(result.stderr, b"error");
        assert!(root.load(Ordering::Relaxed) > 0);
        assert!(descendant.load(Ordering::Relaxed) > 0);
        assert!(!Path::new(&format!("/proc/{}", root.load(Ordering::Relaxed))).exists());
        let until = Instant::now() + Duration::from_secs(2);
        while !ended(descendant.load(Ordering::Relaxed)) && Instant::now() < until {
            thread::sleep(Duration::from_millis(2));
        }
        assert!(ended(descendant.load(Ordering::Relaxed)));
    }
    #[test]
    fn observer_unwind_disconnects_handshake_before_scoped_tracer_join() {
        use std::sync::atomic::AtomicU32;
        let pid = AtomicU32::new(0);
        let caller = thread::current().id();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut c = Command::new("/bin/sh");
            c.args(["-c", "exec sleep 30"]);
            let _ = capture_guarded_observed(
                c,
                32,
                Duration::from_secs(3),
                false,
                |_| {
                    assert_eq!(thread::current().id(), caller);
                    if pid.load(Ordering::Relaxed) != 0 {
                        panic!("caller observer panic fixture");
                    }
                    Ok(())
                },
                |event| {
                    pid.store(event.pid(), Ordering::Relaxed);
                    Ok(())
                },
            );
        }));
        assert!(result.is_err());
        assert!(pid.load(Ordering::Relaxed) > 0);
        assert!(!Path::new(&format!("/proc/{}", pid.load(Ordering::Relaxed))).exists());
    }
    #[test]
    fn late_caller_observation_cannot_return_success_after_final_exit() {
        use std::cell::Cell;
        let called = Cell::new(false);
        let result = capture_guarded_observed(
            Command::new("/bin/true"),
            32,
            Duration::from_millis(80),
            false,
            |running| {
                if !running {
                    called.set(true);
                    thread::sleep(Duration::from_millis(120));
                }
                Ok(())
            },
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(called.get());
        assert!(matches!(result.failure, Failure::Timeout));
    }
    #[test]
    fn event_budget_refusal_is_distinct_and_reaps_the_owned_leader() {
        let mut root = None;
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "trap '' USR1; while :; do kill -USR1 $$; done"]);
        // This fixture must reach the event ceiling, rather than race the
        // independent deadline gate on a software-emulated guest. Production
        // callers retain their own deadlines; timeout coverage stays separate.
        let error = capture_guarded(command, 32, Duration::from_secs(90), false, |event| {
            assert!(event.parent().is_none());
            assert!(root.replace(event.pid()).is_none());
            Ok(())
        })
        .unwrap_err();
        eprintln!("owned event-budget refusal: {error}");
        assert!(matches!(error.failure, Failure::Io(ref e)
            if e.to_string().contains("trace event limit exceeded")
                && e.to_string().contains("events=4097")
                && e.to_string().contains("tasks=1")));
        let Failure::Io(ref io_error) = error.failure else {
            unreachable!()
        };
        let cause = io_error
            .get_ref()
            .unwrap()
            .downcast_ref::<TraceRefusal>()
            .unwrap();
        assert_eq!(cause.kind(), TraceRefusalKind::EventLimit);
        assert_eq!(cause.events(), 4097);
        assert_eq!(cause.tasks(), 1);
        assert!(error.stdout.is_empty() && error.stderr.is_empty());
        assert!(!Path::new(&format!("/proc/{}", root.unwrap())).exists());
    }

    #[test]
    fn task_budget_refusal_is_distinct_and_stops_live_descendants() {
        let mut root = None;
        let mut descendants = Vec::new();
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "while :; do /bin/sh -c 'exec sleep 30' & done"]);
        let error = capture_guarded(command, 32, Duration::from_secs(10), false, |event| {
            if event.parent().is_none() {
                assert!(root.replace(event.pid()).is_none());
            } else {
                descendants.push(event.pid());
            }
            Ok(())
        })
        .unwrap_err();
        eprintln!("owned task-budget refusal: {error}");
        assert!(matches!(error.failure, Failure::Io(ref e)
            if e.to_string().contains("trace task limit exceeded")
                && e.to_string().contains("tasks=64")));
        let Failure::Io(ref io_error) = error.failure else {
            unreachable!()
        };
        let cause = io_error
            .get_ref()
            .unwrap()
            .downcast_ref::<TraceRefusal>()
            .unwrap();
        assert_eq!(cause.kind(), TraceRefusalKind::TaskLimit);
        assert_eq!(cause.tasks(), 64);
        assert!(error.stdout.is_empty() && error.stderr.is_empty());
        assert!(!Path::new(&format!("/proc/{}", root.unwrap())).exists());
        assert!(!descendants.is_empty());
        let until = Instant::now() + Duration::from_secs(2);
        while descendants.iter().any(|pid| !ended(*pid)) && Instant::now() < until {
            thread::sleep(Duration::from_millis(2));
        }
        assert!(descendants.iter().all(|pid| ended(*pid)));
    }

    #[test]
    fn invalid_limits_do_not_spawn_and_exec_failure_is_preserved() {
        let f = Fixture::new();
        let marker = f.0.join("marker");
        let mut c = Command::new("/bin/sh");
        c.args(["-c", "touch \"$1\"", "guard"]).arg(&marker);
        assert!(matches!(
            capture_guarded(c, 0, Duration::from_secs(1), false, |_| Ok(()))
                .unwrap_err()
                .failure,
            Failure::InvalidLimits
        ));
        assert!(!marker.exists());
        assert!(matches!(
            capture_guarded(
                Command::new("/not-a-guard-program"),
                32,
                Duration::from_secs(1),
                false,
                |_| Ok(())
            )
            .unwrap_err()
            .failure,
            Failure::Io(_)
        ));
        // Held executable observation has no write flag or descriptor mutation.
        let output = capture_guarded(
            Command::new("/bin/true"),
            32,
            Duration::from_secs(3),
            false,
            |event| {
                assert!(event.executable().metadata()?.mode() & 0o111 != 0);
                assert_ne!(
                    unsafe { libc::fcntl(event.executable().as_raw_fd(), libc::F_GETFD) }
                        & libc::FD_CLOEXEC,
                    0
                );
                Ok(())
            },
        )
        .unwrap();
        assert!(output.status.success());
    }
    #[test]
    fn kernel_ptrace_refusal_prevents_initial_image_from_running() {
        let f = Fixture::new();
        let marker = f.0.join("marker");
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "printf bad > \"$1\"", "guard"])
            .arg(&marker);
        unsafe {
            command.pre_exec(|| {
                let filter = [
                    libc::sock_filter {
                        code: 0x20,
                        jt: 0,
                        jf: 0,
                        k: 0,
                    },
                    libc::sock_filter {
                        code: 0x15,
                        jt: 0,
                        jf: 1,
                        k: libc::SYS_ptrace as u32,
                    },
                    libc::sock_filter {
                        code: 0x06,
                        jt: 0,
                        jf: 0,
                        k: 0x00050000 | libc::EPERM as u32,
                    },
                    libc::sock_filter {
                        code: 0x06,
                        jt: 0,
                        jf: 0,
                        k: 0x7fff0000,
                    },
                ];
                let program = libc::sock_fprog {
                    len: filter.len() as u16,
                    filter: filter.as_ptr() as *mut _,
                };
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                    || libc::prctl(libc::PR_SET_SECCOMP, 2, &program) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let error = capture_guarded(command, 1024, Duration::from_secs(3), false, |_| {
            panic!("untraced image reached callback")
        })
        .unwrap_err();
        assert!(matches!(error.failure,Failure::Io(ref e) if e.raw_os_error()==Some(libc::EPERM)));
        assert!(!marker.exists());
        assert!(error.stdout.is_empty() && error.stderr.is_empty());
    }
}
