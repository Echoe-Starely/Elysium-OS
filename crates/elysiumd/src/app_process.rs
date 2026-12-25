//! The supervisor owns the socket. Applications receive a listening Unix
//! socket on stdin. Third party kits see only their state file on fd 3.
use super::*;
use std::{
    os::{
        fd::OwnedFd,
        unix::{fs::DirBuilderExt, net::UnixListener, process::CommandExt},
    },
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread,
};
const FAILED: &str = "app_start_failed";
const TIME: Duration = Duration::from_secs(6);
static SEQ: AtomicU64 = AtomicU64::new(0);
pub(super) struct Worker {
    path: PathBuf,
    alive: Arc<AtomicBool>,
    stop: mpsc::Sender<()>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Worker {
    pub(super) fn ready(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }
    pub(super) fn connect(&self) -> Result<UnixStream> {
        if !self.ready() {
            return Err("app_not_ready");
        }
        channel(&self.path).map_err(|_| FAILED)
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
fn channel(path: &Path) -> io::Result<UnixStream> {
    let sock = UnixStream::connect(path)?;
    sock.set_write_timeout(Some(TIME))?;
    sock.set_read_timeout(Some(TIME))?;
    Ok(sock)
}
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("api"));
        let _ = fs::remove_file(self.0.join("worker"));
        let _ = fs::remove_dir(&self.0);
    }
}
fn ping(path: &Path) -> io::Result<()> {
    let mut socket = channel(path)?;
    socket.write_all(b"PING\n")?;
    let mut buf = [0u8; 3];
    socket.read_exact(&mut buf)?;
    if &buf != b"OK\n" {
        return Err(io::Error::other(FAILED));
    }
    Ok(())
}
// x86-64 only. Reject network creation and process creation in a private-state worker.
fn restrict() -> io::Result<()> {
    let mut rules = [libc::sock_filter {
        code: 0,
        jt: 0,
        jf: 0,
        k: 0,
    }; 29];
    rules[0] = libc::sock_filter {
        code: 0x20,
        jt: 0,
        jf: 0,
        k: 4,
    };
    rules[1] = libc::sock_filter {
        code: 0x15,
        jt: 1,
        jf: 0,
        k: 0xc000003e,
    };
    let deny = libc::sock_filter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: 0x00050001,
    };
    rules[2] = deny;
    rules[3] = libc::sock_filter {
        code: 0x20,
        jt: 0,
        jf: 0,
        k: 0,
    };
    rules[4] = libc::sock_filter {
        code: 0x54,
        jt: 0,
        jf: 0,
        k: 0x3fffffff,
    };
    let blocked = [
        libc::SYS_socket,
        libc::SYS_socketpair,
        libc::SYS_connect,
        libc::SYS_clone,
        libc::SYS_clone3,
        libc::SYS_fork,
        libc::SYS_vfork,
        libc::SYS_ptrace,
        libc::SYS_io_uring_setup,
        libc::SYS_unshare,
        libc::SYS_setns,
    ];
    for (i, n) in blocked.iter().enumerate() {
        rules[5 + 2 * i] = libc::sock_filter {
            code: 0x15,
            jt: 0,
            jf: 1,
            k: *n as u32,
        };
        rules[6 + 2 * i] = deny;
    }
    rules[27] = libc::sock_filter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: 0x7fff0000,
    };
    let prog = libc::sock_fprog {
        len: 28,
        filter: rules.as_mut_ptr(),
    };
    if unsafe { libc::prctl(libc::PR_SET_SECCOMP, 2, &prog) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
fn command(
    dir: &Path,
    listener: UnixListener,
    state: Option<File>,
    uid: u32,
) -> io::Result<Command> {
    let path = dir.join("worker");
    let mut run = if state.is_some() {
        Command::new("/worker")
    } else {
        Command::new(path)
    };
    run.stdin(Stdio::from(OwnedFd::from(listener)))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let base = CString::new(dir.as_os_str().as_encoded_bytes()).map_err(io::Error::other)?;
    let parent = std::process::id();
    if state.is_some() {
        run.env_clear();
    }
    unsafe {
        run.pre_exec(move || {
            if let Some(file) = &state {
                let size = libc::rlimit {
                    rlim_cur: 32 * 1024 * 1024,
                    rlim_max: 32 * 1024 * 1024,
                };
                let memory = libc::rlimit {
                    rlim_cur: 256 * 1024 * 1024,
                    rlim_max: 256 * 1024 * 1024,
                };
                if libc::dup2(file.as_raw_fd(), 3) < 0
                    || libc::fcntl(3, libc::F_SETFD, 0) < 0
                    || libc::chroot(base.as_ptr()) != 0
                    || libc::chdir(c"/".as_ptr()) != 0
                    || libc::setrlimit(libc::RLIMIT_FSIZE, &size) != 0
                    || libc::setrlimit(libc::RLIMIT_AS, &memory) != 0
                    || libc::setgroups(0, std::ptr::null()) != 0
                    || libc::setgid(uid) != 0
                    || libc::setuid(uid) != 0
                    || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                restrict()?;
            }
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0
                || libc::getppid() != parent as i32
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(run)
}
pub(super) fn launch(kit: &Kit, uid: u32) -> Result<Worker> {
    let tmp = PathBuf::from(format!(
        "/tmp/ely-app-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&tmp)
        .map_err(storage)?;
    let cleanup = Scratch(tmp.clone());
    let executable = tmp.join("worker");
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o755)
        .open(&executable)
        .map_err(storage)?;
    f.write_all(kit.executable()).map_err(storage)?;
    drop(f);
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).map_err(storage)?;
    let path = tmp.join("api");
    let listener = UnixListener::bind(&path).map_err(storage)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(storage)?;
    let state = if native(&kit.meta.id) {
        None
    } else {
        if !(51000..51064).contains(&uid) {
            return Err(BAD);
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(app_dir(&kit.meta.id)?.join("state"))
            .map_err(storage)?;
        let m = file.metadata().map_err(storage)?;
        if !m.is_file() || m.nlink() != 1 || m.uid() != 0 || m.mode() & 0o077 != 0 {
            return Err(IO);
        }
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o711)).map_err(storage)?;
        Some(file)
    };
    let mut cmd = command(&tmp, listener, state, uid).map_err(storage)?;
    let (stop, rx) = mpsc::channel();
    let (ack, check) = mpsc::channel();
    let alive = Arc::new(AtomicBool::new(false));
    let health = Arc::clone(&alive);
    let socket = path.clone();
    let handle = thread::Builder::new()
        .name("application".into())
        .spawn(move || {
            let _dir = cleanup;
            let mut failures = 0;
            loop {
                let Ok(mut child) = cmd.spawn() else { break };
                let ok = ping(&socket).is_ok();
                health.store(ok, Ordering::Release);
                let _ = ack.send(ok);
                let mut quitting = !ok;
                let started = std::time::Instant::now();
                while !quitting {
                    if !matches!(
                        rx.recv_timeout(Duration::from_millis(350)),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    ) {
                        quitting = true;
                        break;
                    }
                    if !matches!(child.try_wait(), Ok(None)) {
                        break;
                    }
                }
                health.store(false, Ordering::Release);
                let _ = child.kill();
                let _ = child.wait();
                if quitting {
                    break;
                }
                if started.elapsed().as_secs() > 60 {
                    failures = 0
                }
                failures += 1;
                if failures > 4
                    || !matches!(
                        rx.recv_timeout(Duration::from_secs(1)),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    )
                {
                    break;
                }
            }
        })
        .map_err(storage)?;
    let worker = Worker {
        path,
        alive,
        stop,
        thread: Some(handle),
    };
    if check.recv_timeout(Duration::from_secs(8)) != Ok(true) {
        return Err(FAILED);
    }
    Ok(worker)
}
