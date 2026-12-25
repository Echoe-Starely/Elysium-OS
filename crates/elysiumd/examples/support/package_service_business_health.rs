// Disposable native HTTP consumer with release-specific mutable state.
use super::*;
use elysiumd::package_activation::Service as ActivationService;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub(super) struct BusinessConsumer {
    root: PathBuf,
    child: Option<Child>,
    port: u16,
    fail_candidate: bool,
    candidate: Option<String>,
    advanced: bool,
    prepared: bool,
    synced: bool,
    checks: Vec<Value>,
    interrupt_commit: bool,
    interrupt_before_terminal: bool,
    saved_limit: Option<libc::rlimit>,
    saved_signal: Option<libc::sighandler_t>,
}

impl BusinessConsumer {
    pub(super) fn open(fail_candidate: bool, initialize: bool) -> io::Result<Self> {
        let root = path("business-state");
        if initialize {
            fs::DirBuilder::new().mode(0o700).create(&root)?;
            fs::DirBuilder::new()
                .mode(0o700)
                .create(root.join("original"))?;
            let counter = root.join("original/counter");
            fs::write(&counter, b"41\n")?;
            fs::set_permissions(&counter, fs::Permissions::from_mode(0o600))?;
            File::open(&counter)?.sync_all()?;
            File::open(root.join("original"))?.sync_all()?;
            File::open(&root)?.sync_all()?;
        }
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        drop(listener);
        Ok(Self {
            root,
            child: None,
            port,
            fail_candidate,
            candidate: None,
            advanced: false,
            prepared: false,
            synced: false,
            checks: vec![],
            interrupt_commit: false,
            interrupt_before_terminal: false,
            saved_limit: None,
            saved_signal: None,
        })
    }

    pub(super) fn interrupt_commit(&mut self) {
        self.interrupt_commit = true;
    }
    pub(super) fn interrupt_before_terminal(&mut self) {
        self.interrupt_before_terminal = true;
    }
    pub(super) fn reset_limit(&mut self) -> io::Result<()> {
        if let Some(limit) = self.saved_limit.take()
            && unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limit) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if let Some(signal) = self.saved_signal.take() {
            unsafe {
                libc::signal(libc::SIGXFSZ, signal);
            }
        }
        Ok(())
    }

    fn counter_path(&self, release: &str) -> io::Result<PathBuf> {
        if release != "original" && !elysiumd::package_transaction::fingerprint(release) {
            return Err(io::Error::other("unexpected business release"));
        }
        Ok(self.root.join(release).join("counter"))
    }

    fn request(&self, advance: bool) -> io::Result<(u16, Value)> {
        let address: SocketAddr = format!("127.0.0.1:{}", self.port).parse().unwrap();
        let mut stream = TcpStream::connect_timeout(&address, Duration::from_millis(200))?;
        stream.set_read_timeout(Some(Duration::from_millis(500)))?;
        stream.set_write_timeout(Some(Duration::from_millis(500)))?;
        let route = if advance { "advance" } else { "health" };
        stream.write_all(
            format!("GET /{route} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )?;
        let mut bytes = Vec::new();
        stream.take(8193).read_to_end(&mut bytes)?;
        if bytes.len() > 8192 {
            return Err(io::Error::other("business response exceeded limit"));
        }
        let text = String::from_utf8(bytes).map_err(io::Error::other)?;
        let (header, body) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| io::Error::other("business response incomplete"))?;
        let status = header
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| io::Error::other("business status missing"))?
            .parse()
            .map_err(io::Error::other)?;
        Ok((status, serde_json::from_str(body)?))
    }

    fn mapped_library(&self, pid: u32) -> io::Result<u64> {
        let metadata = fs::metadata(ORIGINAL)?;
        let maps = fs::read_to_string(format!("/proc/{pid}/maps"))?;
        let mut executable = false;
        for line in maps.lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.get(5) != Some(&ORIGINAL) {
                continue;
            }
            let inode: u64 = fields[4].parse().map_err(io::Error::other)?;
            let (major, minor) = fields[3]
                .split_once(':')
                .ok_or_else(|| io::Error::other("business mapping device missing"))?;
            if inode != metadata.ino()
                || u64::from_str_radix(major, 16).map_err(io::Error::other)?
                    != libc::major(metadata.dev()) as u64
                || u64::from_str_radix(minor, 16).map_err(io::Error::other)?
                    != libc::minor(metadata.dev()) as u64
            {
                return Err(io::Error::other(
                    "business consumer mapped a different library",
                ));
            }
            executable |= fields[1].contains('x');
        }
        if !executable {
            return Err(io::Error::other("business library mapping missing"));
        }
        Ok(metadata.ino())
    }

    pub(super) fn latest_checks(&self) -> Vec<Value> {
        self.checks.last().cloned().into_iter().collect()
    }

    pub(super) fn proof(&self) -> io::Result<Value> {
        let candidate_counter = self
            .candidate
            .as_deref()
            .map(|r| fs::read_to_string(self.counter_path(r)?))
            .transpose()?;
        Ok(
            json!({"checks":self.checks,"prepared":self.prepared,"synced":self.synced,
            "originalCounter":fs::read_to_string(self.counter_path("original")?)?,"candidateCounter":candidate_counter,
            "stopped":self.child.is_none(),"programSha256":format!("{:x}",Sha256::digest(fs::read("/root/ordinary-library-consumer")?))}),
        )
    }
}

impl ActivationService for BusinessConsumer {
    fn stop(&mut self) -> io::Result<()> {
        if let Some(child) = self.child.as_mut()
            && child.try_wait()?.is_none()
        {
            if let Err(error) = child.kill()
                && child.try_wait()?.is_none()
            {
                return Err(error);
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            while child.try_wait()?.is_none() {
                if Instant::now() >= deadline {
                    return Err(io::Error::other("business consumer did not stop"));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        self.child = None;
        Ok(())
    }

    fn prepare_switch(&mut self, active: &str, candidate: &str) -> io::Result<()> {
        assert_eq!(active, "original");
        assert!(self.child.is_none());
        let original = self.counter_path(active)?;
        assert_eq!(fs::read(&original)?, b"41\n");
        let counter = self.counter_path(candidate)?;
        let directory = counter.parent().unwrap();
        fs::DirBuilder::new().mode(0o700).create(directory)?;
        fs::copy(original, &counter)?;
        File::open(&counter)?.sync_all()?;
        File::open(directory)?.sync_all()?;
        File::open(&self.root)?.sync_all()?;
        self.candidate = Some(candidate.into());
        self.prepared = true;
        Ok(())
    }

    fn start(&mut self, release: &str) -> io::Result<()> {
        assert!(self.child.is_none());
        let state = self.counter_path(release)?;
        assert_eq!(fs::metadata(&state)?.mode() & 0o7777, 0o600);
        let fail = self.fail_candidate && release != "original";
        self.child = Some(
            Command::new("/root/ordinary-library-consumer")
                .args([
                    self.port.to_string(),
                    state.to_string_lossy().into_owned(),
                    if fail { "1" } else { "0" }.into(),
                ])
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        Ok(())
    }

    fn check_health(&mut self, release: &str) -> io::Result<()> {
        let pid = self
            .child
            .as_ref()
            .ok_or_else(|| io::Error::other("business consumer is stopped"))?
            .id();
        let advance = release != "original" && !self.advanced;
        let deadline = Instant::now() + Duration::from_secs(5);
        let (status, response) = loop {
            match self.request(advance) {
                Ok(value) => break value,
                Err(error) => {
                    if self.child.as_mut().unwrap().try_wait()?.is_some()
                        || Instant::now() >= deadline
                    {
                        return Err(error);
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        };
        self.advanced |= advance;
        let mapped = self.mapped_library(pid)?;
        let record = json!({"release":release,"pid":pid,"httpStatus":status,"response":response,
            "synced":self.synced,
            "mappedLibraryInode":mapped,"file":observe(Path::new(ORIGINAL))?,
            "nativeLockHeld":NativeApkLock::acquire().err().is_some_and(|e|e.kind()==io::ErrorKind::WouldBlock),
            "coordinatorLockHeld":Coordinator::open(&path("journal")).err().is_some_and(|e|e.kind()==io::ErrorKind::WouldBlock),
            "candidateUnmounted":!fs::read_to_string("/proc/self/mountinfo")?.contains(paths()[6].to_string_lossy().as_ref())});
        self.checks.push(record);
        if status != 200 || response["healthy"] != true || response["netlink"] != true {
            return Err(io::Error::other("business HTTP health failed"));
        }
        assert_eq!(
            response["counter"],
            if release == "original" { 41 } else { 42 }
        );
        if (self.interrupt_commit || self.interrupt_before_terminal)
            && self
                .checks
                .iter()
                .filter(|c| c["release"] != "original")
                .count()
                == 3
        {
            if self.interrupt_before_terminal {
                return Err(io::Error::other(
                    "boot fixture stopped before terminal decision",
                ));
            }
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit) } != 0 {
                return Err(io::Error::last_os_error());
            }
            self.saved_limit = Some(limit);
            self.saved_signal = Some(unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) });
            let limited = libc::rlimit {
                rlim_cur: 3072,
                rlim_max: limit.rlim_max,
            };
            if unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limited) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    fn sync_switch(&mut self, candidate: &str) -> io::Result<()> {
        let counter = self.counter_path(candidate)?;
        assert_eq!(fs::read(&counter)?, b"42\n");
        File::open(&counter)?.sync_all()?;
        File::open(counter.parent().unwrap())?.sync_all()?;
        File::open(&self.root)?.sync_all()?;
        self.synced = true;
        Ok(())
    }
}

impl Drop for BusinessConsumer {
    fn drop(&mut self) {
        let _ = self.reset_limit();
        let _ = self.stop();
    }
}
