//! Switch the live procd instances of a single application. The caller owns the
//! file transaction and puts the original files back *before* calling restore.
use std::{
    cell::Cell,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            net::UnixStream,
        },
    },
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

const BUSY: &str = "app_busy";
const FAILED: &str = "activation_failed";
const ROLLBACK: &str = "rollback_failed";
const CHAT_STATE: &str = "/var/run/elysium-chat-state";
const CORE: &str = "/usr/lib/elysium/world/world-core";
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Unit {
    World,
    Bili,
    Qq,
}

impl Unit {
    fn name(self) -> &'static str {
        match self {
            Self::World => "elysium-world",
            Self::Qq => "elysium-chat",
            Self::Bili => "elysium-bili-service",
        }
    }

    fn start_args(self) -> &'static [&'static str] {
        // Neither stop_managed (clears qq-runtime/enabled) nor start_qr is
        // appropriate here. Resume leaves an explicit stop request intact.
        if self == Self::Qq {
            &["start", "resume"]
        } else {
            &["start"]
        }
    }

    fn socket(self) -> (&'static str, u32, &'static [u8]) {
        match self {
            Self::World => (
                "/tmp/elysium-world-control/world.sock",
                0,
                b"{\"op\":\"status\"}\n",
            ),
            Self::Qq => (
                "/var/run/elysium-chat/control.sock",
                10001,
                b"{\"action\":\"reply-status\",\"data\":{}}\n",
            ),
            Self::Bili => (
                "/var/run/elysium-bili/control.sock",
                10005,
                b"{\"action\":\"bilibili-auth\",\"data\":{\"op\":\"status\"}}\n",
            ),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Absent,
    Stopped,
    Running(i32),
}

// Keep only local process identity and the World profile ID. Never return
// procd output, account state, credentials or diagnostic payloads to HTTP.
#[derive(PartialEq, Eq)]
struct Health {
    peer: i32,
    profile: Option<String>,
}

struct Plan {
    unit: Unit,
    initial: State,
    health: Option<Health>,
    touched: Cell<bool>,
}

#[derive(Default)]
pub(crate) struct Services {
    plans: Vec<Plan>,
    _world: Option<super::world_management::WriteGuard>,
    _chat: Option<File>,
    #[cfg(test)]
    mock: Option<(bool, bool)>,
    #[cfg(test)]
    calls: Cell<(usize, usize)>,
}

trait Runtime {
    fn state(&mut self, unit: Unit) -> Result<State>;
    fn command(&mut self, unit: Unit, args: &[&str]) -> Result<()>;
    fn exited(&mut self, unit: Unit, pid: Option<i32>) -> bool;
    fn health(&mut self, unit: Unit, pid: i32) -> Option<Health>;
    fn pause(&mut self) -> bool;
}

pub(crate) fn prepare(app: &str) -> Result<Services> {
    let mut services = Services::default();
    let units: &[Unit] = match app {
        "world" => {
            services._world = Some(super::world_management::write_guard().map_err(|_| BUSY)?);
            &[Unit::World]
        }
        "chat" => {
            services._chat = Some(chat_lock()?);
            // The QQ supervisor owns its browser helper. Chat-prepare only
            // populates a cache at boot. Neither is a separate live target.
            &[Unit::Bili, Unit::Qq]
        }
        _ => return Err(BUSY),
    };
    services.plans = snapshot(&mut Local, units).map_err(|_| BUSY)?;
    // Exercise the same data-volume gate as a newly launched runner while
    // holding the installer locks, before disrupting a working service.
    if services.plans.iter().any(|p| p.health.is_some()) {
        super::application_data_directory(&format!("elysium.{app}")).map_err(|_| BUSY)?;
    }
    Ok(services)
}

fn snapshot(runtime: &mut impl Runtime, units: &[Unit]) -> Result<Vec<Plan>> {
    units
        .iter()
        .map(|&unit| {
            let initial = runtime.state(unit)?;
            let health = if let State::Running(pid) = initial {
                Some(runtime.health(unit, pid).ok_or(BUSY)?)
            } else {
                None
            };
            Ok(Plan {
                unit,
                initial,
                health,
                touched: Cell::new(false),
            })
        })
        .collect()
}

impl Services {
    pub(crate) fn activate(&self) -> Result<()> {
        #[cfg(test)]
        if let Some((ok, _)) = self.mock {
            let (a, b) = self.calls.get();
            self.calls.set((a + 1, b));
            return ok.then_some(()).ok_or(FAILED);
        }
        switch(&self.plans, &mut Local, false)
    }

    pub(crate) fn restore(&self) -> Result<()> {
        #[cfg(test)]
        if let Some((_, ok)) = self.mock {
            let (a, b) = self.calls.get();
            self.calls.set((a, b + 1));
            return ok.then_some(()).ok_or(ROLLBACK);
        }
        switch(&self.plans, &mut Local, true)
    }

    #[cfg(test)]
    pub(crate) fn mock(activation_ok: bool, restore_ok: bool) -> Self {
        Self {
            mock: Some((activation_ok, restore_ok)),
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(crate) fn calls(&self) -> (usize, usize) {
        self.calls.get()
    }
}

fn switch(plans: &[Plan], runtime: &mut impl Runtime, restore: bool) -> Result<()> {
    if !restore {
        for plan in plans {
            if runtime.state(plan.unit).map_err(|_| BUSY)? != plan.initial {
                return Err(BUSY);
            }
        }
    }
    let mut result = Ok(());
    for plan in plans {
        if plan.health.is_none() || (restore && !plan.touched.get()) {
            continue;
        }
        if restart(plan, runtime, restore).is_err() {
            if !restore {
                return Err(FAILED);
            }
            // A failed Bilibili restore must not prevent trying to restore QQ.
            result = Err(ROLLBACK);
        }
    }
    result
}

fn wait(
    seconds: u64,
    runtime: &mut impl Runtime,
    mut ready: impl FnMut(&mut dyn Runtime) -> bool,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        if ready(runtime) {
            return Ok(());
        }
        if Instant::now() >= deadline || !runtime.pause() {
            return Err(FAILED);
        }
    }
}

fn restart(plan: &Plan, runtime: &mut impl Runtime, restore: bool) -> Result<()> {
    let unit = plan.unit;
    let before = runtime.state(unit)?;
    if !restore && before != plan.initial {
        return Err(BUSY);
    }
    let old = plan.health.as_ref().ok_or(FAILED)?;
    // procd acknowledges deletion before the process and its children exit.
    // A plain rc.common restart can race the previous QQ runner's lock.
    plan.touched.set(true);
    if before != State::Absent {
        runtime.command(unit, &["stop"])?;
    }
    let previous = match before {
        State::Running(pid) => Some(pid),
        _ => None,
    };
    wait(30, runtime, |rt| {
        matches!(rt.state(unit), Ok(State::Stopped | State::Absent)) && rt.exited(unit, previous)
    })?;
    runtime.command(unit, unit.start_args())?;
    let mut seen = None;
    let seconds = match unit {
        Unit::World => 95,
        Unit::Qq => 45,
        Unit::Bili => 20,
    };
    wait(seconds, runtime, |rt| {
        let prior = seen.take();
        let Ok(State::Running(pid)) = rt.state(unit) else {
            return false;
        };
        if Some(pid) == previous {
            return false;
        }
        let Some(now) = rt.health(unit, pid) else {
            return false;
        };
        if now.profile != old.profile || now.peer == old.peer {
            return false;
        }
        seen = Some((pid, now.peer));
        seen == prior
    })
}

pub(super) fn lock(path: &Path, create: bool) -> Option<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(create)
        .create(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let m = file.metadata().ok()?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 || m.nlink() != 1 {
        return None;
    }
    (unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0).then_some(file)
}

fn chat_lock() -> Result<File> {
    let dir = Path::new(CHAT_STATE);
    let m = dir.symlink_metadata().map_err(|_| BUSY)?;
    if !m.is_dir()
        || m.uid() != 0
        || m.mode() & 0o077 != 0
        || dir.join("shutdown-request").try_exists().unwrap_or(true)
    {
        return Err(BUSY);
    }
    lock(&dir.join("commands.lock"), true).ok_or(BUSY)
}

fn run(program: &str, args: &[&str], discard: bool) -> Result<Vec<u8>> {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .args(args);
    let timeout = Duration::from_secs(if discard { 20 } else { 3 });
    let output = crate::package_command::capture(&mut cmd, 128 * 1024, timeout, discard)
        .map_err(|_| FAILED)?;
    output
        .status
        .success()
        .then_some(output.stdout)
        .ok_or(FAILED)
}

fn parse_state(unit: Unit, raw: &[u8]) -> Result<State> {
    let data: serde_json::Value = serde_json::from_slice(raw).map_err(|_| BUSY)?;
    let Some(service) = data.as_object().ok_or(BUSY)?.get(unit.name()) else {
        return Ok(State::Absent);
    };
    let Some(entries) = service.as_object().ok_or(BUSY)?.get("instances") else {
        return Ok(State::Absent);
    };
    if entries.as_array().is_some_and(Vec::is_empty) {
        return Ok(State::Absent);
    }
    let entries = entries.as_object().ok_or(BUSY)?;
    if entries.is_empty() {
        return Ok(State::Absent);
    }
    if entries.len() != 1 {
        return Err(BUSY);
    }
    let instance = entries.values().next().ok_or(BUSY)?;
    if !instance["running"].as_bool().ok_or(BUSY)? {
        return Ok(State::Stopped);
    }
    let pid = instance["pid"]
        .as_i64()
        .filter(|p| (2..=i32::MAX as i64).contains(p))
        .ok_or(BUSY)?;
    Ok(State::Running(pid as i32))
}

// Inactive accounts and a disabled proxy have no running instance to probe.
// For every active instance require the business socket, not just the UI worker.
pub(crate) fn runtime_ready(app: &str) -> bool {
    let units: &[Unit] = match app {
        "world" => &[Unit::World],
        "chat" => &[Unit::Bili, Unit::Qq],
        _ => return false,
    };
    units.iter().all(|&unit| match Local.state(unit) {
        Ok(State::Running(pid)) => Local.health(unit, pid).is_some(),
        Ok(State::Absent | State::Stopped) => true,
        Err(_) => false,
    })
}

struct Local;
impl Runtime for Local {
    fn state(&mut self, unit: Unit) -> Result<State> {
        let filter = format!(r#"{{"name":"{}","verbose":true}}"#, unit.name());
        parse_state(
            unit,
            &run(
                "/bin/ubus",
                &["-t", "2", "call", "service", "list", &filter],
                false,
            )?,
        )
    }

    fn command(&mut self, unit: Unit, args: &[&str]) -> Result<()> {
        if unit == Unit::Qq
            && ["stop-request", "shutdown-request"]
                .iter()
                .any(|n| Path::new(CHAT_STATE).join(n).try_exists().unwrap_or(true))
        {
            return Err(BUSY);
        }
        run(&format!("/etc/init.d/{}", unit.name()), args, true).map(drop)
    }

    fn exited(&mut self, unit: Unit, pid: Option<i32>) -> bool {
        if let Some(pid) = pid {
            if Path::new(&format!("/proc/{pid}"))
                .try_exists()
                .unwrap_or(true)
            {
                return false;
            }
        }
        match unit {
            Unit::World => true,
            Unit::Qq => lock(&Path::new(CHAT_STATE).join("runner.lock"), false).is_some(),
            Unit::Bili => lock(Path::new("/var/run/elysium-bili/daemon.lock"), false).is_some(),
        }
    }

    fn health(&mut self, unit: Unit, pid: i32) -> Option<Health> {
        if unit == Unit::World {
            let running = fs::metadata(format!("/proc/{pid}/exe")).ok()?;
            let core = fs::symlink_metadata(CORE).ok()?;
            if !core.is_file()
                || running.ino() != core.ino()
                || running.dev() != core.dev()
                || !Path::new("/tmp/elysium-world-control/ready").is_file()
            {
                return None;
            }
        }
        if unit == Unit::Qq
            && fs::read_to_string(Path::new(CHAT_STATE).join("status"))
                .ok()?
                .trim()
                != "running"
        {
            return None;
        }
        probe(unit, pid)
    }

    fn pause(&mut self) -> bool {
        std::thread::sleep(Duration::from_millis(300));
        true
    }
}

// A full AF_UNIX accept queue can block even an initial connect, before
// read/write timeouts apply. Retry the probe later in that case.
fn connect(path: &str) -> Option<UnixStream> {
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if path.len() >= addr.sun_path.len() {
        return None;
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, b) in addr.sun_path.iter_mut().zip(path.bytes()) {
        *dst = b as libc::c_char;
    }
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return None;
    }
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    if unsafe {
        libc::connect(
            fd,
            (&addr as *const libc::sockaddr_un).cast(),
            std::mem::size_of_val(&addr) as libc::socklen_t,
        )
    } != 0
    {
        return None;
    }
    stream.set_nonblocking(false).ok()?;
    Some(stream)
}

fn probe(unit: Unit, pid: i32) -> Option<Health> {
    let (path, uid, _) = unit.socket();
    exchange_status(connect(path)?, unit, uid, pid)
}

fn exchange_status(mut stream: UnixStream, unit: Unit, uid: u32, pid: i32) -> Option<Health> {
    let (_, _, request) = unit.socket();
    let mut peer = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of_val(&peer) as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut peer as *mut libc::ucred).cast(),
            &mut len,
        )
    } != 0
        || len as usize != std::mem::size_of_val(&peer)
        || peer.uid != uid
        || peer.pid < 2
        || (unit != Unit::Qq && peer.pid != pid)
    {
        return None;
    }
    stream
        .set_write_timeout(Some(Duration::from_secs(1)))
        .ok()?;
    stream.write_all(request).ok()?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut frame = Vec::new();
    let mut buf = [0u8; 8192];
    let limit = if unit == Unit::World {
        4 * 1024 * 1024
    } else {
        256 * 1024
    };
    loop {
        stream
            .set_read_timeout(Some(deadline.checked_duration_since(Instant::now())?))
            .ok()?;
        let n = stream.read(&mut buf).ok()?;
        if n == 0 || frame.len() + n > limit {
            return None;
        }
        frame.extend_from_slice(&buf[..n]);
        if frame.last() == Some(&b'\n') {
            break;
        }
    }
    health_reply(unit, peer.pid, &frame)
}

fn health_reply(unit: Unit, peer: i32, frame: &[u8]) -> Option<Health> {
    // Only decode the status fields needed to prove a working local endpoint.
    // An offline QQ account or signed-out Bilibili account is a healthy service.
    #[derive(serde::Deserialize)]
    struct Body {
        active: Option<String>,
        enabled: Option<bool>,
        status: Option<String>,
    }
    #[derive(serde::Deserialize)]
    struct Reply {
        status: Option<u16>,
        result: Option<Body>,
        body: Option<Body>,
    }
    let reply: Reply = serde_json::from_slice(frame).ok()?;
    let profile = match unit {
        Unit::World => Some(reply.result?.active.filter(|s| !s.is_empty())?),
        Unit::Bili if reply.status == Some(200) => {
            reply.body?.status.filter(|s| !s.is_empty())?;
            None
        }
        Unit::Qq if reply.status == Some(200) => {
            reply.body?.enabled?;
            None
        }
        _ => return None,
    };
    Some(Health { peer, profile })
}

#[cfg(test)]
#[path = "app_services_tests.rs"]
mod tests;
