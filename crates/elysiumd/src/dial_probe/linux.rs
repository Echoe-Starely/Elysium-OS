use super::*;
use crate::uplink_runtime::{UplinkConnectionKind, UplinkRuntimeSnapshot, UplinkRuntimeState};
use crate::uplink_settings::SavedNetwork;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::thread::{self, sleep};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod speed;
const PRIMARY: &str = "pppoe-wan";
const TEMP: &str = "elyprobe";
const IP: &str = "/sbin/ip";
const TICK: Duration = Duration::from_millis(200);
const VALID_FOR: Duration = Duration::from_secs(120);
const CHECK_REQUIRED: &str =
    "a recent successful dual PPPoE check on the same primary connection is required";

// In-memory, single use. Never serialize or log a login or its fingerprint.
pub(super) struct Grant {
    original: Link,
    port: u32,
    login: [u8; 32],
    finished: Instant,
}

impl std::fmt::Debug for Grant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Grant").finish_non_exhaustive()
    }
}

impl Grant {
    pub(super) fn remaining(&self) -> u64 {
        VALID_FOR
            .saturating_sub(self.finished.elapsed())
            .as_millis()
            .div_ceil(1000) as u64
    }

    fn matches(&self, port: Option<u32>, link: Option<Link>, options: &str) -> bool {
        self.remaining() > 0
            && port == Some(self.port)
            && Some(self.original) == link
            && self.login == <[u8; 32]>::from(Sha256::digest(options.as_bytes()))
    }
}

impl State {
    fn take_grant(&mut self, hardware: &str) -> Option<Grant> {
        let grant = self.grant.take()?;
        (self.view.stable_hardware_id == hardware
            && self.view.phase == Phase::Finished
            && self.view.outcome == Outcome::Verified
            && self.view.primary_online
            && self.view.restored
            && grant.remaining() > 0)
            .then_some(grant)
    }
}

impl Probe {
    // Call while holding the network operation lock, after resolving the
    // proposed profiles and before persisting any part of the candidate.
    pub(crate) fn consume_verified(
        &self,
        hardware: &str,
        device: &str,
        username: &str,
        password: &str,
    ) -> Result<(u32, Ipv4Addr), String> {
        let grant = self.state().take_grant(hardware).ok_or(CHECK_REQUIRED)?;
        if !valid_device(device) || device_index(TEMP).is_some() {
            return Err(CHECK_REQUIRED.into());
        }
        let options = login_options(username, password).ok_or(CHECK_REQUIRED)?;
        let saved = SavedNetwork::read()?;
        if saved.probe_login(device)? != (username, password)
            || !grant.matches(device_index(device), Link::read(PRIMARY), &options)
            || !reachable(PRIMARY)
            || !grant.original.present()
            || grant.remaining() == 0
        {
            return Err(CHECK_REQUIRED.into());
        }
        Ok((grant.original.index, grant.original.ip))
    }

    pub(crate) fn start(
        &self,
        hardware: &str,
        speed: bool,
        snapshot: &UplinkRuntimeSnapshot,
        mutation: crate::system_mutation::Shared,
    ) -> Result<ProbeStatus, String> {
        let invalid = "a single online PPPoE connection is required";
        let [line] = snapshot.uplinks.as_slice() else {
            return Err(invalid.into());
        };
        if self.active()
            || hardware.is_empty()
            || hardware != line.stable_hardware_id
            || line.interface_name.as_deref() != Some("wan")
            || snapshot.policy.is_some()
            || line.connection != UplinkConnectionKind::Pppoe
            || line.state != UplinkRuntimeState::Online
            || !valid_device(&line.kernel_name)
            || device_index(TEMP).is_some()
        {
            return Err(invalid.into());
        }
        let original = Link::read(PRIMARY).ok_or(invalid)?;
        if line
            .ipv4_address
            .as_deref()
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
            != Some(original.ip)
        {
            return Err(invalid.into());
        }
        let saved = SavedNetwork::read()?;
        let (username, password) = saved.probe_login(&line.kernel_name)?;
        let options = login_options(username, password).ok_or(invalid)?;
        let device = line.kernel_name.clone();
        let port = device_index(&device).ok_or(invalid)?;
        let mut state = self.state();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| invalid)?
            .as_millis() as u64;
        let view = ProbeStatus {
            id: now.max(state.view.id.saturating_add(1)),
            stable_hardware_id: hardware.into(),
            phase: Phase::Preparing,
            speed_test: speed,
            primary_ip: Some(original.ip),
            ..Default::default()
        };
        let probe = self.clone();
        // The new thread takes the same state lock before doing work. On spawn
        // failure the previous result is untouched. Keep the writer guard throughout.
        thread::Builder::new()
            .name("dial-test".into())
            .spawn(move || {
                let _mutation = mutation;
                probe.run(&device, port, options, original);
            })
            .map_err(|_| "could not start dial test")?;
        *state = State {
            view: view.clone(),
            cancelled: false,
            grant: None,
        };
        Ok(view)
    }

    fn check(&self, original: Link) -> Result<(), Outcome> {
        if self.state().cancelled {
            return Err(Outcome::Cancelled);
        }
        if !original.present() {
            return Err(Outcome::Displaced);
        }
        Ok(())
    }

    fn check_internet(&self, original: Link) -> Result<(), Outcome> {
        self.check(original)?;
        if !reachable(PRIMARY) {
            self.state().view.primary_online = false;
            return Err(Outcome::Displaced);
        }
        self.check(original)
    }

    fn run(&self, device: &str, port: u32, options: String, original: Link) {
        let login = Sha256::digest(options.as_bytes()).into();
        let mut session = Session::default();
        let result = self.test(device, options, original, &mut session);
        {
            let mut state = self.state();
            state.view.phase = Phase::Restoring;
            state.view.outcome = if state.cancelled {
                Outcome::Cancelled
            } else {
                result.err().unwrap_or(Outcome::Pending)
            };
        }
        let attempted = session.child.is_some();
        let restored = session.stop();
        let online = await_primary(attempted);
        let same = online == Some(original) && device_index(device) == Some(port);
        let mut state = self.state();
        state.view.primary_online = online.is_some();
        state.view.restored = restored;
        if state.view.outcome == Outcome::Pending {
            state.view.outcome = if !same {
                Outcome::Displaced
            } else if !restored {
                Outcome::Error
            } else {
                state.grant = Some(Grant {
                    original,
                    port,
                    login,
                    finished: Instant::now(),
                });
                Outcome::Verified
            };
        }
        state.view.phase = Phase::Finished;
    }

    fn test(
        &self,
        device: &str,
        options: String,
        original: Link,
        session: &mut Session,
    ) -> Result<(), Outcome> {
        self.check(original)?;
        // A primary that cannot be checked is never a candidate for a second login.
        if !reachable(PRIMARY) {
            return Err(Outcome::Error);
        }
        self.check(original)?;
        self.state().view.primary_online = true;
        self.state().view.phase = Phase::Dialing;
        session.dial(device, options)?;
        let deadline = Instant::now() + Duration::from_secs(12);
        let mut next_check = Instant::now();
        let second = loop {
            sleep(TICK);
            self.check(original)?;
            if !session.running() || Instant::now() >= deadline {
                return Err(Outcome::Rejected);
            }
            if let Some(link) = Link::read(TEMP) {
                break link;
            }
            if Instant::now() >= next_check {
                self.check_internet(original)?;
                next_check = Instant::now() + Duration::from_secs(1);
            }
        };
        {
            let mut state = self.state();
            state.view.secondary_ip = Some(second.ip);
            state.view.phase = Phase::Checking;
        }
        if second.ip == original.ip {
            return Err(Outcome::Rejected);
        }
        session.route()?;
        // Check forwarding immediately and throughout the overlap. A peer may
        // stop carrying data while the original PPP interface and IP still exist.
        let stable_until = Instant::now() + Duration::from_secs(5);
        next_check = Instant::now();
        loop {
            self.check(original)?;
            if !session.running() || !second.present() {
                return Err(Outcome::Rejected);
            }
            if Instant::now() >= next_check {
                self.check_internet(original)?;
                if !reachable(TEMP) {
                    self.check_internet(original)?;
                    return Err(Outcome::Error);
                }
                if Instant::now() >= stable_until {
                    break;
                }
                next_check = Instant::now() + Duration::from_secs(1);
            }
            sleep(TICK);
        }
        self.check(original)?;
        let speed = self.state().view.speed_test;
        if speed {
            // Do not saturate a line that rejects the second login. Measure
            // both sessions first and the original alone after full cleanup.
            self.state().view.phase = Phase::Combined;
            let dual = speed::measure(self, original, Some(second))?;
            let mut state = self.state();
            state.view.speed_error = dual.is_none();
            state.view.dual = dual;
        }
        self.check_internet(original)?;
        if !session.running() || !second.present() || !reachable(TEMP) {
            return Err(Outcome::Rejected);
        }
        if speed && !self.state().view.speed_error {
            if !session.stop() {
                return Err(Outcome::Error);
            }
            self.check_internet(original)?;
            self.state().view.phase = Phase::Baseline;
            let single = speed::measure(self, original, None)?;
            let mut state = self.state();
            state.view.speed_error = single.is_none();
            state.view.single = single;
        }
        self.check(original)
    }
}

// Bind every packet to the requested egress. Race the two numeric destinations
// so a filtered address does not add a timeout to every successful check.
pub(crate) fn reachable(iface: &str) -> bool {
    if !valid_device(iface) || device_index(iface).is_none() {
        return false;
    }
    let mut children: Vec<_> = ["223.5.5.5", "1.1.1.1"]
        .into_iter()
        .filter_map(|ip| {
            let mut ping = command("/bin/ping");
            ping.args(["-I", iface, "-c", "1", "-W", "1", "-w", "2", ip]);
            supervised(&mut ping);
            ping.spawn().ok()
        })
        .collect();
    let deadline = Instant::now() + Duration::from_millis(1300);
    let mut success = false;
    while !success && Instant::now() < deadline {
        let mut running = false;
        for child in &mut children {
            match child.try_wait() {
                Ok(Some(status)) => success |= status.success(),
                Ok(None) => running = true,
                Err(_) => (),
            }
        }
        if !running || success {
            break;
        }
        sleep(Duration::from_millis(20));
    }
    for mut child in children {
        let _ = child.kill();
        let _ = child.wait();
    }
    success
}

fn await_primary(attempted: bool) -> Option<Link> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut requested = false;
    loop {
        if let Some(primary) = Link::read(PRIMARY) {
            if reachable(PRIMARY) && primary.present() {
                return Some(primary);
            }
        } else if attempted && !requested {
            // Never tear down an existing or replacement session. Only ask
            // netifd to bring up the saved profile if no primary is present.
            requested = true;
            let _ = command("/bin/ubus")
                .args(["-t", "3", "call", "network.interface.wan", "up"])
                .status();
        }
        if !attempted || Instant::now() >= deadline {
            return None;
        }
        sleep(TICK);
    }
}

fn valid_device(device: &str) -> bool {
    (1..=15).contains(&device.len())
        && device
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
}

// pppd reads an options file via a private anonymous pipe. Never expose the
// saved login in arguments, a persistent file, a shell command or the response.
fn login_options(name: &str, pass: &str) -> Option<String> {
    fn quote(value: &str) -> Option<String> {
        if value.is_empty() || value.len() > 255 || value.chars().any(char::is_control) {
            return None;
        }
        Some(value.replace('\\', "\\\\").replace('"', "\\\""))
    }
    Some(format!(
        "user \"{}\"\npassword \"{}\"\n",
        quote(name)?,
        quote(pass)?
    ))
}

fn command(path: &str) -> Command {
    let mut cmd = Command::new(path);
    cmd.env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

// A killed or restarted daemon must not leave an extra PPP session running.
fn supervised(cmd: &mut Command) {
    let pid = std::process::id();
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0
                || libc::getppid() != pid as i32
            {
                return Err(std::io::Error::from_raw_os_error(libc::EINTR));
            }
            Ok(())
        });
    }
}

fn device_index(name: &str) -> Option<u32> {
    fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Link {
    name: &'static str,
    index: u32,
    ip: Ipv4Addr,
}

pub(crate) fn session_identity(name: &'static str) -> Option<(u32, Ipv4Addr)> {
    Link::read(name).map(|link| (link.index, link.ip))
}

impl Link {
    fn read(name: &'static str) -> Option<Self> {
        let index = device_index(name)?;
        let output = command(IP)
            .args(["-o", "-4", "addr", "show", "dev", name, "scope", "global"])
            .stdout(Stdio::piped())
            .output()
            .ok()?;
        let text = std::str::from_utf8(&output.stdout).ok()?;
        let mut words = text.split_ascii_whitespace();
        words.find(|w| *w == "inet")?;
        let ip = words.next()?.split('/').next()?.parse().ok()?;
        Some(Self { name, index, ip })
    }
    fn present(self) -> bool {
        Self::read(self.name) == Some(self)
    }
}

// A private table is selected only for sockets bound to the test interface.
// In particular the LAN's default route, DNS and saved netifd files never change.
const RULE: [&str; 6] = ["pref", "10777", "oif", TEMP, "lookup", "49193"];
fn ip(args: &[&str]) -> bool {
    command(IP)
        .arg("-4")
        .args(args)
        .status()
        .is_ok_and(|s| s.success())
}

// The socket directory belongs to root and is private to networkd. A
// volatile ownership marker survives a service restart, never a reboot.
const MARKER: &str = "/var/run/elysium/dial-rule";
pub(crate) fn recover_rule() {
    if !fs::symlink_metadata(MARKER).is_ok_and(|m| m.is_file() && m.len() == 0) {
        return;
    }
    // Match all attributes, including the output device, even when detached.
    if ip(&[&["rule", "del"][..], &RULE].concat())
        || command(IP)
            .args(["-4", "rule", "show", "pref", "10777"])
            .stdout(Stdio::piped())
            .output()
            .is_ok_and(|out| out.status.success() && out.stdout.is_empty())
    {
        let _ = fs::remove_file(MARKER);
    }
}

#[derive(Default)]
struct Session {
    child: Option<Child>,
    rule: bool,
}

impl Session {
    fn dial(&mut self, device: &str, options: String) -> Result<(), Outcome> {
        if device_index(TEMP).is_some() {
            return Err(Outcome::Error);
        }
        let mut cmd = command("/usr/sbin/pppd");
        cmd.args([
            "nodetach",
            "noauth",
            "nodefaultroute",
            "nopersist",
            "maxfail",
            "1",
            "ifname",
            TEMP,
            "ip-up-script",
            "/bin/true",
            "ip-down-script",
            "/bin/true",
            "lcp-echo-interval",
            "2",
            "lcp-echo-failure",
            "3",
            "mtu",
            "1492",
            "mru",
            "1492",
            "file",
            "/proc/self/fd/0",
            "plugin",
            "pppoe.so",
        ])
        .arg(format!("nic-{device}"))
        .stdin(Stdio::piped());
        supervised(&mut cmd);
        let mut child = cmd.spawn().map_err(|_| Outcome::Error)?;
        let pipe = child.stdin.take();
        self.child = Some(child);
        pipe.ok_or(Outcome::Error)?
            .write_all(options.as_bytes())
            .map_err(|_| Outcome::Error)
    }
    fn running(&mut self) -> bool {
        self.child
            .as_mut()
            .is_some_and(|c| matches!(c.try_wait(), Ok(None)))
    }
    fn route(&mut self) -> Result<(), Outcome> {
        let rules = command(IP)
            .args(["-4", "rule", "show"])
            .stdout(Stdio::piped())
            .output()
            .map_err(|_| Outcome::Error)?;
        if !rules.status.success()
            || String::from_utf8_lossy(&rules.stdout).lines().any(|l| {
                l.starts_with("10777:")
                    || l.split_ascii_whitespace()
                        .any(|w| w == "49193" || w == TEMP)
            })
        {
            return Err(Outcome::Error);
        }
        if !ip(&["route", "add", "default", "dev", TEMP, "table", "49193"]) {
            return Err(Outcome::Error);
        }
        fs::File::create_new(MARKER).map_err(|_| Outcome::Error)?;
        self.rule = ip(&[&["rule", "add"][..], &RULE].concat());
        if self.rule {
            Ok(())
        } else {
            let _ = fs::remove_file(MARKER);
            Err(Outcome::Error)
        }
    }
    fn stop(&mut self) -> bool {
        if self.rule {
            recover_rule();
            self.rule = fs::symlink_metadata(MARKER).is_ok();
        }
        if let Some(mut child) = self.child.take() {
            if matches!(child.try_wait(), Ok(None)) {
                // An unreaped child retains its PID. Give pppd time to send PADT.
                unsafe {
                    libc::kill(child.id() as i32, libc::SIGTERM);
                }
                let end = Instant::now() + Duration::from_secs(3);
                while Instant::now() < end && matches!(child.try_wait(), Ok(None)) {
                    sleep(TICK)
                }
                let _ = child.kill();
            }
            let _ = child.wait();
        }
        // Kernel automatically removes the device-bound route on link deletion.
        !self.rule && device_index(TEMP).is_none()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn checked_state() -> State {
        State {
            view: ProbeStatus {
                stable_hardware_id: "port-A".into(),
                phase: Phase::Finished,
                outcome: Outcome::Verified,
                primary_online: true,
                restored: true,
                ..Default::default()
            },
            grant: Some(Grant {
                original: Link {
                    name: PRIMARY,
                    index: 10,
                    ip: Ipv4Addr::new(192, 0, 2, 1),
                },
                port: 3,
                login: Sha256::digest(b"fixture").into(),
                finished: Instant::now(),
            }),
            cancelled: false,
        }
    }

    #[test]
    fn permit_is_one_use_and_bound_to_the_successful_session() {
        let job = Probe(Arc::new(Mutex::new(checked_state())));
        assert!((1..=120).contains(&job.status(None).unwrap().permit_seconds));
        let grant = job.state().take_grant("port-A").unwrap();
        let link = grant.original;
        assert!(grant.matches(Some(3), Some(link), "fixture"));
        assert!(!grant.matches(Some(4), Some(link), "fixture"));
        assert!(!grant.matches(Some(3), Some(link), "different"));
        assert!(!grant.matches(Some(3), Some(Link { index: 11, ..link }), "fixture"));
        assert!(!grant.matches(
            Some(3),
            Some(Link {
                ip: Ipv4Addr::new(192, 0, 2, 2),
                ..link
            }),
            "fixture"
        ));
        assert_eq!(job.status(None).unwrap().permit_seconds, 0);
        assert!(job.state().take_grant("port-A").is_none());
    }

    #[test]
    fn stale_or_unsafe_permits_cannot_enable_another_session() {
        let mut state = checked_state();
        state.grant.as_mut().unwrap().finished -= VALID_FOR;
        assert!(state.take_grant("port-A").is_none());
        let mut state = checked_state();
        assert!(state.take_grant("port-B").is_none());
        assert!(state.take_grant("port-A").is_none());
        for unsafe_case in 0..4 {
            let mut state = checked_state();
            match unsafe_case {
                0 => state.view.restored = false,
                1 => state.view.primary_online = false,
                2 => state.view.outcome = Outcome::Rejected,
                _ => state.view.phase = Phase::Restoring,
            }
            assert!(state.take_grant("port-A").is_none());
        }
    }

    #[test]
    fn login_pipe_escapes_option_delimiters() {
        assert_eq!(
            login_options("foo \"bar", "x\\y #2").unwrap(),
            "user \"foo \\\"bar\"\npassword \"x\\\\y #2\"\n"
        );
        assert!(login_options("foo\nfile bad", "ok").is_none());
        assert!(login_options("ok", "\0").is_none());
        assert!(!valid_device("-bad value"));
    }
}
