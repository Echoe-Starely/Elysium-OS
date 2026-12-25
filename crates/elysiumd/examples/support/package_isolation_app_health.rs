//! Test-only restored elysiumd health. Setup only the jail's private loopback.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    net::TcpStream,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

fn only_loopback() -> Result<(), String> {
    let devices = fs::read_to_string("/proc/net/dev").map_err(|e| e.to_string())?;
    let names: Vec<_> = devices
        .lines()
        .filter_map(|s| s.split_once(':').map(|v| v.0.trim()))
        .collect();
    if names != ["lo"] {
        return Err("application network is not private loopback-only".into());
    }
    Ok(())
}

/// Supervisor-only setup after creating a fresh private network namespace.
/// The service inherits this network; no daemon receives setup privileges.
pub fn loopback(outer_net: &str) -> Result<Value, String> {
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu")
        || !outer_net.starts_with("net:[")
        || fs::read_link("/proc/self/ns/net")
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            == outer_net
    {
        return Err("refusing loopback setup outside private test network".into());
    }
    only_loopback()?;
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    request.ifr_name[0] = b'l' as libc::c_char;
    request.ifr_name[1] = b'o' as libc::c_char;
    if unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut request) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    unsafe {
        request.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
    }
    if unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCSIFFLAGS as _, &request) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(json!({"privateLoopbackConfigured":true}))
}

struct Application(Child);
impl Drop for Application {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl Application {
    fn start() -> Result<Self, String> {
        Command::new("/usr/sbin/elysiumd")
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("ELYSIUMD_SOURCE", "openwrt")
            .env("ELYSIUMD_BIND", "127.0.0.1:9080")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .map(Self)
            .map_err(|e| e.to_string())
    }
    fn healthy(&mut self) -> Result<Value, String> {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut last = String::new();
        while Instant::now() < deadline {
            if let Some(status) = self.0.try_wait().map_err(|e| e.to_string())? {
                return Err(format!("restored elysiumd exited: {status}"));
            }
            match health() {
                Ok(value) => {
                    verify_boundary(self.0.id())?;
                    return Ok(value);
                }
                Err(error) => last = error,
            }
            thread::sleep(Duration::from_millis(100));
        }
        Err(format!("restored application health timed out: {last}"))
    }
}

pub(super) fn verify_boundary(pid: u32) -> Result<(), String> {
    let status = fs::read_to_string(format!("/proc/{}/status", pid)).map_err(|e| e.to_string())?;
    if !status.contains("NoNewPrivs:\t1")
        || !status.contains("Seccomp:\t2")
        || !status.contains("CapEff:\t0000000000000000")
    {
        return Err("restored elysiumd escaped service privilege boundary".into());
    }
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        for line in fs::read_to_string(path)
            .map_err(|e| e.to_string())?
            .lines()
            .skip(1)
        {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() >= 4 && fields[3] == "0A" && fields[1] != "0100007F:2378" {
                return Err("unexpected restored application listener".into());
            }
        }
    }
    Ok(())
}

pub(super) fn health() -> Result<Value, String> {
    let address = "127.0.0.1:9080".parse().unwrap();
    let mut stream =
        TcpStream::connect_timeout(&address, Duration::from_secs(1)).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(1)))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:9080\r\nConnection: close\r\n\r\n")
        .map_err(|e| e.to_string())?;
    let mut response = String::new();
    stream
        .take(8193)
        .read_to_string(&mut response)
        .map_err(|e| e.to_string())?;
    if response.len() > 8192 || !response.starts_with("HTTP/1.1 200 ") {
        return Err("invalid restored health response".into());
    }
    let (_, body) = response
        .split_once("\r\n\r\n")
        .ok_or("health response has no body")?;
    let value: Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
    if value["status"] != "ok"
        || value["service"] != "elysiumd"
        || value["source"] != "openwrt"
        || value["readOnly"] != true
    {
        return Err("restored health contract mismatch".into());
    }
    Ok(value)
}

pub fn verify() -> Result<Value, String> {
    only_loopback()?;
    let binary = fs::read("/usr/sbin/elysiumd").map_err(|e| e.to_string())?;
    if format!("{:x}", Sha256::digest(&binary))
        != "af37eb563358c233ea75b67129cf39bdcffe11eb2f1a8f024138297d0dd01f37"
    {
        return Err("unapproved restored application fixture".into());
    }
    let mut first = Application::start()?;
    let before = first.healthy()?;
    first.0.kill().map_err(|e| e.to_string())?;
    first.0.wait().map_err(|e| e.to_string())?;
    if TcpStream::connect_timeout(&"127.0.0.1:9080".parse().unwrap(), Duration::from_secs(1))
        .is_ok()
    {
        return Err("terminated application still accepts connections".into());
    }
    let mut restarted = Application::start()?;
    let after = restarted.healthy()?;
    if before != after {
        return Err("restored health changed after process restart".into());
    }
    Ok(
        json!({"healthBefore":before,"healthAfter":after,"healthAfterRestart":true,"terminatedListenerClosed":true,
        "loopbackOnly":true,"noCapabilities":true,"seccomp":true}),
    )
}
