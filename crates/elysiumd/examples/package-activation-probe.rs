//! Disposable OpenWrt test for a versioned service managed by procd.

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    use elysiumd::package_activation::{Activation, Outcome, Service};
    use std::{env, io, path::Path};

    assert_eq!(
        env::var("ELYSIUM_ACTIVATION_GUEST").as_deref(),
        Ok("disposable-qemu")
    );
    let root = Path::new(guest::ROOT);
    guest::verify_disposable_mount()?;
    let args: Vec<_> = env::args().skip(1).collect();
    if let [mode, release] = args.as_slice()
        && mode == "serve"
    {
        return guest::serve(release);
    }

    let activation = Activation::open(&root.join("state"))?;
    let mut service = guest::Procd { pause: false };
    let outcome = match args.as_slice() {
        [mode] if mode == "initialize" => {
            match activation.active_release() {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
                Ok(_) => return Err(io::Error::other("sample already initialized")),
            }
            service.stop()?;
            service.start("v1")?;
            service.check_health("v1")?;
            activation.initialize("v1")?;
            "initialized"
        }
        [mode, release] if mode == "switch" || mode == "interrupt" => {
            guest::payload(release)?;
            service.pause = mode == "interrupt";
            match activation.switch(release, &mut service)? {
                Outcome::Activated => "activated",
                Outcome::RolledBack { cause } => {
                    assert!(cause.contains("failed its release health check"));
                    "rolledBack"
                }
            }
        }
        [mode] if mode == "boot" => {
            if activation.recover(&mut service)? {
                "recovered"
            } else {
                let active = activation.active_release()?;
                service.stop()?;
                service.start(&active)?;
                service.check_health(&active)?;
                "started"
            }
        }
        _ => return Err(io::Error::other("unknown disposable test operation")),
    };
    let active = activation.active_release()?;
    let body = guest::read_health()?;
    println!(
        "{}",
        serde_json::json!({"outcome":outcome,"active":active,"body":body})
    );
    Ok(())
}

#[cfg(target_os = "linux")]
mod guest {
    use elysiumd::{package_activation::Service, package_command::capture};
    use std::{
        fs,
        io::{self, Read, Write},
        net::{TcpListener, TcpStream},
        path::Path,
        process::Command,
        thread,
        time::{Duration, Instant},
    };

    pub(super) const ROOT: &str = "/root/elysium-activation-sample";
    const INIT: &str = "/etc/init.d/elysium-activation-sample";
    const ADDR: &str = "127.0.0.1:19191";

    pub(super) fn verify_disposable_mount() -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let root = fs::metadata(ROOT)?;
        let device = format!("{}:{}", libc::major(root.dev()), libc::minor(root.dev()));
        let matching = fs::read_dir("/sys/block")?
            .filter_map(Result::ok)
            .any(|entry| {
                let path = entry.path();
                fs::read_to_string(path.join("serial"))
                    .is_ok_and(|serial| serial.trim() == "ely-activate")
                    && fs::read_to_string(path.join("size"))
                        .is_ok_and(|size| size.trim() == "131072")
                    && fs::read_to_string(path.join("dev"))
                        .is_ok_and(|value| value.trim() == device)
            });
        if !matching || root.uid() != 0 || root.mode() & 0o7777 != 0o700 {
            return Err(io::Error::other("disposable activation test disk required"));
        }
        Ok(())
    }

    pub(super) struct Procd {
        pub(super) pause: bool,
    }

    fn command(mut command: Command) -> io::Result<Vec<u8>> {
        let output = capture(&mut command, 16_384, Duration::from_secs(5), false)
            .map_err(io::Error::other)?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "OpenWrt service command failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(output.stdout)
    }

    fn process() -> io::Result<Option<i32>> {
        let mut ubus = Command::new("/bin/ubus");
        ubus.args([
            "call",
            "service",
            "list",
            r#"{"name":"elysium-activation-sample"}"#,
        ]);
        let status: serde_json::Value = serde_json::from_slice(&command(ubus)?)?;
        let pid = status["elysium-activation-sample"]["instances"]["instance1"]["pid"].as_i64();
        pid.map(|pid| {
            i32::try_from(pid)
                .ok()
                .filter(|pid| *pid > 1)
                .ok_or_else(|| io::Error::other("invalid service process"))
        })
        .transpose()
    }

    fn wait(mut ready: impl FnMut() -> bool, error: &'static str) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            if ready() {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(100));
        }
        Err(io::Error::other(error))
    }

    impl Service for Procd {
        fn stop(&mut self) -> io::Result<()> {
            if let Some(pid) = process()? {
                let mut stop = Command::new(INIT);
                stop.arg("stop");
                command(stop)?;
                wait(
                    || !Path::new(&format!("/proc/{pid}")).exists(),
                    "original service process did not stop",
                )?;
            }
            wait(
                || TcpStream::connect(ADDR).is_err(),
                "old service still answers",
            )
        }

        fn start(&mut self, release: &str) -> io::Result<()> {
            payload(release)?;
            let mut start = Command::new(INIT);
            start.arg("start").env("ELYSIUM_SAMPLE_RELEASE", release);
            command(start)?;
            Ok(())
        }

        fn check_health(&mut self, release: &str) -> io::Result<()> {
            let expected = format!("ready {release}\n");
            wait(
                || read_health().is_ok_and(|body| body == expected),
                "sample endpoint failed its release health check",
            )?;
            if self.pause && release == "v3" {
                let marker = fs::File::create(format!("{ROOT}/before-commit"))?;
                marker.sync_all()?;
                loop {
                    thread::sleep(Duration::from_secs(1));
                }
            }
            Ok(())
        }
    }

    pub(super) fn payload(release: &str) -> io::Result<String> {
        match release {
            "v1" | "v2" | "v3" | "bad" => {
                fs::read_to_string(format!("{ROOT}/{release}/health.txt"))
            }
            _ => Err(io::Error::other("sample release is unavailable")),
        }
    }

    pub(super) fn serve(release: &str) -> io::Result<()> {
        let body = payload(release)?;
        let listener = TcpListener::bind(ADDR)?;
        for stream in listener.incoming() {
            let mut stream = stream?;
            stream.set_read_timeout(Some(Duration::from_secs(1)))?;
            stream.set_write_timeout(Some(Duration::from_secs(1)))?;
            let mut request = [0; 1024];
            if stream
                .read(&mut request)
                .is_ok_and(|size| request[..size].starts_with(b"GET /health HTTP/1."))
            {
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
            }
        }
        Ok(())
    }

    pub(super) fn read_health() -> io::Result<String> {
        let mut stream = TcpStream::connect(ADDR)?;
        stream.set_read_timeout(Some(Duration::from_millis(500)))?;
        stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
        let mut response = String::new();
        stream.take(1024).read_to_string(&mut response)?;
        response
            .strip_prefix("HTTP/1.1 200 OK\r\n")
            .and_then(|text| text.split_once("\r\n\r\n"))
            .map(|(_, body)| body.to_owned())
            .ok_or_else(|| io::Error::other("invalid sample HTTP response"))
    }
}
