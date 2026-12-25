use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use serde::Serialize;
#[cfg(target_os = "linux")]
use std::collections::BTreeSet;
#[cfg(target_os = "linux")]
use std::io::{ErrorKind, Read, Write};
#[cfg(target_os = "linux")]
use std::net::{SocketAddr, TcpListener, TcpStream};

const WAIT_LIMIT: Duration = Duration::from_secs(180);

#[cfg(target_os = "linux")]
const CLONE_NEWNET: i32 = 0x4000_0000;

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn unshare(flags: i32) -> i32;
}

#[cfg(target_os = "linux")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClientResult {
    schema_version: u8,
    test_only: bool,
    kind: &'static str,
    source_address: String,
    target: String,
    requested_connections: usize,
    completed_connections: usize,
    wan1_connections: usize,
    wan2_connections: usize,
}

#[cfg(target_os = "linux")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionResult {
    schema_version: u8,
    test_only: bool,
    kind: &'static str,
    source_address: String,
    target: String,
    initial_endpoint: String,
    existing_connection_survived_primary_loss: bool,
    existing_connection_error: Option<String>,
    new_connection_after_primary_loss_endpoint: String,
    new_connection_after_primary_recovery_endpoint: String,
}

#[cfg(target_os = "linux")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EndpointResult {
    schema_version: u8,
    test_only: bool,
    kind: &'static str,
    endpoint: String,
    listen_address: String,
    accepted_connections: usize,
    observed_source_addresses: Vec<String>,
}

fn main() {
    if let Err(message) = run() {
        eprintln!("OpenWrt multi-uplink traffic probe failed: {message}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    if arguments.first().map(String::as_str) == Some("--isolated") {
        return run_isolated(&arguments[1..]);
    }
    run_parent(&arguments)
}

fn run_parent(arguments: &[String]) -> Result<(), String> {
    validate_arguments(arguments)?;
    let interface = match arguments[0].as_str() {
        "client" | "session-client" => &arguments[1],
        "endpoint" | "session-endpoint" => &arguments[2],
        _ => return Err(usage()),
    };
    let pid_path = &arguments[arguments.len() - 1];
    let control_paths = match arguments[0].as_str() {
        "client" | "endpoint" | "session-endpoint" => &arguments[arguments.len() - 3..],
        "session-client" => &arguments[arguments.len() - 5..],
        _ => return Err(usage()),
    };
    for path in control_paths {
        let _ = fs::remove_file(path);
    }

    let executable = std::env::current_exe()
        .map_err(|error| format!("cannot resolve the traffic probe executable: {error}"))?;
    let mut child = Command::new(executable)
        .arg("--isolated")
        .args(arguments)
        .stdin(Stdio::null())
        .spawn()
        .map_err(|error| format!("cannot start the isolated process: {error}"))?;

    let result = (|| {
        wait_for_file(Path::new(pid_path), WAIT_LIMIT)?;
        let pid = fs::read_to_string(pid_path)
            .map_err(|error| format!("cannot read isolated process pid: {error}"))?;
        run_command("ip", &["link", "set", interface, "netns", pid.trim()])?;
        let status = child
            .wait()
            .map_err(|error| format!("cannot wait for isolated process: {error}"))?;
        if !status.success() {
            return Err(format!("isolated process exited with {status}"));
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(not(target_os = "linux"))]
fn run_isolated(_arguments: &[String]) -> Result<(), String> {
    Err("the isolated traffic probe requires Linux".to_owned())
}

#[cfg(target_os = "linux")]
fn run_isolated(arguments: &[String]) -> Result<(), String> {
    validate_arguments(arguments)?;
    // SAFETY: this test-only process is root inside an ephemeral QEMU guest and
    // requests only a private network namespace for itself.
    if unsafe { unshare(CLONE_NEWNET) } != 0 {
        return Err(format!(
            "cannot create a private network namespace: {}",
            std::io::Error::last_os_error()
        ));
    }
    let pid_path = &arguments[arguments.len() - 1];
    fs::write(pid_path, format!("{}\n", std::process::id()))
        .map_err(|error| format!("cannot publish isolated process pid: {error}"))?;

    match arguments[0].as_str() {
        "client" => run_client(arguments),
        "session-client" => run_session_client(arguments),
        "endpoint" | "session-endpoint" => run_endpoint(arguments),
        _ => Err(usage()),
    }
}

#[cfg(target_os = "linux")]
fn run_client(arguments: &[String]) -> Result<(), String> {
    let interface = &arguments[1];
    let source_address = &arguments[2];
    let gateway = &arguments[3];
    let target = arguments[4]
        .parse::<SocketAddr>()
        .map_err(|_| "target must be an IPv4 socket address".to_owned())?;
    let connection_count = arguments[5]
        .parse::<usize>()
        .map_err(|_| "connection count must be numeric".to_owned())?;
    let ready_path = &arguments[6];
    let release_path = &arguments[7];

    configure_namespace_interface(interface, source_address)?;
    run_command(
        "ip",
        &["route", "add", "default", "via", gateway, "dev", interface],
    )?;

    let mut held_connections = Vec::with_capacity(connection_count);
    let mut wan1_connections = 0usize;
    let mut wan2_connections = 0usize;
    for index in 0..connection_count {
        let mut stream = TcpStream::connect_timeout(&target, Duration::from_secs(5))
            .map_err(|error| format!("connection {index} to {target} failed: {error}"))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|error| format!("cannot set read timeout: {error}"))?;
        stream
            .write_all(format!("elysium-traffic-{index}\n").as_bytes())
            .map_err(|error| format!("connection {index} write failed: {error}"))?;
        let mut response = [0u8; 5];
        stream
            .read_exact(&mut response)
            .map_err(|error| format!("connection {index} response failed: {error}"))?;
        match &response {
            b"wan1\n" => wan1_connections += 1,
            b"wan2\n" => wan2_connections += 1,
            _ => return Err(format!("connection {index} returned an unknown endpoint")),
        }
        held_connections.push(stream);
    }

    fs::write(ready_path, format!("{}\n", held_connections.len()))
        .map_err(|error| format!("cannot publish traffic readiness: {error}"))?;
    wait_for_file(Path::new(release_path), WAIT_LIMIT)?;

    serde_json::to_writer(
        std::io::stdout(),
        &ClientResult {
            schema_version: 1,
            test_only: true,
            kind: "client",
            source_address: source_address.clone(),
            target: target.to_string(),
            requested_connections: connection_count,
            completed_connections: held_connections.len(),
            wan1_connections,
            wan2_connections,
        },
    )
    .map_err(|error| format!("cannot serialize client result: {error}"))?;
    println!();
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_session_client(arguments: &[String]) -> Result<(), String> {
    let interface = &arguments[1];
    let source_address = &arguments[2];
    let gateway = &arguments[3];
    let target = arguments[4]
        .parse::<SocketAddr>()
        .map_err(|_| "target must be an IPv4 socket address".to_owned())?;
    let ready_path = &arguments[5];
    let primary_down_path = &arguments[6];
    let primary_down_ready_path = &arguments[7];
    let primary_restored_path = &arguments[8];

    configure_namespace_interface(interface, source_address)?;
    run_command(
        "ip",
        &["route", "add", "default", "via", gateway, "dev", interface],
    )?;

    let (mut existing_stream, initial_endpoint) = connect_and_identify(target, "initial-session")?;
    fs::write(ready_path, format!("{initial_endpoint}\n"))
        .map_err(|error| format!("cannot publish session readiness: {error}"))?;

    wait_for_file(Path::new(primary_down_path), WAIT_LIMIT)?;
    let existing_probe = exchange_endpoint_tag(&mut existing_stream, "existing-after-loss");
    let (existing_connection_survived_primary_loss, existing_connection_error) =
        match existing_probe {
            Ok(_) => (true, None),
            Err(error) => (false, Some(error)),
        };
    let (_, new_connection_after_primary_loss_endpoint) =
        connect_and_identify(target, "new-after-loss")?;
    fs::write(
        primary_down_ready_path,
        format!("{new_connection_after_primary_loss_endpoint}\n"),
    )
    .map_err(|error| format!("cannot publish primary-loss result: {error}"))?;

    wait_for_file(Path::new(primary_restored_path), WAIT_LIMIT)?;
    let (_, new_connection_after_primary_recovery_endpoint) =
        connect_and_identify(target, "new-after-recovery")?;

    serde_json::to_writer(
        std::io::stdout(),
        &SessionResult {
            schema_version: 1,
            test_only: true,
            kind: "session-client",
            source_address: source_address.clone(),
            target: target.to_string(),
            initial_endpoint,
            existing_connection_survived_primary_loss,
            existing_connection_error,
            new_connection_after_primary_loss_endpoint,
            new_connection_after_primary_recovery_endpoint,
        },
    )
    .map_err(|error| format!("cannot serialize session result: {error}"))?;
    println!();
    Ok(())
}

#[cfg(target_os = "linux")]
fn connect_and_identify(target: SocketAddr, label: &str) -> Result<(TcpStream, String), String> {
    let mut stream = TcpStream::connect_timeout(&target, Duration::from_secs(5))
        .map_err(|error| format!("connection '{label}' to {target} failed: {error}"))?;
    let endpoint = exchange_endpoint_tag(&mut stream, label)?;
    Ok((stream, endpoint))
}

#[cfg(target_os = "linux")]
fn exchange_endpoint_tag(stream: &mut TcpStream, label: &str) -> Result<String, String> {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|error| format!("cannot set '{label}' read timeout: {error}"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|error| format!("cannot set '{label}' write timeout: {error}"))?;
    stream
        .write_all(format!("elysium-{label}\n").as_bytes())
        .map_err(|error| format!("'{label}' write failed: {error}"))?;
    let mut response = [0u8; 5];
    stream
        .read_exact(&mut response)
        .map_err(|error| format!("'{label}' response failed: {error}"))?;
    match &response {
        b"wan1\n" => Ok("wan1".to_owned()),
        b"wan2\n" => Ok("wan2".to_owned()),
        _ => Err(format!("'{label}' returned an unknown endpoint")),
    }
}

#[cfg(target_os = "linux")]
fn run_endpoint(arguments: &[String]) -> Result<(), String> {
    let keep_serving_connections = arguments[0] == "session-endpoint";
    let endpoint = &arguments[1];
    let interface = &arguments[2];
    let interface_address = &arguments[3];
    let service_address = &arguments[4];
    let listen_address = arguments[5]
        .parse::<SocketAddr>()
        .map_err(|_| "listen address must be an IPv4 socket address".to_owned())?;
    let ready_path = &arguments[6];
    let release_path = &arguments[7];

    configure_namespace_interface(interface, interface_address)?;
    run_command("ip", &["addr", "add", service_address, "dev", "lo"])?;
    let listener = TcpListener::bind(listen_address)
        .map_err(|error| format!("cannot bind endpoint {endpoint}: {error}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|error| format!("cannot set endpoint nonblocking mode: {error}"))?;
    fs::write(ready_path, "ready\n")
        .map_err(|error| format!("cannot publish endpoint readiness: {error}"))?;

    let mut observed_sources = BTreeSet::new();
    let mut accepted_connections = 0usize;
    let mut held_connections = Vec::new();
    while !Path::new(release_path).exists() {
        match listener.accept() {
            Ok((mut stream, peer)) => {
                observed_sources.insert(peer.ip().to_string());
                accepted_connections += 1;
                if keep_serving_connections {
                    let endpoint_tag = endpoint.clone();
                    thread::spawn(move || {
                        let mut request = [0u8; 128];
                        loop {
                            let received = match stream.read(&mut request) {
                                Ok(0) | Err(_) => return,
                                Ok(received) => received,
                            };
                            if received > 0
                                && stream
                                    .write_all(format!("{endpoint_tag}\n").as_bytes())
                                    .is_err()
                            {
                                return;
                            }
                        }
                    });
                } else {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .map_err(|error| format!("cannot set endpoint read timeout: {error}"))?;
                    let mut request = [0u8; 128];
                    let received = stream
                        .read(&mut request)
                        .map_err(|error| format!("cannot read endpoint request: {error}"))?;
                    if received == 0 {
                        return Err("endpoint received an empty connection".to_owned());
                    }
                    stream
                        .write_all(format!("{endpoint}\n").as_bytes())
                        .map_err(|error| format!("cannot write endpoint response: {error}"))?;
                    held_connections.push(stream);
                }
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => return Err(format!("endpoint accept failed: {error}")),
        }
    }

    serde_json::to_writer(
        std::io::stdout(),
        &EndpointResult {
            schema_version: 1,
            test_only: true,
            kind: "endpoint",
            endpoint: endpoint.clone(),
            listen_address: listen_address.to_string(),
            accepted_connections,
            observed_source_addresses: observed_sources.into_iter().collect(),
        },
    )
    .map_err(|error| format!("cannot serialize endpoint result: {error}"))?;
    println!();
    Ok(())
}

#[cfg(target_os = "linux")]
fn configure_namespace_interface(interface: &str, address: &str) -> Result<(), String> {
    wait_for_interface(interface, WAIT_LIMIT)?;
    run_command("ip", &["link", "set", "lo", "up"])?;
    run_command("ip", &["link", "set", interface, "up"])?;
    run_command("ip", &["addr", "add", address, "dev", interface])
}

#[cfg(target_os = "linux")]
fn wait_for_interface(interface: &str, limit: Duration) -> Result<(), String> {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        let visible = Command::new("ip")
            .args(["link", "show", "dev", interface])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        if visible {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(format!(
        "timed out waiting for interface {interface} inside the private network namespace"
    ))
}

fn validate_arguments(arguments: &[String]) -> Result<(), String> {
    let valid = match arguments.first().map(String::as_str) {
        Some("client") => {
            arguments.len() == 9
                && !arguments[1].is_empty()
                && arguments[2].contains('/')
                && arguments[4].parse::<std::net::SocketAddr>().is_ok()
                && arguments[5]
                    .parse::<usize>()
                    .ok()
                    .is_some_and(|count| count >= 20)
        }
        Some("session-client") => {
            arguments.len() == 10
                && !arguments[1].is_empty()
                && arguments[2].contains('/')
                && arguments[4].parse::<std::net::SocketAddr>().is_ok()
        }
        Some("endpoint") | Some("session-endpoint") => {
            arguments.len() == 9
                && matches!(arguments[1].as_str(), "wan1" | "wan2")
                && !arguments[2].is_empty()
                && arguments[3].contains('/')
                && arguments[4].contains('/')
                && arguments[5].parse::<std::net::SocketAddr>().is_ok()
        }
        _ => false,
    };
    let control_path_count = if arguments.first().map(String::as_str) == Some("session-client") {
        5
    } else {
        3
    };
    if !valid
        || arguments[arguments.len() - control_path_count..]
            .iter()
            .any(|path| !path.starts_with("/tmp/"))
    {
        return Err(usage());
    }
    Ok(())
}

fn wait_for_file(path: &Path, limit: Duration) -> Result<(), String> {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if path.exists() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(format!("timed out waiting for {}", path.display()))
}

fn run_command(program: &str, arguments: &[&str]) -> Result<(), String> {
    let output = Command::new(program)
        .args(arguments)
        .output()
        .map_err(|error| format!("cannot run {program}: {error}"))?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "{program} {} failed: {}",
        arguments.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

fn usage() -> String {
    "usage: openwrt-multi-uplink-traffic-probe client <interface> <address/prefix> <gateway> <target-ip:port> <connections> <ready-path> <release-path> <pid-path> | session-client <interface> <address/prefix> <gateway> <target-ip:port> <ready-path> <primary-down-path> <primary-down-ready-path> <primary-restored-path> <pid-path> | <endpoint|session-endpoint> <wan1|wan2> <interface> <address/prefix> <service-address/prefix> <listen-ip:port> <ready-path> <release-path> <pid-path>".to_owned()
}
