//! Isolated client-side API-to-network timing. Credentials arrive only on stdin.
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Input {
    kind: String,
    stable_hardware_id: String,
    cookie: String,
    csrf: String,
    nonce: String,
}

fn request(
    address: SocketAddr,
    header: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<Value, &'static str> {
    let mut stream = TcpStream::connect_timeout(&address, timeout).map_err(|_| "connect")?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|_| "timeout")?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|_| "timeout")?;
    stream.write_all(header.as_bytes()).map_err(|_| "send")?;
    stream.write_all(body).map_err(|_| "send")?;
    let mut bytes = Vec::new();
    stream
        .take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| "read")?;
    if bytes.len() > 65536 {
        return Err("response_limit");
    }
    let split = bytes
        .windows(4)
        .position(|v| v == b"\r\n\r\n")
        .ok_or("response_headers")?;
    if !bytes.starts_with(b"HTTP/1.1 200 ") && !bytes.starts_with(b"HTTP/1.0 200 ") {
        return Err("http_status");
    }
    serde_json::from_slice(&bytes[split + 4..]).map_err(|_| "response_json")
}

fn probe(address: SocketAddr, nonce: &str, timeout: Duration) -> Result<Value, &'static str> {
    let header = format!(
        "GET /cgi-bin/echo?{nonce} HTTP/1.0\r\nHost: elysium-fixture.example.org\r\nConnection: close\r\n\r\n"
    );
    let value = request(address, &header, &[], timeout)?;
    if value["nonce"] != nonce || value["peer"] != "10.70.1.100" || value["peerDevice"] != "ppp0" {
        return Err("wrong_path");
    }
    Ok(value)
}

fn run() -> Result<Value, &'static str> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(16385)
        .read_to_end(&mut bytes)
        .map_err(|_| "input")?;
    if bytes.len() > 16384 {
        return Err("input_limit");
    }
    let input: Input = serde_json::from_slice(&bytes).map_err(|_| "invalid_input")?;
    let token = |s: &str| {
        s.len() == 43
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    };
    if !input
        .cookie
        .strip_prefix("elysium_session=")
        .is_some_and(token)
        || !token(&input.csrf)
        || input.stable_hardware_id.len() > 256
        || input.nonce.len() != 32
        || !input.nonce.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("invalid_input");
    }
    let (path, body) = match input.kind.as_str() {
        "configure" => (
            "/api/v1/network/change/connection",
            json!({"profile":{"stableHardwareId":input.stable_hardware_id,"connection":{"type":"pppoe","username":"elysium-fixture","password":"fixture-only-secret"}}}),
        ),
        "reconnect" => (
            "/api/v1/network/uplinks/reconnect",
            json!({"stableHardwareId":input.stable_hardware_id}),
        ),
        _ => return Err("invalid_operation"),
    };
    let body = serde_json::to_vec(&body).map_err(|_| "encode")?;
    let header = format!(
        "POST {path} HTTP/1.1\r\nHost: 10.0.11.11\r\nOrigin: http://10.0.11.11\r\nCookie: {}\r\nX-Elysium-CSRF: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        input.cookie,
        input.csrf,
        body.len()
    );
    let start = Instant::now();
    let response = request(
        "10.0.11.11:80".parse().unwrap(),
        &header,
        &body,
        Duration::from_secs(10),
    )?;
    let accepted = start.elapsed().as_micros();
    let address: SocketAddr = "198.18.0.10:18080".parse().unwrap();
    let mut failed_probes = Vec::new();
    let ipv4 = loop {
        let attempt_start = start.elapsed().as_micros();
        match probe(address, &input.nonce, Duration::from_millis(75)) {
            Ok(value) => break value,
            Err(stage) if failed_probes.len() < 64 => {
                failed_probes.push(json!({
                    "startedMilliseconds": attempt_start as f64 / 1000.0,
                    "endedMilliseconds": start.elapsed().as_micros() as f64 / 1000.0,
                    "stage": stage,
                }));
            }
            Err(_) => {}
        }
        if start.elapsed() > Duration::from_secs(25) {
            return Err("ipv4_deadline");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let ipv4_time = start.elapsed().as_micros();
    let (sender, receiver) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let addresses = ("elysium-fixture.example.org", 18080)
            .to_socket_addrs()
            .ok()
            .and_then(|mut values| values.find(|a| a.is_ipv4()));
        let _ = sender.send(addresses);
    });
    let resolved = receiver
        .recv_timeout(Duration::from_secs(3))
        .map_err(|_| "dns_deadline")?
        .ok_or("dns")?;
    if resolved != address {
        return Err("dns_address");
    }
    let http = probe(resolved, &input.nonce, Duration::from_secs(2))?;
    let usable = start.elapsed().as_micros();
    Ok(
        json!({"status":"PASS","kind":input.kind,"acceptedMilliseconds":accepted as f64/1000.0,
        "ipv4UsableMilliseconds":ipv4_time as f64/1000.0,"usableMilliseconds":usable as f64/1000.0,
        "ipv4ToDnsProbeMilliseconds":(usable-ipv4_time) as f64/1000.0,"http":http,"ipv4Http":ipv4,
        "failedIpv4Probes":failed_probes,
        "transactionId":response.get("change").and_then(|c| c.get("transactionId")),
        "scope":"client CLOCK_MONOTONIC API request through DNS and PPP-translated HTTP; browser click not measured"}),
    )
}

fn main() {
    match run() {
        Ok(value) => println!("{value}"),
        Err(stage) => {
            println!("{}", json!({"status":"FAILED","stage":stage}));
            std::process::exit(2);
        }
    }
}
