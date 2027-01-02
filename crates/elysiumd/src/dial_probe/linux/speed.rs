//! An equal number of concurrent, interface-bound HTTPS transfers in both
//! rounds. Report payload over wall time, including connection setup and TLS.
use super::*;
use std::os::fd::FromRawFd;

const DOWN: u64 = 40_000_000;
const UP: u64 = 8_000_000;
const STREAMS: usize = 4;

pub(super) fn measure(
    job: &Probe,
    first: Link,
    second: Option<Link>,
) -> Result<Option<Rates>, Outcome> {
    let Some(download_mbps) = round(job, first, second, None)? else {
        return Ok(None);
    };
    // Keep both rounds comparable, also on slow WANs where a full upload
    // would time out. Reuse the first (dual) sample's upload size after
    // disconnecting the secondary.
    let baseline = job
        .state()
        .view
        .dual
        .as_ref()
        .map_or(download_mbps, |s| s.download_mbps);
    let sample = if baseline < 5.0 {
        65_536
    } else if baseline < 20.0 {
        1_000_000
    } else if baseline < 100.0 {
        2_000_000
    } else {
        UP
    };
    Ok(
        round(job, first, second, Some(sample))?.map(|upload_mbps| Rates {
            download_mbps,
            upload_mbps,
        }),
    )
}

fn round(
    job: &Probe,
    first: Link,
    second: Option<Link>,
    upload: Option<u64>,
) -> Result<Option<f64>, Outcome> {
    job.check(first)?;
    let links = [Some(first), second];
    let mut before = [0; 2];
    for (i, link) in links.iter().enumerate() {
        if let Some(link) = link {
            let Some(count) = counter(*link, upload.is_some()) else {
                return Ok(None);
            };
            before[i] = count;
        }
    }
    let mut totals = [0u64; 2];
    let mut pending = Vec::new();
    let started = Instant::now();
    for n in 0..STREAMS {
        let link = if n % 2 == 1 {
            second.unwrap_or(first)
        } else {
            first
        };
        let Ok(child) = transfer(link, upload) else {
            return Ok(None);
        };
        pending.push((link, Transfer(child)));
    }
    let mut last_finish = started;
    let mut next_check = started + Duration::from_secs(1);
    while !pending.is_empty() {
        if started.elapsed() > Duration::from_secs(if upload.is_some() { 15 } else { 11 }) {
            return Ok(None);
        }
        if job.state().cancelled {
            return Err(Outcome::Cancelled);
        }
        if device_index(PRIMARY) != Some(first.index) {
            return Err(Outcome::Displaced);
        }
        if second.is_some_and(|link| device_index(TEMP) != Some(link.index)) {
            return Err(Outcome::Rejected);
        }
        if Instant::now() >= next_check {
            job.check_internet(first)?;
            if second.is_some_and(|link| !link.present() || !reachable(TEMP)) {
                return Err(Outcome::Rejected);
            }
            next_check = Instant::now() + Duration::from_secs(1);
        }
        let mut i = 0;
        while i < pending.len() {
            let (link, worker) = &mut pending[i];
            match worker.0.try_wait() {
                Ok(None) => {
                    i += 1;
                    continue;
                }
                Err(_) => return Ok(None),
                Ok(Some(status)) => {
                    let mut text = String::new();
                    let Some(stdout) = worker.0.stdout.take() else {
                        return Ok(None);
                    };
                    if stdout.take(256).read_to_string(&mut text).is_err() {
                        return Ok(None);
                    }
                    last_finish = Instant::now();
                    let Some((count, remote)) = accepted(&text, link.ip, upload, status.code())
                    else {
                        return Ok(None);
                    };
                    if !direct_route(*link, remote) {
                        return Ok(None);
                    }
                    totals[usize::from(link.name == TEMP)] += count;
                }
            }
            pending.swap_remove(i);
        }
        if !pending.is_empty() {
            sleep(Duration::from_millis(20))
        }
    }
    for (i, link) in links.iter().enumerate() {
        if let Some(link) = link {
            if !link.present()
                || totals[i] == 0
                || !counter(*link, upload.is_some())
                    .is_some_and(|end| end.saturating_sub(before[i]) >= totals[i])
            {
                return Ok(None);
            }
        }
    }
    let bytes = totals[0] + totals[1];
    let elapsed = last_finish.duration_since(started).as_secs_f64().max(0.001);
    Ok(Some(
        (bytes as f64 * 8.0 / elapsed / 10_000.0).round() / 100.0,
    ))
}

// A TLS response alone is insufficient: local interception could produce
// a convincing response without the data crossing the requested PPP link.
fn counter(link: Link, upload: bool) -> Option<u64> {
    let metric = if upload { "tx_bytes" } else { "rx_bytes" };
    fs::read_to_string(format!("/sys/class/net/{}/statistics/{metric}", link.name))
        .ok()?
        .trim()
        .parse()
        .ok()
}

fn direct_route(link: Link, remote: Ipv4Addr) -> bool {
    let Ok(route) = command(IP)
        .args([
            "-4",
            "route",
            "get",
            &remote.to_string(),
            "from",
            &link.ip.to_string(),
            "oif",
            link.name,
        ])
        .stdout(Stdio::piped())
        .output()
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&route.stdout);
    let mut words = text.split_ascii_whitespace();
    route.status.success()
        && words.next() == Some(remote.to_string().as_str())
        && words.find(|&token| token == "dev").is_some()
        && words.next() == Some(link.name)
}

// Check the transfer's local and remote endpoints and the upload receipt.
// The server returns the number of accepted bytes as a short text response.
fn accepted(
    text: &str,
    address: Ipv4Addr,
    upload: Option<u64>,
    exit: Option<i32>,
) -> Option<(u64, Ipv4Addr)> {
    let (body, meta) = text.rsplit_once('\n')?;
    let mut fields = meta.split_ascii_whitespace();
    let code = fields.next()?.parse::<u16>().ok()?;
    let received = fields.next()?.parse::<u64>().ok()?;
    let sent = fields.next()?.parse::<u64>().ok()?;
    let local = fields.next()?.parse::<Ipv4Addr>().ok()?;
    let remote = fields.next()?.parse::<Ipv4Addr>().ok()?;
    if fields.next() != Some("8080")
        || fields.next().is_some()
        || local != address
        || code != 200
        || remote == address
        || remote.is_loopback()
        || remote.is_private()
        || remote.is_link_local()
        || matches!(
            remote.octets(),
            [0, ..] | [100, 64..=127, ..] | [198, 18..=19, ..] | [224..=255, ..]
        )
    {
        return None;
    }
    let count = match (upload, exit) {
        (Some(expected), Some(0))
            if sent == expected
                && received == body.len() as u64
                && body.trim().strip_prefix("size=")?.parse::<u64>().ok()? == expected =>
        {
            sent
        }
        (None, Some(0)) if received == DOWN => received,
        (None, Some(28)) if (1..=DOWN).contains(&received) => received,
        _ => return None,
    };
    Some((count, remote))
}

fn transfer(link: Link, upload: Option<u64>) -> std::io::Result<Child> {
    let mut cmd = command("/usr/bin/curl");
    cmd.args([
        "-q",
        "--silent",
        "--fail",
        "--ipv4",
        "--noproxy",
        "*",
        "--proto",
        "=https",
        "--connect-timeout",
        "5",
        "--max-time",
        if upload.is_some() { "12" } else { "8" },
        "--output",
        if upload.is_some() { "-" } else { "/dev/null" },
        "--write-out",
        "\n%{http_code} %{size_download} %{size_upload} %{local_ip} %{remote_ip} %{remote_port}",
        "--interface",
    ])
    .arg(format!("if!{}", link.name))
    .stdout(Stdio::piped());
    if let Some(length) = upload {
        // A private sparse memory file supplies only zero bytes to this curl.
        let fd = unsafe { libc::memfd_create(c"speed".as_ptr(), libc::MFD_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let body = unsafe { fs::File::from_raw_fd(fd) };
        body.set_len(length)?;
        cmd.stdin(body).args([
            "--max-filesize",
            "96",
            "--header",
            "Content-Type: application/octet-stream",
            "--header",
            "Expect:",
            "--data-binary",
            "@-",
            "https://speedtest.dukekunshan.edu.cn:8080/upload",
        ]);
    } else {
        cmd.arg("--max-filesize").arg(DOWN.to_string()).arg(format!(
            "https://speedtest.dukekunshan.edu.cn:8080/download?size={DOWN}"
        ));
    }
    supervised(&mut cmd);
    cmd.spawn()
}

struct Transfer(Child);
impl Drop for Transfer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn require_a_verified_payload_and_the_bound_address() {
        let addr = Ipv4Addr::new(192, 0, 2, 1);
        let remote = Ipv4Addr::new(203, 0, 113, 9);
        let decode = |data: &str, upload, code| {
            accepted(
                &format!("{data} 192.0.2.1 203.0.113.9 8080"),
                addr,
                upload,
                Some(code),
            )
        };
        assert_eq!(decode("\n200 40000000 0", None, 0), Some((DOWN, remote)));
        assert_eq!(decode("\n200 300000 0", None, 28), Some((300000, remote)));
        assert_eq!(
            decode("size=8000000\n200 12 8000000", Some(UP), 0),
            Some((UP, remote))
        );
        for data in [
            "size=7999999\n200 12 8000000",
            "\n200 0 8000000",
            "size=8000000\n302 12 8000000",
        ] {
            assert_eq!(decode(data, Some(UP), 0), None);
        }
        for endpoint in [
            "192.0.2.2 203.0.113.9 8080",
            "192.0.2.1 127.0.0.1 8080",
            "192.0.2.1 198.18.0.1 8080",
            "192.0.2.1 203.0.113.9 3128",
        ] {
            assert_eq!(
                accepted(&format!("\n200 40000000 0 {endpoint}"), addr, None, Some(0)),
                None
            );
        }
        assert_eq!((DOWN + UP) * STREAMS as u64 * 2, 384_000_000);
    }
}
