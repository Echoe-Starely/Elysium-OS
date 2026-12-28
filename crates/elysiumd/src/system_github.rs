//! Public Elysium OS releases from the fixed GitHub repository.
//
//! Release metadata and update bundles remain trusted only after the existing
//! signed bundle checks. GitHub is a transport source and no credential is
//! stored or accepted by the system updater.
use super::download::{Attempt, Route};
use super::*;
use std::io::BufRead;
use std::process::Stdio;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

const REPO: &str = "https://api.github.com/repos/Echoe-Starely/Elysium-OS/releases/";
const ERR: &str = "GitHub release unavailable";

fn release_api_url(url: &str) -> bool {
    let Some(path) = url.strip_prefix(REPO) else {
        return false;
    };
    path == "latest"
        || path.strip_prefix("assets/").is_some_and(|id| {
            id.parse::<u64>()
                .is_ok_and(|n| n > 0 && n.to_string() == id)
        })
}

fn config(url: &str) -> Result<String, &'static str> {
    if !(release_api_url(url) || app_release::allowed_url(url)) {
        return Err(ERR);
    }
    Ok(format!("url = \"{url}\"\n"))
}

fn network() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, ERR)
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, ERR)
}

fn github_command(
    route: Route,
    url: &str,
    limit: usize,
    remaining: Duration,
    offset: Option<u64>,
) -> std::process::Command {
    let world = route == Route::World;
    let mut cmd = match offset {
        Some(n) => app_release::stream_command(url, limit, remaining, n as usize, true, world),
        None => app_release::transfer_command(url, limit, remaining, 0, false, world),
    };
    if world {
        cmd.args(["--connect-timeout", "6", "--speed-time", "15"]);
    }
    cmd
}

// Drain stdout while supervising this particular curl process. Pausing, changing
// route or cancelling must interrupt DNS, SOCKS negotiation and a stalled body too.
fn transfer<T: Send>(
    attempt: &Attempt<'_>,
    url: &str,
    limit: usize,
    remaining: Duration,
    offset: Option<u64>,
    consume: impl FnOnce(std::process::ChildStdout) -> io::Result<T> + Send,
) -> io::Result<T> {
    let input = config(url).map_err(|_| invalid())?;
    let mut child = github_command(attempt.route, url, limit, remaining, offset)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    if child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .is_err()
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(network());
    }
    let stdout = child.stdout.take().unwrap();
    std::thread::scope(|scope| {
        let reader = scope.spawn(move || consume(stdout));
        while !reader.is_finished() {
            if attempt.interrupted() {
                let _ = child.kill();
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let result = reader.join().unwrap_or_else(|_| Err(invalid()));
        if result.is_err() {
            let _ = child.kill();
        }
        let status = child.wait()?;
        let value = result?;
        if !status.success() {
            return Err(network());
        }
        Ok(value)
    })
}

fn get(url: String, limit: usize, download: &Download) -> io::Result<Vec<u8>> {
    download.transfer(|attempt| {
        let budget = if attempt.route == Route::World { 7 } else { 12 };
        app_release::fetch(
            url.clone(),
            limit,
            Duration::from_secs(budget),
            &AtomicBool::new(false),
            |url, limit, time| {
                if attempt.interrupted() {
                    return Err(ERR);
                }
                transfer(attempt, url, limit, time, None, |out| {
                    let mut bytes = Vec::new();
                    let cap = limit + 8192;
                    out.take(cap as u64 + 1).read_to_end(&mut bytes)?;
                    if bytes.len() > cap {
                        return Err(invalid());
                    }
                    Ok(bytes)
                })
                .map_err(|_| ERR)
            },
        )
        .map_err(|e| {
            if e == "source_redirect" {
                invalid()
            } else {
                network()
            }
        })
    })
}

fn asset(id: u64) -> String {
    format!("{REPO}assets/{id}")
}

pub(super) fn discover(download: &Download) -> io::Result<(Vec<u8>, app_release::Listing)> {
    let listing: app_release::Listing =
        serde_json::from_slice(&get(format!("{REPO}latest"), 256 * 1024, download)?)
            .map_err(|_| refused(ERR))?;
    let (id, size) = listing
        .system_asset("current.elyrel", 16 * 1024 + 76)
        .map_err(|_| refused(ERR))?;
    let header = get(asset(id), 16 * 1024 + 76, download)?;
    if header.len() as u64 != size {
        return Err(refused(ERR));
    }
    Ok((header, listing))
}

pub(super) fn select(
    listing: &app_release::Listing,
    release: &bundle::ReleaseHeader,
) -> io::Result<u64> {
    let name = format!(
        "Elysium-OS-x86-64-r{}-Single-Update.elyupd",
        release.manifest.release_counter
    );
    let (id, size) = listing
        .system_asset(&name, bundle::MAX_BUNDLE_BYTES)
        .map_err(|_| refused(ERR))?;
    let (header, _) = listing
        .system_asset("current.elyrel", 16 * 1024 + 76)
        .map_err(|_| refused(ERR))?;
    if size != release.bundle_bytes || id == header {
        return Err(refused(ERR));
    }
    Ok(id)
}

// curl follows no redirects. Never append until the origin has confirmed
// exactly which bytes it is serving, including the signed artifact's size.
fn headers(reader: &mut impl BufRead, offset: u64, size: u64) -> io::Result<Reply> {
    let mut input = reader.take(128 * 1024);
    let mut line = String::new();
    loop {
        line.clear();
        if input.read_line(&mut line)? == 0 {
            return Err(network());
        }
        let mut fields = line.split_ascii_whitespace();
        if !matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
            return Err(invalid());
        }
        let status = fields
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(invalid)?;
        let mut location = None;
        let mut range = None;
        let mut length = None;
        loop {
            line.clear();
            if input.read_line(&mut line)? == 0 {
                return Err(network());
            }
            if line == "\r\n" || line == "\n" {
                break;
            }
            let (key, value) = line.split_once(':').ok_or_else(invalid)?;
            let slot = if key.eq_ignore_ascii_case("location") {
                &mut location
            } else if key.eq_ignore_ascii_case("content-range") {
                &mut range
            } else if key.eq_ignore_ascii_case("content-length") {
                &mut length
            } else {
                continue;
            };
            if slot.replace(value.trim().to_string()).is_some() {
                return Err(invalid());
            }
        }
        if (100..200).contains(&status) {
            continue;
        }
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            return location
                .filter(|url| app_release::allowed_url(url))
                .map(Reply::Redirect)
                .ok_or_else(invalid);
        }
        let start = match status {
            200 if range.is_none() => 0,
            206 if offset > 0 && range == Some(format!("bytes {offset}-{}/{size}", size - 1)) => {
                offset
            }
            400..=599 => return Err(network()),
            _ => return Err(invalid()),
        };
        if let Some(n) = length
            && n.parse::<u64>().ok() != Some(size - start)
        {
            return Err(invalid());
        }
        return Ok(Reply::Body(start));
    }
}

enum Reply {
    Redirect(String),
    Body(u64),
}

fn receive(
    out: impl Read,
    file: &mut File,
    size: u64,
    offset: u64,
    attempt: &Attempt<'_>,
) -> io::Result<Option<String>> {
    let mut input = io::BufReader::new(out);
    let mut pos = match headers(&mut input, offset, size)? {
        Reply::Redirect(url) => {
            // Small HTML redirect bodies do not count towards progress.
            if io::copy(&mut input.take(65537), &mut io::sink())? > 65536 {
                return Err(invalid());
            }
            return Ok(Some(url));
        }
        Reply::Body(n) => n,
    };
    if attempt.interrupted() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    if pos != offset {
        file.set_len(pos)?;
    }
    file.seek(SeekFrom::Start(pos))?;
    attempt.record(pos);
    let mut buffer = vec![0u8; 128 * 1024];
    loop {
        if attempt.interrupted() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let n = input.read(&mut buffer).map_err(|_| network())?;
        if n == 0 {
            break;
        }
        if n as u64 > size - pos {
            return Err(invalid());
        }
        file.write_all(&buffer[..n])?;
        pos += n as u64;
        attempt.record(pos);
    }
    if pos != size {
        return Err(network());
    }
    Ok(None)
}

pub(super) fn download(id: u64, file: &mut File, size: u64, download: &Download) -> io::Result<()> {
    download.transfer(|attempt| {
        let offset = file.metadata()?.len();
        if offset == size {
            return Ok(());
        }
        if offset > size {
            return Err(invalid());
        }
        // Obtain a fresh CDN location on every resume and after a route change.
        let mut url = asset(id);
        for _ in 0..=4 {
            if attempt.interrupted() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let next = transfer(
                attempt,
                &url,
                size as usize,
                Duration::from_secs(3 * 3600),
                Some(offset),
                |out| receive(out, file, size, offset, attempt),
            )?;
            match next {
                None => return Ok(()),
                Some(target) => url = target,
            }
        }
        Err(invalid())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_asset_redirect_and_resume_use_only_the_selected_proxy_setting() {
        let cdn =
            "https://release-assets.githubusercontent.com/github-production-release-asset/file";
        for (url, offset) in [
            (format!("{REPO}latest"), None),
            (asset(1), None),
            (asset(2), Some(0)),
            (cdn.to_owned(), Some(4096)),
        ] {
            for (route, proxy, exclude) in [
                (Route::World, "socks5h://127.0.0.1:17890", ""),
                (Route::Direct, "", "*"),
            ] {
                let cmd = github_command(route, &url, 8192, Duration::from_secs(15), offset);
                let args: Vec<_> = cmd.get_args().map(|arg| arg.to_str().unwrap()).collect();
                let values = |key: &str| {
                    args.windows(2)
                        .filter(|pair| pair[0] == key)
                        .map(|pair| pair[1])
                        .collect::<Vec<_>>()
                };
                assert_eq!(values("--proxy"), [proxy]);
                assert_eq!(values("--noproxy"), [exclude]);
                if offset == Some(4096) {
                    assert_eq!(values("--range"), ["4096-"]);
                }
            }
        }
    }

    #[test]
    fn public_releases_use_only_the_fixed_api_and_https_redirects() {
        assert_eq!(
            config(&format!("{REPO}latest")).unwrap(),
            format!("url = \"{REPO}latest\"\n")
        );
        assert_eq!(
            config(&asset(42)).unwrap(),
            format!("url = \"{}\"\n", asset(42))
        );
        for url in [
            "https://api.github.com/repos/other/app/releases/latest",
            "https://api.github.com.evil.test/test",
            "https://github.com/test\\nredirect",
        ] {
            assert!(config(url).is_err());
        }
        let cdn =
            "https://release-assets.githubusercontent.com/github-production-release-asset/a?s=1";
        assert!(config(cdn).is_ok());
        let valid = format!("HTTP/1.1 302 Found\r\nLocation: {cdn}\r\n\r\n");
        assert!(matches!(
            headers(&mut valid.as_bytes(), 0, 100),
            Ok(Reply::Redirect(_))
        ));
        assert!(
            headers(
                &mut b"HTTP/1.1 302 Found\r\nLocation: https://example.org/abc\r\n\r\n".as_slice(),
                0,
                100
            )
            .is_err()
        );
    }
    #[test]
    fn manual_switch_resumes_the_partial_file_on_the_new_route() {
        let d = Download::new();
        d.begin(6);
        let path = std::env::temp_dir().join(format!("elysium-switch-{}", std::process::id()));
        let mut file = File::create_new(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        let mut routes = Vec::new();
        d.transfer(|a| {
            let offset = file.metadata()?.len();
            routes.push((a.route, offset));
            if routes.len() == 1 {
                let result = receive(
                    &b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nabc"[..],
                    &mut file,
                    6,
                    offset,
                    a,
                );
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
                assert!(d.control(DownloadControl::SwitchToDirect));
                return Err(network());
            }
            receive(
                &b"HTTP/1.1 206 OK\r\nContent-Range: bytes 3-5/6\r\n\r\ndef"[..],
                &mut file,
                6,
                offset,
                a,
            )?;
            Ok(())
        })
        .unwrap();
        assert_eq!(routes, [(Route::World, 0), (Route::Direct, 3)]);
        let mut bytes = vec![];
        file.rewind().unwrap();
        file.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"abcdef");
    }

    #[test]
    fn resume_requires_exact_range_or_complete_restart() {
        let d = Download::new();
        d.begin(6);
        let path = std::env::temp_dir().join(format!("elysium-range-{}", std::process::id()));
        let mut file = File::create_new(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        file.write_all(b"abc").unwrap();
        d.transfer(|a| {
            for range in ["bytes 1-5/6", "bytes 3-6/7", "bytes 3-4/6", "bytes 4-5/6"] {
                let msg = format!("HTTP/1.1 206 OK\r\nContent-Range: {range}\r\n\r\nbad");
                assert!(receive(msg.as_bytes(), &mut file, 6, 3, a).is_err());
                assert_eq!(file.metadata()?.len(), 3);
            }
            receive(
                &b"HTTP/1.1 206 OK\r\nContent-Range: bytes 3-5/6\r\n\r\ndef"[..],
                &mut file,
                6,
                3,
                a,
            )?;
            let mut bytes = [0; 6];
            file.rewind()?;
            file.read_exact(&mut bytes)?;
            assert_eq!(&bytes, b"abcdef");
            receive(
                &b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nghijkl"[..],
                &mut file,
                6,
                3,
                a,
            )?;
            file.rewind()?;
            file.read_exact(&mut bytes)?;
            assert_eq!(&bytes, b"ghijkl");
            Ok(())
        })
        .unwrap();
    }
}
