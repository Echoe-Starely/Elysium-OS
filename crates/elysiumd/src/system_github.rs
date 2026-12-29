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
const PUBLIC: &str = "https://github.com/Echoe-Starely/Elysium-OS/releases";
const ERR: &str = "GitHub release unavailable";
const LIMITED: &str = "github_api_quota";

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
    // Inspect the API's quota headers before interpreting an HTTP error. curl
    // still follows no redirects. The CDN keeps its usual failure handling.
    if release_api_url(url) {
        cmd.arg("--no-fail");
        if offset.is_none() {
            cmd.args(["--dump-header", "-"]);
        }
    }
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

// None is reserved for an explicit rate limit on the fixed REST API.
fn get(url: String, limit: usize, download: &Download) -> io::Result<Option<Vec<u8>>> {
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
                    let mut out = io::BufReader::new(out);
                    let limited = release_api_url(url) && response_head(&mut out)?.limited();
                    let mut bytes = Vec::new();
                    let cap = limit + 8192;
                    out.take(cap as u64 + 1).read_to_end(&mut bytes)?;
                    if bytes.len() > cap {
                        return Err(invalid());
                    }
                    Ok((!limited).then_some(bytes))
                })
                .map_err(|_| ERR)?
                .ok_or(LIMITED)
            },
        )
        .map(Some)
        .or_else(|e| match e {
            LIMITED => Ok(None),
            "source_redirect" => Err(invalid()),
            _ => Err(network()),
        })
    })
}

fn asset(id: u64) -> String {
    format!("{REPO}assets/{id}")
}

pub(super) enum Index {
    Api(app_release::Listing),
    Public,
}

pub(super) fn discover(download: &Download) -> io::Result<(Vec<u8>, Index)> {
    discover_with(|url, limit| get(url, limit, download))
}

fn discover_with(
    mut fetch: impl FnMut(String, usize) -> io::Result<Option<Vec<u8>>>,
) -> io::Result<(Vec<u8>, Index)> {
    const MAX_HEADER: usize = 16 * 1024 + 76;
    if let Some(data) = fetch(format!("{REPO}latest"), 256 * 1024)? {
        let listing: app_release::Listing =
            serde_json::from_slice(&data).map_err(|_| refused(ERR))?;
        let (id, size) = listing
            .system_asset("current.elyrel", MAX_HEADER as u64)
            .map_err(|_| refused(ERR))?;
        if let Some(header) = fetch(asset(id), MAX_HEADER)? {
            if header.len() as u64 != size {
                return Err(refused(ERR));
            }
            return Ok((header, Index::Api(listing)));
        }
    }
    let url = format!("{PUBLIC}/latest/download/current.elyrel");
    let header = fetch(url, MAX_HEADER)?.ok_or_else(network)?;
    Ok((header, Index::Public))
}

pub(super) struct Asset {
    api: Option<u64>,
    public: String,
}

pub(super) fn select(index: &Index, release: &bundle::ReleaseHeader) -> io::Result<Asset> {
    // Pin the web download to the authenticated counter even if latest changes.
    let counter = release.manifest.release_counter;
    let name = format!("Elysium-OS-x86-64-r{counter}-Single-Update.elyupd");
    let public = format!("{PUBLIC}/download/r{counter}/{name}");
    let Index::Api(listing) = index else {
        return Ok(Asset { api: None, public });
    };
    let (id, size) = listing
        .system_asset(&name, bundle::MAX_BUNDLE_BYTES)
        .map_err(|_| refused(ERR))?;
    let (header, _) = listing
        .system_asset("current.elyrel", 16 * 1024 + 76)
        .map_err(|_| refused(ERR))?;
    if size != release.bundle_bytes || id == header {
        return Err(refused(ERR));
    }
    Ok(Asset {
        api: Some(id),
        public,
    })
}

#[derive(Default)]
struct ResponseHead {
    status: u16,
    location: Option<String>,
    range: Option<String>,
    length: Option<String>,
    remaining: Option<String>,
}

impl ResponseHead {
    fn limited(&self) -> bool {
        self.status == 429 || (self.status == 403 && self.remaining.as_deref() == Some("0"))
    }
}

fn response_head(reader: &mut impl BufRead) -> io::Result<ResponseHead> {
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
        let mut head = ResponseHead {
            status,
            ..Default::default()
        };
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
                &mut head.location
            } else if key.eq_ignore_ascii_case("content-range") {
                &mut head.range
            } else if key.eq_ignore_ascii_case("content-length") {
                &mut head.length
            } else if key.eq_ignore_ascii_case("x-ratelimit-remaining") {
                &mut head.remaining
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
        return Ok(head);
    }
}

// Never append until the origin has confirmed exactly which bytes it is serving.
fn headers(reader: &mut impl BufRead, offset: u64, size: u64) -> io::Result<Reply> {
    let head = response_head(reader)?;
    if head.limited() {
        return Ok(Reply::Limited);
    }
    let ResponseHead {
        status,
        location,
        range,
        length,
        ..
    } = head;
    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        return location
            .filter(|url| app_release::allowed_url(url))
            .map(Reply::Redirect)
            .ok_or_else(invalid);
    }
    let start = match status {
        200 if range.is_none() => 0,
        206 if offset > 0 && range == Some(format!("bytes {offset}-{}/{size}", size - 1)) => offset,
        400..=599 => return Err(network()),
        _ => return Err(invalid()),
    };
    if let Some(n) = length
        && n.parse::<u64>().ok() != Some(size - start)
    {
        return Err(invalid());
    }
    Ok(Reply::Body(start))
}

enum Reply {
    Redirect(String),
    Body(u64),
    Limited,
}

enum Step {
    Done,
    Redirect(String),
    Limited,
}

fn receive(
    out: impl Read,
    file: &mut File,
    size: u64,
    offset: u64,
    attempt: &Attempt<'_>,
    reserve: u64,
) -> io::Result<Step> {
    let mut input = io::BufReader::new(out);
    let mut pos = match headers(&mut input, offset, size)? {
        reply @ (Reply::Redirect(_) | Reply::Limited) => {
            // Drain small HTML or API error bodies without recording progress.
            if io::copy(&mut input.take(65537), &mut io::sink())? > 65536 {
                return Err(invalid());
            }
            return Ok(if let Reply::Redirect(url) = reply {
                Step::Redirect(url)
            } else {
                Step::Limited
            });
        }
        Reply::Body(n) => n,
    };
    if attempt.interrupted() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    if pos != offset {
        file.set_len(pos)?;
    } else if file.metadata()?.len() != offset {
        return Err(invalid());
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
        append_sparse(file, &buffer[..n], reserve)?;
        pos += n as u64;
        attempt.record(pos);
    }
    if pos != size {
        return Err(network());
    }
    Ok(Step::Done)
}

pub(super) fn download(
    source: Asset,
    file: &mut File,
    size: u64,
    download: &Download,
    reserve: u64,
) -> io::Result<()> {
    let mut api = source.api;
    download.transfer(|attempt| {
        let offset = file.metadata()?.len();
        if offset == size {
            return Ok(());
        }
        if offset > size {
            return Err(invalid());
        }
        // Obtain a fresh CDN location on every resume and after a route change.
        let mut url = api.map(asset).unwrap_or_else(|| source.public.clone());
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
                |out| receive(out, file, size, offset, attempt, reserve),
            )?;
            match next {
                Step::Done => return Ok(()),
                Step::Redirect(target) => url = target,
                Step::Limited if release_api_url(&url) => {
                    api = None;
                    url = source.public.clone();
                }
                Step::Limited => return Err(network()),
            }
        }
        Err(invalid())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_headers_leave_the_metadata_body_and_redirect_trailer_intact() {
        let cdn =
            "https://release-assets.githubusercontent.com/github-production-release-asset/file";
        for redirect in [false, true] {
            let mut hops = 0;
            let result = app_release::fetch(
                asset(42),
                4096,
                Duration::from_secs(10),
                &AtomicBool::new(false),
                |url, _, _| {
                    hops += 1;
                    if !release_api_url(url) {
                        assert_eq!(url, cdn);
                        return Ok(b"abc\n\n200\n3".to_vec());
                    }
                    let response = if redirect {
                        format!("HTTP/1.1 302 Found\r\nLocation: {cdn}\r\n\r\n\n{cdn}\n302\n0")
                    } else {
                        "HTTP/1.1 200 OK\r\nX-RateLimit-Remaining: 0\r\n\r\nabc\n\n200\n3".into()
                    };
                    let mut reader = io::BufReader::new(response.as_bytes());
                    assert!(!response_head(&mut reader).unwrap().limited());
                    let mut rest = vec![];
                    reader.read_to_end(&mut rest).unwrap();
                    Ok(rest)
                },
            )
            .unwrap();
            assert_eq!(result, b"abc");
            assert_eq!(hops, if redirect { 2 } else { 1 });
        }
    }

    #[test]
    fn distinguish_quota_from_refusal_and_reject_ambiguous_headers() {
        for (status, extra, limited) in [
            (403, "X-RateLimit-Remaining: 0\r\n", true),
            (403, "x-ratelimit-remaining: 1\r\n", false),
            (403, "", false),
            (429, "", true),
            (500, "x-ratelimit-remaining: 0\r\n", false),
            (200, "x-ratelimit-remaining: 0\r\n", false),
        ] {
            let raw = format!("HTTP/1.1 {status} Response\r\n{extra}\r\npayload");
            let mut input = raw.as_bytes();
            assert_eq!(response_head(&mut input).unwrap().limited(), limited);
            assert_eq!(input, b"payload");
        }
        let duplicate =
            b"HTTP/1.1 403 Error\r\nX-RateLimit-Remaining: 0\r\nx-ratelimit-remaining: 4\r\n\r\n";
        assert!(response_head(&mut duplicate.as_slice()).is_err());
    }

    #[test]
    fn only_api_quota_uses_the_official_public_descriptor() {
        let latest = format!("{REPO}latest");
        let public = format!("{PUBLIC}/latest/download/current.elyrel");
        let listing = br#"{"tag_name":"r1296","prerelease":false,"draft":false,"assets":[{"id":12,"name":"current.elyrel","state":"uploaded","size":3}]}"#;
        for limited in [Some(0), Some(1), None] {
            let mut seen = Vec::new();
            let (bytes, index) = discover_with(|url, _| {
                seen.push(url);
                Ok(if limited == Some(seen.len() - 1) {
                    None
                } else if seen.len() == 1 {
                    Some(listing.to_vec())
                } else {
                    Some(b"abc".to_vec())
                })
            })
            .unwrap();
            assert_eq!(bytes, b"abc");
            assert_eq!(matches!(index, Index::Public), limited.is_some());
            let mut expected = vec![latest.clone()];
            if limited != Some(0) {
                expected.push(asset(12));
            }
            if limited.is_some() {
                expected.push(public.clone());
            }
            assert_eq!(seen, expected);
        }
        for invalid in [false, true] {
            assert!(
                discover_with(|url, _| {
                    assert_eq!(url, latest);
                    if invalid {
                        Ok(Some(b"{}".to_vec()))
                    } else {
                        Err(network())
                    }
                })
                .is_err()
            );
        }
    }

    #[test]
    fn limited_asset_does_not_overwrite_the_existing_prefix() {
        let d = Download::new();
        d.begin(6);
        let path = std::env::temp_dir().join(format!("elysium-quota-{}", std::process::id()));
        let mut file = File::create_new(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        file.write_all(b"abc").unwrap();
        d.transfer(|attempt| {
            let status = b"HTTP/1.1 403 Forbidden\r\nX-RateLimit-Remaining: 0\r\n\r\nerror";
            assert!(matches!(
                receive(status.as_slice(), &mut file, 6, 3, attempt, 0)?,
                Step::Limited
            ));
            assert_eq!(file.metadata()?.len(), 3);
            let response = b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 3-5/6\r\n\r\ndef";
            assert!(matches!(
                receive(response.as_slice(), &mut file, 6, 3, attempt, 0)?,
                Step::Done
            ));
            Ok(())
        })
        .unwrap();
        file.rewind().unwrap();
        let mut bytes = vec![];
        file.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"abcdef");
    }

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
                    0,
                );
                assert_eq!(
                    result.err().unwrap().kind(),
                    io::ErrorKind::ConnectionAborted
                );
                assert!(d.control(DownloadControl::SwitchToDirect));
                return Err(network());
            }
            receive(
                &b"HTTP/1.1 206 OK\r\nContent-Range: bytes 3-5/6\r\n\r\ndef"[..],
                &mut file,
                6,
                offset,
                a,
                0,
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
                assert!(receive(msg.as_bytes(), &mut file, 6, 3, a, 0).is_err());
                assert_eq!(file.metadata()?.len(), 3);
            }
            receive(
                &b"HTTP/1.1 206 OK\r\nContent-Range: bytes 3-5/6\r\n\r\ndef"[..],
                &mut file,
                6,
                3,
                a,
                0,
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
                0,
            )?;
            file.rewind()?;
            file.read_exact(&mut bytes)?;
            assert_eq!(&bytes, b"ghijkl");
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn sparse_download_resumes_after_a_zero_tail_and_restarts_without_old_bytes() {
        let d = Download::new();
        let size = 2 * 1024 * 1024 + 27;
        let cut = 1_000_123;
        let mut payload = vec![0; size];
        payload[11] = 13;
        payload[cut + 61] = 21;
        let path =
            std::env::temp_dir().join(format!("elysium-sparse-resume-{}", std::process::id()));
        let mut file = File::create_new(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        d.begin(size as u64);
        d.transfer(|attempt| {
            let header = format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n");
            let msg = header.as_bytes().chain(&payload[..cut]);
            let error = receive(msg, &mut file, size as u64, 0, attempt, 0)
                .err()
                .unwrap();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
            assert_eq!(file.metadata()?.len(), cut as u64);
            let range = format!(
                "HTTP/1.1 206 OK\r\nContent-Range: bytes {cut}-{}/{size}\r\n\r\n",
                size - 1
            );
            let msg = range.as_bytes().chain(&payload[cut..]);
            receive(msg, &mut file, size as u64, cut as u64, attempt, 0)?;
            assert!(file.metadata()?.blocks() * 512 < size as u64 / 2);
            let mut bytes = Vec::new();
            file.rewind()?;
            file.read_to_end(&mut bytes)?;
            assert_eq!(bytes, payload);
            // A server ignoring Range must not expose the old prefix in holes.
            file.set_len(cut as u64)?;
            bytes.fill(0);
            let msg = header.as_bytes().chain(bytes.as_slice());
            receive(msg, &mut file, size as u64, cut as u64, attempt, 0)?;
            let mut readback = Vec::new();
            file.rewind()?;
            file.read_to_end(&mut readback)?;
            assert_eq!(readback, bytes);
            Ok(())
        })
        .unwrap();
    }
}
