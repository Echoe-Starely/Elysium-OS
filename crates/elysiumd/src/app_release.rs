//! GitHub releases for native apps. The repository identifies a source, never a trust anchor.
//! The installed OS key authenticates the exact JSON bytes before any fields are used.
use super::{STATE, trusted_file};
use crate::system_update_bundle::hex_sha256;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const MAGIC: &[u8; 8] = b"ELYAPP2\n";
const LEGACY_MAGIC: &[u8; 8] = b"ELYAPP1\n";
const APP_API: u32 = 1;
const HEADER: usize = MAGIC.len() + 64;
const MAX_DESCRIPTOR: usize = 16 * 1024;
const MAX_LISTING: usize = 256 * 1024;
const API: &str = "https://api.github.com/repos/";
const MAX_COUNTER: u64 = (1 << 53) - 1;
const MAX_REDIRECTS: usize = 4;
const MAX_URL: usize = 4096;
const TRAILER: usize = MAX_URL + 32;
const INVALID: &str = "invalid_release";
const SIGNATURE: &str = "invalid_signature";
const UNAVAILABLE: &str = "source_unavailable";
const DOWNLOAD: &str = "download_failed";
const WORLD_PROXY: &str = "socks5h://127.0.0.1:17890";
const PROXY_UNAVAILABLE: &str = "world_proxy_unavailable";
pub(crate) const CANCELLED: &str = "update_cancelled";

fn check_cancel(cancel: &AtomicBool) -> Result<(), &'static str> {
    if cancel.load(Ordering::Acquire) {
        Err(CANCELLED)
    } else {
        Ok(())
    }
}

fn cancelled_sleep(delay: Duration, cancel: &AtomicBool) -> Result<(), &'static str> {
    let until = Instant::now() + delay;
    loop {
        check_cancel(cancel)?;
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(());
        }
        thread::sleep(left.min(Duration::from_millis(25)));
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Release {
    pub(crate) app: String,
    pub(crate) repository: String,
    #[serde(rename = "minOs")]
    pub(crate) min_os: u64,
    pub(crate) api: u32,
    pub(crate) counter: u64,
    pub(crate) version: String,
    pub(crate) bytes: u64,
    pub(crate) sha256: String,
}

// Stable app versions have three canonical decimal components. Keep the
// anti-replay counter separate: repackaging 1.0.0 cannot make it an update.
pub(super) fn version(value: &str) -> Result<[u32; 3], &'static str> {
    let mut parts = value.split('.');
    let mut out = [0; 3];
    for number in &mut out {
        let part = parts.next().ok_or(INVALID)?;
        if part.is_empty()
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|c| c.is_ascii_digit())
        {
            return Err(INVALID);
        }
        *number = part.parse().map_err(|_| INVALID)?;
    }
    if parts.next().is_some() {
        return Err(INVALID);
    }
    Ok(out)
}

// The only signed v1 releases were the two r1276 installation probes.
// Recognize these exact payloads as baseline, never reinterpret other v1
// os constraints as minimums.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Legacy {
    app: String,
    repository: String,
    os: u64,
    counter: u64,
    version: String,
    bytes: u64,
    sha256: String,
}

fn baseline(json: &[u8]) -> Result<Release, &'static str> {
    let old: Legacy = serde_json::from_slice(json).map_err(|_| INVALID)?;
    let (size, hash) = match old.app.as_str() {
        "chat" => (
            593920,
            "e9e45d8b4d309c9b0b3afabf5d6900c5f77e72f2da7cd62394cc8089249c5603",
        ),
        "world" => (
            20083704,
            "a3c49de65066d0f23bbcbb20aa7d9473ca927027873bb4e9d8bedf4780ce1dc6",
        ),
        _ => return Err(INVALID),
    };
    if old.os != 1276
        || old.counter != 1
        || old.version != "1.0.0-r1276.1"
        || old.bytes != size
        || old.sha256 != hash
    {
        return Err("incompatible_os");
    }
    Ok(Release {
        app: old.app,
        repository: old.repository,
        min_os: old.os,
        api: APP_API,
        counter: old.counter,
        version: "1.0.0".into(),
        bytes: old.bytes,
        sha256: old.sha256,
    })
}

pub(crate) fn repository(input: &str) -> Option<String> {
    if !input.is_ascii() || input.len() > 168 {
        return None;
    }
    let lower = input.to_ascii_lowercase();
    let slug = lower.strip_prefix("https://github.com/").unwrap_or(&lower);
    let slug = slug.strip_suffix('/').unwrap_or(slug);
    let (owner, name) = slug.split_once('/')?;
    let name = name.strip_suffix(".git").unwrap_or(name);
    if owner.is_empty()
        || owner.len() > 39
        || owner.starts_with('-')
        || owner.ends_with('-')
        || owner.contains("--")
        || !owner
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        || matches!(name, "" | "." | "..")
        || name.ends_with(".git")
        || name.len() > 100
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    {
        return None;
    }
    Some(format!("{owner}/{name}"))
}

fn max_bytes(app: &str) -> Result<u64, &'static str> {
    match app {
        "world" => Ok(64 * 1024 * 1024),
        "chat" => Ok(16 * 1024 * 1024),
        _ => Err(INVALID),
    }
}

impl Release {
    fn validate(&self) -> Result<(), &'static str> {
        if repository(&self.repository).as_deref() != Some(self.repository.as_str())
            || self.min_os == 0
            || self.api == 0
            || !(1..=MAX_COUNTER).contains(&self.counter)
            || !(1..=max_bytes(&self.app)?).contains(&self.bytes)
            || version(&self.version).is_err()
            || self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return Err(INVALID);
        }
        Ok(())
    }
}

fn verify(
    data: &[u8],
    key: &VerifyingKey,
    app: &str,
    repo: &str,
    os: u64,
) -> Result<Release, &'static str> {
    if data.len() <= HEADER
        || data.len() > MAX_DESCRIPTOR
        || !(data.starts_with(MAGIC) || data.starts_with(LEGACY_MAGIC))
    {
        return Err(INVALID);
    }
    let json = &data[HEADER..];
    let signature = Signature::from_slice(&data[MAGIC.len()..HEADER]).map_err(|_| SIGNATURE)?;
    let mut message = data[..MAGIC.len()].to_vec();
    message.extend_from_slice(json);
    key.verify_strict(&message, &signature)
        .map_err(|_| SIGNATURE)?;
    // serde structs can also deserialize positional arrays. Require a named JSON object.
    if !json.trim_ascii_start().starts_with(b"{") {
        return Err(INVALID);
    }
    let release: Release = if data.starts_with(LEGACY_MAGIC) {
        baseline(json)?
    } else {
        serde_json::from_slice(json).map_err(|_| INVALID)?
    };
    release.validate()?;
    if release.app != app || release.repository != repo {
        return Err(INVALID);
    }
    if os < release.min_os || (release.api != APP_API && !(release.api == 2 && release.min_os >= 1283)) {
        return Err("incompatible_os");
    }
    Ok(release)
}

pub(super) fn allowed_url(url: &str) -> bool {
    if url.len() > MAX_URL
        || !url
            .bytes()
            .all(|c| c.is_ascii_graphic() && !matches!(c, b'"' | b'\\' | b'#'))
    {
        return false;
    }
    // An exact authority also excludes credentials, ports, encoded hosts and subdomain tricks.
    matches!(
        url.strip_prefix("https://")
            .and_then(|rest| rest.split_once('/')),
        Some((
            "github.com"
                | "release-assets.githubusercontent.com"
                | "objects.githubusercontent.com"
                | "github-releases.githubusercontent.com",
            _
        ))
    )
}

enum Reply {
    Body(Vec<u8>),
    Redirect(String),
    Missing,
}

// curl reports the resolved location without following it. Separate metadata from
// arbitrary binary data by curl's byte count, never by searching the body for headers.
fn trailer(data: &[u8], limit: usize) -> Result<(usize, &[u8], &[u8]), &'static str> {
    let end = data.iter().rposition(|&b| b == b'\n').ok_or(UNAVAILABLE)?;
    let size = std::str::from_utf8(&data[end + 1..])
        .map_err(|_| UNAVAILABLE)?
        .parse::<usize>()
        .map_err(|_| UNAVAILABLE)?;
    let status = end.checked_sub(4).ok_or(UNAVAILABLE)?;
    if size > limit || size >= status || data[size] != b'\n' || data[status] != b'\n' {
        return Err(UNAVAILABLE);
    }
    Ok((size, &data[size + 1..status], &data[status + 1..end]))
}

fn decode(mut data: Vec<u8>, limit: usize) -> Result<Reply, &'static str> {
    let (size, location, status) = trailer(&data, limit)?;
    match status {
        b"200" if size > 0 => {
            data.truncate(size);
            Ok(Reply::Body(data))
        }
        b"404" => Ok(Reply::Missing),
        b"301" | b"302" | b"303" | b"307" | b"308" => {
            let url = std::str::from_utf8(location).map_err(|_| UNAVAILABLE)?;
            if !allowed_url(url) {
                return Err("source_redirect");
            }
            Ok(Reply::Redirect(url.to_owned()))
        }
        b"403" => Err("source_denied"),
        b"429" => Err("source_limited"),
        b"408" => Err("source_timeout"),
        b"500" | b"502" | b"503" | b"504" => Err("source_server"),
        _ => Err(UNAVAILABLE),
    }
}

// curl writes headers before the body with --dump-header -. Strip only those
// headers at the start, never search inside the binary for HTTP delimiters.
// Early transport errors may have only a write-out trailer and no response.
fn response_status(reader: &mut impl BufRead) -> io::Result<Option<u16>> {
    let mut headers = reader.take(128 * 1024);
    let mut line = Vec::new();
    loop {
        if headers.fill_buf()?.first() != Some(&b'H') {
            return Ok(None);
        }
        line.clear();
        headers.read_until(b'\n', &mut line)?;
        let status = line
            .strip_prefix(b"HTTP/1.")
            .and_then(|rest| rest.split(|&b| b == b' ').nth(1))
            .and_then(|code| std::str::from_utf8(code).ok())
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or(io::ErrorKind::InvalidData)?;
        loop {
            line.clear();
            if headers.read_until(b'\n', &mut line)? == 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if line == b"\r\n" || line == b"\n" {
                break;
            }
        }
        if !(100..200).contains(&status) {
            return Ok(Some(status));
        }
    }
}

fn read_output(
    input: impl Read,
    limit: usize,
    offset: usize,
    progress: Option<&mut dyn FnMut(u64)>,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, &'static str> {
    check_cancel(cancel)?;
    let mut reader = BufReader::with_capacity(16 * 1024, input);
    let cap = limit + TRAILER + 1;
    let mut output = Vec::new();
    output.try_reserve_exact(cap).map_err(|_| UNAVAILABLE)?;
    if let Some(report) = progress {
        let status = response_status(&mut reader).map_err(|_| UNAVAILABLE)?;
        let payload = status == Some(if offset == 0 { 200 } else { 206 });
        let mut next = Instant::now();
        loop {
            check_cancel(cancel)?;
            let chunk = reader.fill_buf().map_err(|_| UNAVAILABLE)?;
            if chunk.is_empty() {
                break;
            }
            if chunk.len() >= cap - output.len() {
                return Err(UNAVAILABLE);
            }
            let n = chunk.len();
            output.extend_from_slice(chunk);
            reader.consume(n);
            // The final write-out trailer is not part of the download. Count
            // only the unambiguous prefix until curl attests the body length.
            if payload && output.len() > TRAILER && Instant::now() >= next {
                report((offset + output.len() - TRAILER) as u64);
                next = Instant::now() + Duration::from_millis(200);
            }
        }
    } else {
        reader
            .take(cap as u64)
            .read_to_end(&mut output)
            .map_err(|_| UNAVAILABLE)?;
        check_cancel(cancel)?;
        if output.len() == cap {
            return Err(UNAVAILABLE);
        }
    }
    Ok(output)
}

pub(super) fn curl_command(
    url: &str,
    limit: usize,
    remaining: Duration,
    offset: usize,
    progress: bool,
) -> Command {
    transfer_command(url, limit, remaining, offset, progress, true)
}

pub(super) fn transfer_command(
    url: &str,
    limit: usize,
    remaining: Duration,
    offset: usize,
    progress: bool,
    via_world: bool,
) -> Command {
    let mut command = stream_command(url, limit, remaining, offset, progress, via_world);
    command.args(["--write-out", if offset == 0 {
        "\\n%{redirect_url}\\n%{http_code}\\n%{size_download}"
    } else {
        "\\n%header{content-range}\\n%{http_code}\\n%{size_download}"
    }]);
    command
}

pub(super) fn stream_command(
    url: &str,
    limit: usize,
    remaining: Duration,
    offset: usize,
    progress: bool,
    via_world: bool,
) -> Command {
    // App downloads use World. OS maintenance can also retry directly.
    let mut command = Command::new("/usr/bin/curl");
    command.args([
        "--disable",
        "--silent",
        "--fail",
        "--globoff",
        "--proxy",
        if via_world { WORLD_PROXY } else { "" },
        "--noproxy",
        if via_world { "" } else { "*" },
        "--proto",
        "=https",
        "--disallow-username-in-url",
        "--cacert",
        "/etc/ssl/certs/ca-certificates.crt",
        "--http1.1",
        "--connect-timeout",
        "12",
        "--max-time",
        &remaining.as_secs().max(1).to_string(),
        "--max-filesize",
        &limit.to_string(),
    ]);
    if url.starts_with(API) && url.contains("/releases/assets/") {
        command.args(["--header", "Accept: application/octet-stream"]);
    }
    if progress {
        command.args(["--dump-header", "-"]);
    }
    if offset > 0 {
        command.args(["--range", &format!("{offset}-")]);
    }
    command.args([
        "--speed-limit",
        "1024",
        "--speed-time",
        "45",
        "--config",
        "-",
    ]);
    command
}

fn request(
    url: &str,
    limit: usize,
    remaining: Duration,
    offset: usize,
    progress: Option<&mut dyn FnMut(u64)>,
    cancel: &AtomicBool,
) -> Result<(Option<i32>, Vec<u8>), &'static str> {
    check_cancel(cancel)?;
    run_command(
        curl_command(url, limit, remaining, offset, progress.is_some()),
        url,
        limit,
        offset,
        progress,
        cancel,
    )
}

fn run_command(
    mut command: Command,
    url: &str,
    limit: usize,
    offset: usize,
    progress: Option<&mut dyn FnMut(u64)>,
    cancel: &AtomicBool,
) -> Result<(Option<i32>, Vec<u8>), &'static str> {
    check_cancel(cancel)?;
    let mut child = command
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| UNAVAILABLE)?;
    let mut stdin = child.stdin.take().ok_or(UNAVAILABLE)?;
    let stdout = child.stdout.take().ok_or(UNAVAILABLE)?;
    let child = Arc::new(Mutex::new(child));
    let finished = Arc::new(AtomicBool::new(false));
    thread::scope(|scope| {
        let watcher_child = Arc::clone(&child);
        let watcher_finished = Arc::clone(&finished);
        let watcher = scope.spawn(move || {
            while !watcher_finished.load(Ordering::Acquire) {
                if cancel.load(Ordering::Acquire) {
                    if let Ok(mut child) = watcher_child.lock() {
                        let _ = child.kill();
                    }
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        });
        let result = (|| {
            writeln!(stdin, "url = \"{url}\"").map_err(|_| UNAVAILABLE)?;
            drop(stdin);
            read_output(stdout, limit, offset, progress, cancel)
        })();
        finished.store(true, Ordering::Release);
        let _ = watcher.join();
        let mut child: std::sync::MutexGuard<'_, Child> = child.lock().map_err(|_| UNAVAILABLE)?;
        let exit = child.wait().map_err(|_| UNAVAILABLE)?;
        check_cancel(cancel)?;
        Ok((exit.code(), result?))
    })
}

fn curl(
    url: &str,
    limit: usize,
    remaining: Duration,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, &'static str> {
    let (code, output) = request(
        url,
        limit,
        remaining.min(Duration::from_secs(18)),
        0,
        None,
        cancel,
    )?;
    curl_result(code, output)
}

// --max-filesize (63) can preempt --fail (22) on large error pages.
// Accept only the empty 4xx/5xx trailer, never a partial body.
fn curl_result(code: Option<i32>, output: Vec<u8>) -> Result<Vec<u8>, &'static str> {
    let http_error = matches!(
        output.as_slice(),
        [
            b'\n',
            b'\n',
            b'4' | b'5',
            b'0'..=b'9',
            b'0'..=b'9',
            b'\n',
            b'0'
        ]
    );
    match code {
        Some(0) => Ok(output),
        Some(22 | 63) if http_error => Ok(output),
        Some(6) => Err("source_dns"),
        Some(7 | 97) => Err(PROXY_UNAVAILABLE),
        Some(16 | 18 | 52 | 55 | 56 | 92) => Err("source_connect"),
        Some(28) => Err("source_timeout"),
        Some(35 | 58 | 60 | 77 | 83 | 90 | 91) => Err("source_tls"),
        _ => Err(UNAVAILABLE),
    }
}

pub(super) fn fetch(
    mut url: String,
    limit: usize,
    budget: Duration,
    cancel: &AtomicBool,
    mut transfer: impl FnMut(&str, usize, Duration) -> Result<Vec<u8>, &'static str>,
) -> Result<Vec<u8>, &'static str> {
    check_cancel(cancel)?;
    let deadline = Instant::now() + budget;
    // Only retry a small, read-only descriptor transfer. Share the original
    // deadline and one retry across every redirect. Never replay an install.
    let mut can_retry =
        limit == MAX_DESCRIPTOR && (url.ends_with(".elyrel") || url.starts_with(API));
    let mut redirects = 0;
    loop {
        check_cancel(cancel)?;
        // API URLs are constructed here, never taken from JSON or a redirect.
        if !(allowed_url(&url) || (redirects == 0 && url.starts_with(API))) {
            return Err("source_redirect");
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("source_timeout");
        }
        let reply = transfer(&url, limit, remaining).and_then(|bytes| decode(bytes, limit));
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("source_timeout");
        }
        match reply {
            Ok(Reply::Body(body)) => return Ok(body),
            Ok(Reply::Redirect(target)) if redirects < MAX_REDIRECTS => {
                redirects += 1;
                url = target;
            }
            Ok(Reply::Redirect(_)) => return Err("source_redirect"),
            Ok(Reply::Missing)
                if url.starts_with("https://github.com/") || url.starts_with(API) =>
            {
                return Err("no_release");
            }
            Ok(Reply::Missing) => return Err(UNAVAILABLE),
            Err("source_dns" | "source_connect" | "source_timeout" | "source_server")
                if can_retry && left >= Duration::from_millis(1250) =>
            {
                can_retry = false;
                cancelled_sleep(Duration::from_millis(250), cancel)?;
            }
            Err(error) => return Err(error),
        }
    }
}

// The API is an index only. Never follow a URL from its JSON. The device key
// still authenticates the descriptor, including the repository and payload hash.
#[derive(Deserialize)]
pub(super) struct Listing {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}
#[derive(Deserialize)]
struct Asset {
    id: u64,
    name: String,
    state: String,
    size: u64,
}

impl Listing {
    pub(super) fn system_asset(&self, name: &str, limit: u64) -> Result<(u64, u64), &'static str> {
        self.asset(name, limit).map(|a| (a.id, a.size))
    }

    fn asset(&self, name: &str, limit: u64) -> Result<&Asset, &'static str> {
        let mut matches = self.assets.iter().filter(|a| a.name == name);
        let asset = matches.next().ok_or(INVALID)?;
        if self.draft
            || self.prerelease
            || self.tag_name.is_empty()
            || matches.next().is_some()
            || asset.state != "uploaded"
            || asset.id == 0
            || !(1..=limit).contains(&asset.size)
        {
            return Err(INVALID);
        }
        Ok(asset)
    }
}

fn asset_url(repo: &str, id: u64) -> String {
    format!("{API}{repo}/releases/assets/{id}")
}

// Keep one verified descriptor per app in memory. Both check and installation
// independently read the current asset IDs. A replacement has a new GitHub ID.
struct Cached {
    id: u64,
    data: Vec<u8>,
    received: Instant,
}
#[derive(Default)]
pub(crate) struct DescriptorCache(Mutex<Option<Cached>>);

impl DescriptorCache {
    fn read(&self, asset: &Asset) -> Option<Vec<u8>> {
        self.0
            .lock()
            .ok()?
            .as_ref()
            .filter(|c| {
                c.id == asset.id
                    && c.data.len() as u64 == asset.size
                    && c.received.elapsed() < Duration::from_secs(300)
            })
            .map(|c| c.data.clone())
    }

    fn resolve(
        &self,
        listing: &Listing,
        key: &VerifyingKey,
        app: &str,
        repo: &str,
        os: u64,
        get: impl FnOnce(u64) -> Result<Vec<u8>, &'static str>,
    ) -> Result<(Release, u64), &'static str> {
        let desc = listing.asset(&format!("elysium-{app}.elyrel"), MAX_DESCRIPTOR as u64)?;
        let package = listing.asset(&format!("elysium-{app}.elyapp"), max_bytes(app)?)?;
        if desc.id == package.id {
            return Err(INVALID);
        }
        let prior = self.read(desc);
        let fresh = prior.is_none();
        let data = match prior {
            Some(data) => data,
            None => get(desc.id)?,
        };
        if data.len() as u64 != desc.size {
            return Err(INVALID);
        }
        let release = verify(&data, key, app, repo, os)?;
        if release.bytes != package.size || listing.tag_name != format!("v{}", release.version) {
            return Err("release_changed");
        }
        if fresh {
            *self.0.lock().map_err(|_| UNAVAILABLE)? = Some(Cached {
                id: desc.id,
                data,
                received: Instant::now(),
            });
        }
        Ok((release, package.id))
    }
}

pub(crate) fn check(
    app: &str,
    repo: &str,
    os: u64,
    cancel: &AtomicBool,
) -> Result<(Release, Option<u64>), &'static str> {
    static WORLD: DescriptorCache = DescriptorCache(Mutex::new(None));
    static CHAT: DescriptorCache = DescriptorCache(Mutex::new(None));
    let cache = match app {
        "world" => &WORLD,
        "chat" => &CHAT,
        _ => return Err(INVALID),
    };
    let repo = repository(repo).ok_or(INVALID)?;
    let bytes: [u8; 32] = trusted_file(&Path::new(STATE).join("public-key.bin"), 32)
        .map_err(|_| SIGNATURE)?
        .try_into()
        .map_err(|_| SIGNATURE)?;
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| SIGNATURE)?;
    let listing = fetch(
        format!("{API}{repo}/releases/latest"),
        MAX_LISTING,
        Duration::from_secs(14),
        cancel,
        |url, limit, remaining| curl(url, limit, remaining, cancel),
    );
    let descriptor = |url| {
        fetch(
            url,
            MAX_DESCRIPTOR,
            Duration::from_secs(45),
            cancel,
            |url, limit, remaining| curl(url, limit, remaining, cancel),
        )
    };
    match listing {
        Ok(data) => {
            let listing: Listing = serde_json::from_slice(&data).map_err(|_| INVALID)?;
            cache
                .resolve(&listing, &key, app, &repo, os, |id| {
                    descriptor(asset_url(&repo, id))
                })
                .map(|(r, id)| (r, Some(id)))
        }
        Err(
            "source_dns" | "source_connect" | "source_timeout" | "source_server" | "source_limited"
            | "source_denied" | "no_release",
        ) => {
            // Public repositories also expose a stable web route when the
            // anonymous API is unreachable or has exhausted its quota.
            let data = descriptor(format!(
                "https://github.com/{repo}/releases/latest/download/elysium-{app}.elyrel"
            ))?;
            verify(&data, &key, app, &repo, os).map(|r| (r, None))
        }
        Err(e) => Err(e),
    }
}
pub(super) fn checked_payload(release: &Release, data: Vec<u8>) -> Result<Vec<u8>, &'static str> {
    if data.len() as u64 != release.bytes || hex_sha256(&data) != release.sha256 {
        return Err(DOWNLOAD);
    }
    Ok(data)
}

fn package_budget(size: u64) -> Duration {
    // Allow a slow but progressing 16 KiB/s link and cap the whole chain.
    Duration::from_secs((size.div_ceil(16 * 1024) + 90).clamp(180, 1800))
}

fn package_hop(
    limit: usize,
    remaining: Duration,
    cancel: &AtomicBool,
    mut request: impl FnMut(usize, Duration) -> Result<(Option<i32>, Vec<u8>), &'static str>,
) -> Result<Vec<u8>, &'static str> {
    let until = Instant::now() + remaining;
    let mut prefix = Vec::new();
    let mut retries = 0;
    loop {
        check_cancel(cancel)?;
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(DOWNLOAD);
        }
        let offset = prefix.len();
        let (code, mut raw) = request(offset, left)?;
        if offset == 0 && code == Some(0) {
            return Ok(raw); // Normal complete transfer or allowlisted redirect.
        }
        let retry = matches!(code, Some(6 | 7 | 16 | 18 | 28 | 52 | 55 | 56 | 92));
        if !retry && code != Some(0) {
            return curl_result(code, raw);
        }
        if !raw.is_empty() {
            let (size, range, status) = trailer(&raw, limit - offset)?;
            if size == 0 && retry && status == b"000" {
                // A connect timeout delivered no bytes. Keep the current offset.
            } else {
                if offset == 0 {
                    if status != b"200" || !range.is_empty() {
                        return Err(DOWNLOAD);
                    }
                } else if status != b"206"
                    || range != format!("bytes {offset}-{}/{limit}", limit - 1).as_bytes()
                {
                    return Err(DOWNLOAD);
                }
                raw.truncate(size);
                if offset == 0 {
                    prefix = raw;
                } else {
                    prefix.try_reserve(size).map_err(|_| DOWNLOAD)?;
                    prefix.extend_from_slice(&raw);
                }
            }
        }
        if !retry {
            if prefix.len() != limit {
                return Err(DOWNLOAD);
            }
            // Only the complete body goes through the usual decoder and digest check.
            write!(prefix, "\n\n200\n{limit}").map_err(|_| DOWNLOAD)?;
            return Ok(prefix);
        }
        if retries >= 4 || prefix.len() >= limit {
            return Err(DOWNLOAD);
        }
        let delay = Duration::from_millis(250 << retries);
        if until.saturating_duration_since(Instant::now()) <= delay {
            return Err(DOWNLOAD);
        }
        cancelled_sleep(delay, cancel)?;
        retries += 1;
    }
}

// Only a signed, fully verified payload can enter the installer. Offsets
// never survive the current hop, a job retry, a restart or a new release.
pub(crate) fn download(
    release: &Release,
    asset_id: Option<u64>,
    cancel: &AtomicBool,
    mut report: impl FnMut(u64),
) -> Result<Vec<u8>, &'static str> {
    check_cancel(cancel)?;
    release.validate()?;
    let url = match asset_id {
        Some(id) => asset_url(&release.repository, id),
        None => format!(
            "https://github.com/{}/releases/latest/download/elysium-{}.elyapp",
            release.repository, release.app
        ),
    };
    let body = fetch(
        url,
        release.bytes as usize,
        package_budget(release.bytes),
        cancel,
        |url, limit, remaining| {
            package_hop(limit, remaining, cancel, |offset, left| {
                if offset > 0 {
                    report(offset as u64);
                }
                request(url, limit - offset, left, offset, Some(&mut report), cancel)
            })
        },
    )?;
    if body.len() as u64 == release.bytes {
        report(release.bytes);
    }
    Ok(body)
}

pub(super) fn public_kit(id:&str,repo:&str)->Result<Vec<u8>, &'static str>{
    let repo=repository(repo).ok_or(INVALID)?;
    let cancel=AtomicBool::new(false);
    fetch(format!("https://github.com/{repo}/releases/latest/download/elysium-{id}.elypkg"),
          super::app_platform::LIMIT,Duration::from_secs(180),&cancel,
          |url,limit,remaining|curl(url,limit,remaining,&cancel))
}

#[cfg(test)]
#[path = "app_release_tests.rs"]
mod tests;
