//! Static console assets share the authenticated API listener in the system image.
use super::*;
use std::fs::File;
#[cfg(target_os = "linux")]
use std::io::Read;

const ROOT: &str = "/usr/share/elysium/console";
const MAX_ASSET: u64 = 4 * 1024 * 1024;
const IMMUTABLE: &str = "private, max-age=31536000, immutable";

// Combine repeated fields without retaining an unbounded list of codings.
#[derive(Default)]
pub(super) struct AcceptEncoding {
    gzip: Option<u16>,
    identity: Option<u16>,
    wildcard: Option<u16>,
}

impl AcceptEncoding {
    pub(super) fn add(&mut self, value: &str) {
        for item in value.split(',') {
            let (coding, weight) = item.split_once(';').map_or((item, 1000), |(coding, param)| {
                (coding, quality(param).unwrap_or(0))
            });
            let coding = coding.trim();
            let slot = if coding.eq_ignore_ascii_case("gzip") {
                &mut self.gzip
            } else if coding.eq_ignore_ascii_case("identity") {
                &mut self.identity
            } else if coding == "*" {
                &mut self.wildcard
            } else {
                continue;
            };
            // A duplicate must never override an explicit refusal.
            *slot = Some(slot.unwrap_or(1000).min(weight));
        }
    }

    fn prefer_gzip(&self) -> bool {
        let weight = self.gzip.or(self.wildcard).unwrap_or(0);
        weight > 0 && weight >= self.identity.unwrap_or(0)
    }

    fn allow_identity(&self) -> bool {
        self.identity.or(self.wildcard) != Some(0)
    }
}

// HTTP qvalues have at most three fractional digits. Compare as thousandths.
fn quality(param: &str) -> Option<u16> {
    let (name, value) = param.trim().split_once('=')?;
    if !name.trim().eq_ignore_ascii_case("q") {
        return None;
    }
    let value = value.trim();
    let (whole, digits) = value.split_once('.').unwrap_or((value, ""));
    if digits.len() > 3 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let fraction = digits.parse::<u16>().unwrap_or(0);
    match whole {
        "1" if fraction == 0 => Some(1000),
        "0" => Some(fraction * 10u16.pow(3 - digits.len() as u32)),
        _ => None,
    }
}

pub(super) struct Console {
    root: File,
}

impl Console {
    pub(super) fn configured(
        source: RuntimeSource,
        authenticated: bool,
    ) -> io::Result<Option<Self>> {
        if !std::env::var("ELYSIUMD_CONSOLE").is_ok_and(|v| v == "1") {
            return Ok(None);
        }
        if source != RuntimeSource::Openwrt || !authenticated {
            return Err(io::Error::other(
                "native console requires OpenWrt authentication",
            ));
        }
        #[cfg(target_os = "linux")]
        {
            let root =
                crate::package_candidate_resources::open_directory(std::path::Path::new(ROOT))?;
            Ok(Some(Self { root }))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = ROOT;
            Err(io::Error::other("native console requires Linux"))
        }
    }

    pub(super) fn route(&self, request: &Request, encodings: AcceptEncoding) -> Option<Response> {
        let path = request.path.split('?').next().unwrap_or_default();
        if path.ends_with(".elypkg") {return Some(json_response(404,"Not Found",json!({"error":"not_found"})))}
        if path == "/api" || path.starts_with("/api/") || path == "/healthz" {
            return None;
        }
        if request.method != "GET" {
            return Some(json_response(
                405,
                "Method Not Allowed",
                json!({"error":"method_not_allowed"}),
            ));
        }
        let Some((relative, mime)) = asset(path) else {
            return Some(json_response(
                404,
                "Not Found",
                json!({"error":"not_found"}),
            ));
        };
        Some(serve_asset(&relative, mime, encodings, |path| self.read(path)))
    }

    fn read(&self, relative: &str) -> io::Result<Vec<u8>> {
        #[cfg(target_os = "linux")]
        {
            use std::os::{
                fd::{AsRawFd, FromRawFd},
                unix::fs::MetadataExt,
            };
            let mut file = self.root.try_clone()?;
            let parts: Vec<_> = relative.split('/').collect();
            for (index, part) in parts.iter().enumerate() {
                let name = std::ffi::CString::new(*part).map_err(io::Error::other)?;
                let fd = unsafe {
                    libc::openat(
                        file.as_raw_fd(),
                        name.as_ptr(),
                        libc::O_RDONLY
                            | libc::O_CLOEXEC
                            | libc::O_NOFOLLOW
                            | libc::O_NONBLOCK
                            | if index + 1 == parts.len() {
                                0
                            } else {
                                libc::O_DIRECTORY
                            },
                    )
                };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                file = unsafe { File::from_raw_fd(fd) };
                let meta = file.metadata()?;
                if meta.uid() != 0 || meta.gid() != 0 || meta.mode() & 0o022 != 0 {
                    return Err(io::Error::other("untrusted console asset"));
                }
            }
            let before = file.metadata()?;
            if !before.is_file() || before.nlink() != 1 || before.len() > MAX_ASSET {
                return Err(io::Error::other("unsupported console asset"));
            }
            let mut bytes = Vec::with_capacity(before.len() as usize);
            (&mut file).take(MAX_ASSET + 1).read_to_end(&mut bytes)?;
            let after = file.metadata()?;
            if bytes.len() as u64 != before.len()
                || before.len() != after.len()
                || before.mtime() != after.mtime()
                || before.mtime_nsec() != after.mtime_nsec()
            {
                return Err(io::Error::other("console asset changed during read"));
            }
            Ok(bytes)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (relative, &self.root, MAX_ASSET);
            Err(io::Error::other("native console requires Linux"))
        }
    }
}

fn serve_asset(
    relative: &str,
    mime: &str,
    encodings: AcceptEncoding,
    read: impl Fn(&str) -> io::Result<Vec<u8>>,
) -> Response {
    // Only OS build outputs change names with their contents. HTML and
    // independently updated app modules must keep the server's no-store policy.
    let hashed = |prefix: &str, suffix: &str| {
        relative
            .strip_prefix(prefix)
            .and_then(|name| name.strip_suffix(suffix))
            .is_some_and(|hash| {
                hash.len() == 8
                    && hash.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            })
    };
    let compressible = hashed("assets/index-", ".js")
        || hashed("assets/index-", ".css")
        || hashed("assets/console-pages-", ".js")
        || hashed("assets/elysium-logo-translucent-", ".svg");
    let mut headers = vec![("Content-Type".into(), mime.into())];
    if compressible {
        headers.push(("Vary".into(), "Accept-Encoding".into()));
    }
    // The sidecar is internal only. It goes through the same trusted read as
    // the original and is never an allowed request extension.
    let body = if compressible && encodings.prefer_gzip()
        && let Ok(bytes) = read(&format!("{relative}.gz"))
    {
        headers.push(("Content-Encoding".into(), "gzip".into()));
        bytes
    } else if compressible && !encodings.allow_identity() {
        let mut response = json_response(406, "Not Acceptable", json!({"error":"not_acceptable"}));
        response.headers.push(("Vary".into(), "Accept-Encoding".into()));
        return response;
    } else {
        match read(relative) {
            Ok(bytes) => bytes,
            Err(_) => return json_response(404, "Not Found", json!({"error":"not_found"})),
        }
    };
    if compressible || hashed("assets/login-nebula-", ".jpg") {
        headers.push(("Cache-Control".into(), IMMUTABLE.into()));
    }
    Response { status: 200, reason: "OK", body, headers }
}

fn asset(path: &str) -> Option<(String, &'static str)> {
    if !path.starts_with('/') || path.len() > 2048 || path.contains(['%', '\\']) {
        return None;
    }
    let leaf = path.strip_prefix('/')?;
    if leaf.is_empty() {
        return Some(("index.html".into(), "text/html; charset=utf-8"));
    }
    if leaf.split('/').any(|part| {
        part.is_empty()
            || part.starts_with('.')
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    }) {
        return None;
    }
    let mime = match leaf.rsplit_once('.')?.1 {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "woff2" => "font/woff2",
        "ico" => "image/x-icon",
        _ => return None,
    };
    Some((leaf.into(), mime))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_encoding(headers: &str) -> AcceptEncoding {
        let request = format!("GET / HTTP/1.1\r\n{headers}\r\n");
        parse_headers(&mut request.as_bytes()).unwrap().2
    }

    #[test]
    fn console_negotiates_gzip_without_overriding_explicit_preferences() {
        for (value, gzip, identity) in [
            ("", false, true),
            ("br, GZip", true, true),
            ("gzip;Q=0.001", true, true),
            ("gzip;q=1.000, identity;q=1", true, true),
            ("gzip;q=0.8, identity;q=0.9", false, true),
            ("gzip;q=0.9, identity;q=0.8", true, true),
            ("*;q=0.7", true, true),
            ("*;q=0, gzip", true, false),
            ("*;q=0, identity", false, true),
            ("gzip;q=0, *", false, true),
            ("identity;q=0, gzip;q=0", false, false),
            ("gzip;q=0.000, gzip", false, true),
            ("gzip;q=1.001", false, true),
            ("gzip;q=0.0009", false, true),
            ("gzip;q=-1", false, true),
            ("gzip;q=NaN, *", false, true),
            ("gzip;q=1;q=0", false, true),
            ("notgzip", false, true),
        ] {
            let enc = parse_encoding(&format!("Accept-Encoding: {value}\r\n"));
            assert_eq!(enc.prefer_gzip(), gzip, "{value}");
            assert_eq!(enc.allow_identity(), identity, "{value}");
        }
        assert!(!parse_encoding("").prefer_gzip());
        let enc = parse_encoding("ACCEPT-ENCODING: gzip;q=0\r\nAccept-Encoding: *, gzip\r\n");
        assert!(!enc.prefer_gzip());
    }

    fn header<'a>(response: &'a Response, name: &str) -> Option<&'a str> {
        response.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    #[test]
    fn console_sidecars_preserve_mime_and_fall_back_to_original() {
        for path in [
            "/assets/index-12A_-3bZ.js",
            "/assets/index-00_bc-De.css",
            "/assets/console-pages-42Xx_--b.js",
            "/assets/elysium-logo-translucent-8A48bR_h.svg",
        ] {
            let (name, mime) = asset(path).unwrap();
            for (accept, available, gzip) in [("gzip", true, true), ("gzip", false, false), ("", true, false)] {
                let enc = parse_encoding(&format!("Accept-Encoding: {accept}\r\n"));
                let response = serve_asset(&name, mime, enc, |p| {
                    if p == name {
                        Ok(b"plain".to_vec())
                    } else {
                        assert_eq!(p, format!("{name}.gz"));
                        if available { Ok(b"compressed".to_vec()) } else { Err(io::ErrorKind::NotFound.into()) }
                    }
                });
                assert_eq!(response.status, 200);
                assert_eq!(response.body, if gzip { &b"compressed"[..] } else { &b"plain"[..] });
                assert_eq!(header(&response, "Content-Type"), Some(mime));
                assert_eq!(header(&response, "Cache-Control"), Some(IMMUTABLE));
                assert_eq!(header(&response, "Vary"), Some("Accept-Encoding"));
                assert_eq!(header(&response, "Content-Encoding"), gzip.then_some("gzip"));
            }
        }
        let (name, mime) = asset("/assets/index-12345678.js").unwrap();
        let enc = parse_encoding("Accept-Encoding: gzip, identity;q=0\r\n");
        let response = serve_asset(&name, mime, enc, |_| Err(io::ErrorKind::NotFound.into()));
        assert_eq!(response.status, 406);
        assert_eq!(header(&response, "Cache-Control"), None);
        let response = serve_asset(&name, mime, AcceptEncoding::default(), |_| Err(io::ErrorKind::NotFound.into()));
        assert_eq!(response.status, 404);
        assert_eq!(header(&response, "Cache-Control"), None);
    }

    #[test]
    fn console_cache_is_limited_to_exact_build_names() {
        for path in [
            "/", "/index.html", "/assets/elysium-chat.js", "/assets/elysium-world.js",
            "/assets/elysium-logo-translucent.svg", "/assets/login-nebula.jpg",
            "/assets/index-1234567.js", "/assets/index-123456789.js",
            "/assets/index-1234.678.js", "/assets/index-12345678.svg",
            "/assets/console-pages-12345678.css", "/assets/other-12345678.js",
            "/other/index-12345678.js", "/assets/login-nebula-12345678.jpg",
        ] {
            let (name, mime) = asset(path).unwrap();
            let enc = parse_encoding("Accept-Encoding: gzip\r\n");
            let response = serve_asset(&name, mime, enc, |p| { assert_eq!(p, name); Ok(Vec::new()) });
            assert_eq!(header(&response, "Content-Encoding"), None);
            assert_eq!(header(&response, "Vary"), None);
            let wallpaper = path == "/assets/login-nebula-12345678.jpg";
            assert_eq!(header(&response, "Cache-Control"), wallpaper.then_some(IMMUTABLE), "{path}");
        }
    }

    #[test]
    fn console_paths_refuse_traversal_and_non_asset_material() {
        for path in [
            "/../etc/config",
            "/%2e%2e/etc/passwd",
            "//etc/passwd",
            "/assets/.secret.js",
            "/assets/a\\b.js",
            "/config.json",
            "/source.map",
            "/assets/index-12345678.js.gz",
            "/assets/bundle-chat.elypkg.gz",
        ] {
            assert!(asset(path).is_none(), "{path}");
        }
        assert_eq!(asset("/").unwrap().0, "index.html");
        assert_eq!(
            asset("/assets/main-A1.js").unwrap().1,
            "text/javascript; charset=utf-8"
        );
    }
}
