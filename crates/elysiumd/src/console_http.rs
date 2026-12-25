//! Static console assets share the authenticated API listener in the system image.
use super::*;
use std::fs::File;
#[cfg(target_os = "linux")]
use std::io::Read;

const ROOT: &str = "/usr/share/elysium/console";
const MAX_ASSET: u64 = 4 * 1024 * 1024;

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

    pub(super) fn route(&self, request: &Request) -> Option<Response> {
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
        let result = self.read(&relative);
        Some(match result {
            Ok(body) => Response {
                status: 200,
                reason: "OK",
                body,
                headers: vec![("Content-Type".into(), mime.into())],
            },
            Err(_) => json_response(404, "Not Found", json!({"error":"not_found"})),
        })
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
