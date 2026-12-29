//! Fixed installed channel, authenticated bundle-header discovery, bounded native download.
use super::*;
use std::os::unix::process::CommandExt;

const CHANNEL: &str = "/etc/elysium/update/channel.json";
static CHECK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Channel {
    schema_version: u32,
    base_url: String,
    #[serde(default)]
    allow_http_development: bool,
}

fn valid_base(value: &str, allow_http: bool) -> bool {
    if value.is_empty() || value.len() > 512 || !value.is_ascii() {
        return false;
    }
    let rest = value
        .strip_prefix("https://")
        .or_else(|| allow_http.then(|| value.strip_prefix("http://")).flatten());
    let Some(rest) = rest else { return false };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = authority
        .split_once(':')
        .map_or((authority, None), |(h, p)| (h, Some(p)));
    if host.is_empty()
        || host.len() > 253
        || port.is_some_and(|p| p.parse::<u16>().ok().is_none_or(|n| n == 0))
    {
        return false;
    }
    if !host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return false;
    }
    if path.is_empty() {
        return !value.ends_with('/');
    }
    path.split('/').all(|part| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    })
}

fn fetch(url: &str, output: &str, bytes: Option<u64>) -> io::Result<Vec<u8>> {
    let mut command = std::process::Command::new("/bin/uclient-fetch");
    command
        .args([
            "-q",
            "-Y",
            "off",
            "-T",
            if bytes.is_some() { "180" } else { "2" },
            "-O",
            output,
            "--",
            url,
        ])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    if let Some(limit) = bytes {
        unsafe {
            command.pre_exec(move || {
                let size = libc::rlimit {
                    rlim_cur: limit as _,
                    rlim_max: limit as _,
                };
                let core = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setrlimit(libc::RLIMIT_FSIZE, &size) != 0
                    || libc::setrlimit(libc::RLIMIT_CORE, &core) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let timeout = std::time::Duration::from_secs(if bytes.is_some() { 180 } else { 3 });
    let captured = crate::package_command::capture(&mut command, 16 * 1024 + 76, timeout, false)
        .map_err(io::Error::other)?;
    if !captured.status.success() {
        return Err(refused("remote update transfer failed"));
    }
    Ok(captured.stdout)
}

enum Source {
    GitHub(system_github::Asset),
    Channel(Channel),
}

fn github_required() -> io::Result<bool> {
    let layout: Layout = json_file(Path::new("/etc/elysium/ab-layout.json"))?;
    Ok(layout.layout == SINGLE_LAYOUT || !Path::new(CHANNEL).exists())
}

fn offered(download: &Download) -> io::Result<(Source, InstalledPolicy, bundle::ReleaseHeader)> {
    let _check = CHECK
        .try_lock()
        .map_err(|_| refused("another release check is active"))?;
    let policy: InstalledPolicy = json_file(&Path::new(STATE).join("policy.json"))?;
    if policy.schema_version != 1 || !policy.development || policy.release_counter == 0 {
        return Err(refused("installed development update policy required"));
    }
    let key: [u8; 32] = trusted_file(&Path::new(STATE).join("public-key.bin"), 32)?
        .try_into()
        .map_err(|_| refused("invalid installed update key"))?;
    let (encoded, channel, listing) = if github_required()? {
        let (header, listing) = system_github::discover(download)?;
        (header, None, Some(listing))
    } else {
        download.use_fixed_channel();
        let channel: Channel = json_file(Path::new(CHANNEL))?;
        if channel.schema_version != 1 || !valid_base(&channel.base_url, channel.allow_http_development && policy.development) {
            return Err(refused("installed update channel is invalid"));
        }
        (fetch(&format!("{}/current.elyrel",channel.base_url), "-", None)?, Some(channel), None)
    };
    let release = bundle::inspect_release_header(
        &encoded,
        &key,
        &UpdatePolicy {
            installed_counter: 0,
            allow_development: true,
        },
    )
    .map_err(io::Error::other)?;
    let layout: Layout = json_file(Path::new("/etc/elysium/ab-layout.json"))?;
    layout.partition_names()?;
    if release.manifest.layout != layout.layout {return Err(refused("release requires a different system layout"));}
    if layout.layout == SINGLE_LAYOUT && release.manifest.rootfs.bytes > layout.system_capacity()? {
        return Err(refused("signed update does not fit the installed system partition"));
    }
    let source = match (channel, listing) {
        (None, Some(listing)) => Source::GitHub(system_github::select(&listing,&release)?),
        (Some(channel), None) => Source::Channel(channel),
        _ => return Err(refused("missing update provider")),
    };
    Ok((source, policy, release))
}

pub(crate) fn release_snapshot(route: DownloadRoute) -> serde_json::Value {
    match offered(&Download::with_route(route)) {
        Ok((_, policy, release)) if release.manifest.release_counter > policy.release_counter => {
            serde_json::json!({"schemaVersion":1,"state":"available","release":{
                "version":release.manifest.version,"releaseCounter":release.manifest.release_counter.to_string(),
                "manifestSha256":release.manifest_sha256,"bytes":release.bundle_bytes
            },"error":null})
        }
        Ok(_) => {
            serde_json::json!({"schemaVersion":1,"state":"upToDate","release":null,"error":null})
        }
        Err(_) => {
            serde_json::json!({"schemaVersion":1,"state":"unavailable","release":null,"error":"remote_release_unavailable"})
        }
    }
}

pub(crate) fn download_release(selected_manifest: &str, download: &Download) -> io::Result<()> {
    let (channel, policy, release) = offered(download)?;
    if release.manifest.release_counter <= policy.release_counter
        || release.manifest_sha256 != selected_manifest
    {
        return Err(refused("remote release differs from the selected update"));
    }
    let target = format!("{}/system-update/.incoming.elyupd", data::DATA_ROOT);
    download.begin(release.bundle_bytes);
    let mut transport_error = None;
    spool::stage_selected(
        release.bundle_bytes,
        Some(spool::Selection {
            manifest: selected_manifest,
            payload: release.manifest.rootfs.bytes,
            sparse: matches!(channel, Source::GitHub(_)),
        }),
        |output, reserve| {
            match channel {
                Source::GitHub(asset) => {
                    system_github::download(asset, output, release.bundle_bytes, download, reserve)
                        .map_err(|error| {
                            if error.raw_os_error() == Some(libc::ENOSPC) {
                                return UploadError::InsufficientSpace;
                            }
                            if error.kind() == io::ErrorKind::ConnectionAborted {
                                transport_error = Some(error);
                            }
                            UploadError::Interrupted
                        })?;
                }
                Source::Channel(channel) => {
                    let url = format!("{}/{}.elyupd", channel.base_url, release.manifest_sha256);
                    fetch(&url,&target,Some(release.bundle_bytes)).map_err(|_| UploadError::Interrupted)?;
                }
            }
            download.verifying().map_err(|_| UploadError::Interrupted)
        },
        || Ok(()),
    )
    .map_err(|e| match (e, transport_error) {
        (UploadError::Interrupted, Some(error)) => error,
        (error, _) => io::Error::other(format!("remote update staging refused: {error:?}")),
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn channel_accepts_only_installed_http_policy_and_plain_canonical_base_urls() {
        for value in [
            "https://updates.example.org",
            "https://updates.example.org/dev/x86_64",
            "https://updates.example.org:443/dev-v1",
        ] {
            assert!(valid_base(value, false), "{value}");
        }
        assert!(valid_base("http://198.18.0.10:18080/releases", true));
        for value in [
            "http://updates.example.org/releases",
            "file:///etc/passwd",
            "https://u:p@updates.example.org",
            "https://updates.example.org:0/dev",
            "https://updates.example.org/a/../b",
            "https://updates.example.org/a%2fb",
            "https://updates.example.org/?q=x",
            "https://updates.example.org/#x",
            "https://updates.example.org/",
            "https://updates.example.org/a//b",
            "https://-bad.example.org/dev",
            "https://updates.example.org\\dev",
            "https://updates.example.org/dev\n",
        ] {
            assert!(!valid_base(value, false), "{value}");
        }
    }
}
