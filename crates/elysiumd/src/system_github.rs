//! Public Elysium OS releases from the fixed GitHub repository.
//
//! Release metadata and update bundles remain trusted only after the existing
//! signed bundle checks. GitHub is a transport source and no credential is
//! stored or accepted by the system updater.
use super::*;
use std::process::{Command, Stdio};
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

fn transfer(
    url: &str,
    limit: usize,
    remaining: Duration,
    output: Option<&str>,
) -> Result<Vec<u8>, &'static str> {
    let input = config(url)?;
    let mut cmd: Command = app_release::transfer_command(url, limit, remaining, 0, false, false);
    if let Some(dest) = output {
        cmd.args(["--output", dest]);
    }
    let mut child = cmd
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| ERR)?;
    let max = if output.is_some() { 0 } else { limit } + 8192;
    let mut body = Vec::new();
    let result = (|| -> io::Result<()> {
        child.stdin.take().unwrap().write_all(input.as_bytes())?;
        child
            .stdout
            .take()
            .unwrap()
            .take(max as u64 + 1)
            .read_to_end(&mut body)?;
        Ok(())
    })();
    if result.is_err() || body.len() > max {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|_| ERR)?;
    if !status.success() || result.is_err() || body.len() > max {
        return Err(ERR);
    }
    Ok(body)
}

fn get(url: String, limit: usize) -> io::Result<Vec<u8>> {
    app_release::fetch(
        url,
        limit,
        Duration::from_secs(20),
        &AtomicBool::new(false),
        |url, limit, time| transfer(url, limit, time, None),
    )
    .map_err(|_| refused(ERR))
}

fn asset(id: u64) -> String {
    format!("{REPO}assets/{id}")
}

pub(super) fn discover() -> io::Result<(Vec<u8>, app_release::Listing)> {
    let listing: app_release::Listing =
        serde_json::from_slice(&get(format!("{REPO}latest"), 256 * 1024)?)
            .map_err(|_| refused(ERR))?;
    let (id, size) = listing
        .system_asset("current.elyrel", 16 * 1024 + 76)
        .map_err(|_| refused(ERR))?;
    let header = get(asset(id), 16 * 1024 + 76)?;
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

// curl writes the 500+ MiB asset into the spool's private partial file.
// Only bounded transfer metadata comes back through the pipe.
fn redirect(bytes: &[u8], expected: u64) -> io::Result<Option<String>> {
    let meta = std::str::from_utf8(bytes).map_err(|_| refused(ERR))?;
    let mut fields = meta
        .strip_prefix('\n')
        .ok_or_else(|| refused(ERR))?
        .split('\n');
    match (fields.next(), fields.next(), fields.next(), fields.next()) {
        (Some(""), Some("200"), Some(n), None) if n.parse::<u64>().ok() == Some(expected) => {
            Ok(None)
        }
        (Some(next), Some("301" | "302" | "303" | "307" | "308"), Some(_), None)
            if app_release::allowed_url(next) =>
        {
            Ok(Some(next.into()))
        }
        _ => Err(refused(ERR)),
    }
}

pub(super) fn download(id: u64, dest: &str, size: u64) -> io::Result<()> {
    let mut url = asset(id);
    for _ in 0..=4 {
        let body = transfer(&url, size as usize, Duration::from_secs(1800), Some(dest))
            .map_err(|_| refused(ERR))?;
        match redirect(&body, size)? {
            None => return Ok(()),
            Some(next) => url = next,
        }
    }
    Err(refused(ERR))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(
            redirect(format!("\n{cdn}\n302\n0").as_bytes(), 100).unwrap(),
            Some(cdn.to_string())
        );
        assert!(redirect(format!("\n{}\n302\n0", asset(7)).as_bytes(), 100).is_err());
        assert!(redirect(b"\n\n200\n99", 100).is_err());
        assert!(redirect(b"\n\n200\n100", 100).unwrap().is_none());
    }
}
