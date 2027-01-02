//! Restore startup for committed native network services without rewriting UCI.
use crate::network_ports::PlannedPortRole;
use crate::openwrt_multi_uplink_candidate::has_bootable_native_multiwan;
use crate::openwrt_network_access_candidate::has_bootable_native_ddns;
use std::{
    fs,
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    process::Command,
    time::Duration,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DdnsAction {
    Enabled,
    Enable,
    Start,
}

fn configure_ddns(
    config: &[u8],
    start_when_new: bool,
    mut run: impl FnMut(DdnsAction) -> io::Result<bool>,
) -> io::Result<bool> {
    if !has_bootable_native_ddns(config)? || run(DdnsAction::Enabled)? {
        return Ok(false);
    }
    if !run(DdnsAction::Enable)? || !run(DdnsAction::Enabled)? {
        return Err(io::Error::other(
            "native dynamic DNS startup could not be enabled",
        ));
    }
    if start_when_new && !run(DdnsAction::Start)? {
        return Err(io::Error::other(
            "native dynamic DNS service could not be started",
        ));
    }
    Ok(true)
}

fn trusted_bytes(path: &Path, maximum: u64) -> io::Result<Vec<u8>> {
    for parent in path.ancestors().skip(1) {
        let metadata = fs::symlink_metadata(parent)?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(io::Error::other(
                "untrusted native network service directory",
            ));
        }
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.nlink() != 1
        || metadata.mode() & 0o022 != 0
        || metadata.len() > maximum
    {
        return Err(io::Error::other("untrusted native network service file"));
    }
    let mut bytes = Vec::new();
    file.by_ref().take(maximum + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > maximum {
        return Err(io::Error::other("native network service file grew"));
    }
    Ok(bytes)
}

pub(crate) fn ensure_committed_ddns_startup(start_when_new: bool) -> io::Result<bool> {
    crate::openwrt_uci::require_committed_network(Path::new("/etc/config"))?;
    let config = match trusted_bytes(Path::new("/etc/config/ddns"), 1024 * 1024) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    configure_ddns(&config, start_when_new, |action| {
        let _ = trusted_bytes(Path::new("/etc/init.d/ddns"), 64 * 1024)?;
        let mut command = Command::new("/etc/init.d/ddns");
        command
            .arg(match action {
                DdnsAction::Enabled => "enabled",
                DdnsAction::Enable => "enable",
                DdnsAction::Start => "start",
            })
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        let result =
            crate::package_command::capture(&mut command, 4096, Duration::from_secs(8), false)
                .map_err(io::Error::other)?;
        if action == DdnsAction::Enabled && !matches!(result.status.code(), Some(0 | 1)) {
            return Err(io::Error::other(
                "native dynamic DNS startup status is unavailable",
            ));
        }
        Ok(result.status.success())
    })
}

pub(crate) fn start_committed_multiwan(roles: &[PlannedPortRole]) -> io::Result<bool> {
    let physical_wans = roles
        .iter()
        .filter(|role| role.role == crate::contract::PortRole::Wan)
        .count();
    if physical_wans < 2
        && !crate::uplink_settings::SavedNetwork::read()
            .map_err(io::Error::other)?
            .guarded_sibling()
    {
        return Ok(false);
    }
    crate::openwrt_uci::require_committed_network(Path::new("/etc/config"))?;
    let network = trusted_bytes(Path::new("/etc/config/network"), 1024 * 1024)?;
    let mwan3 = trusted_bytes(Path::new("/etc/config/mwan3"), 1024 * 1024)?;
    let text = |bytes| std::str::from_utf8(bytes).map_err(io::Error::other);
    if !has_bootable_native_multiwan(text(&network)?, text(&mwan3)?, roles) {
        return Err(io::Error::other(
            "saved multi-WAN policy does not match the active WAN ports",
        ));
    }
    let service = Path::new("/etc/init.d/mwan3");
    let _ = trusted_bytes(service, 64 * 1024)?;
    let mut command = Command::new(service);
    command
        .arg("start")
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    let result =
        crate::package_command::capture(&mut command, 4096, Duration::from_secs(12), false)
            .map_err(io::Error::other)?;
    if !result.status.success() {
        return Err(io::Error::other(
            "committed multi-WAN service did not start",
        ));
    }
    Ok(true)
}

pub fn restore_on_startup() -> io::Result<serde_json::Value> {
    let guard = crate::system_mutation::Exclusive::acquire()?;
    guard.validate()?;
    let ddns = ensure_committed_ddns_startup(false);
    let multiwan = crate::network_control::ProductionNetworkControlBackend::production()
        .restore_committed_multiwan_on_startup();
    guard.validate()?;
    Ok(serde_json::json!({"nativeDdnsStartupChanged":ddns?,"nativeMultiwanStarted":multiwan?}))
}

#[cfg(test)]
mod tests {
    use super::*;
    const NATIVE: &[u8] = b"config service 'ely_ddns_home'\n option elysium_managed '1'\n option enabled '1'\n option lookup_host 'home.example.org'\n option domain 'home.example.org'\n option password 'fixture-token'\n option ip_source 'network'\n option ip_network 'wan'\n option use_https '1'\n option service_name 'duckdns.org'\n";
    #[test]
    fn foreign_disabled_or_incomplete_profiles_do_not_enable_services() {
        for config in [
            b"config service 'foreign'\n option enabled '1'\n".to_vec(),
            String::from_utf8(NATIVE.to_vec())
                .unwrap()
                .replace("option enabled '1'", "option enabled '0'")
                .into_bytes(),
        ] {
            assert!(
                !configure_ddns(&config, true, |_| panic!("unrequested service operation"))
                    .unwrap()
            );
        }
        let incomplete = String::from_utf8(NATIVE.to_vec())
            .unwrap()
            .replace(" option lookup_host 'home.example.org'\n", "");
        assert!(
            configure_ddns(incomplete.as_bytes(), true, |_| panic!(
                "incomplete settings must not run"
            ))
            .is_err()
        );
    }
    #[test]
    fn existing_startup_is_preserved_without_restarting_running_jobs() {
        let mut calls = Vec::new();
        assert!(
            !configure_ddns(NATIVE, true, |action| {
                calls.push(action);
                Ok(true)
            })
            .unwrap()
        );
        assert_eq!(calls, [DdnsAction::Enabled]);
    }
    #[test]
    fn startup_prepares_autostart_without_launching_before_the_network() {
        let mut calls = Vec::new();
        let mut checks = 0;
        assert!(
            configure_ddns(NATIVE, false, |action| {
                calls.push(action);
                if action == DdnsAction::Enabled {
                    checks += 1;
                    Ok(checks > 1)
                } else {
                    Ok(true)
                }
            })
            .unwrap()
        );
        assert_eq!(
            calls,
            [DdnsAction::Enabled, DdnsAction::Enable, DdnsAction::Enabled]
        );
    }
    #[test]
    fn failed_enable_readback_never_launches_jobs() {
        let mut calls = Vec::new();
        assert!(
            configure_ddns(NATIVE, true, |action| {
                calls.push(action);
                Ok(action != DdnsAction::Enabled)
            })
            .is_err()
        );
        assert!(!calls.contains(&DdnsAction::Start));
    }
}
