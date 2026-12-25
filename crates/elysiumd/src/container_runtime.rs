//! Optional local Docker engine. Persistent data never belongs to a system slot.
use super::*;
use std::{process::Command, time::Duration};

const POLICY: &str = "/etc/elysium/containers.json";
const RUNTIME: &str = "/tmp/elysium-containers";
const DATA: &str = "/mnt/elysium-data/applications/elysium.system/containers";

fn write_runtime_file(directory: &File, bytes: &[u8]) -> io::Result<()> {
    super::private_state::replace(directory, c"daemon.json", bytes)
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Policy {
    schema_version: u8,
    enabled: bool,
}
fn policy() -> io::Result<Policy> {
    let image: serde_json::Value = json_file(Path::new("/etc/elysium/image.json"))?;
    if image["product"] != "Elysium OS" || !Path::new("/etc/elysium/ab-layout.json").try_exists()? {
        return Err(refused("container runtime requires an Elysium image"));
    }
    let policy: Policy = json_file(Path::new(POLICY))?;
    if policy.schema_version != 1 {
        return Err(refused("unsupported container policy"));
    }
    Ok(policy)
}
fn binary(path: &str) -> io::Result<bool> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    let metadata = file.metadata()?;
    let mut magic = [0; 4];
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.len() > 256 * 1024 * 1024
    {
        return Err(refused("untrusted container executable"));
    }
    file.read_exact(&mut magic)?;
    if magic != *b"\x7fELF" {
        return Err(refused("container executable is not ELF"));
    }
    Ok(true)
}
pub(super) fn installed() -> io::Result<bool> {
    Ok(binary("/usr/bin/dockerd")? && binary("/usr/bin/docker")?)
}

fn runtime_directory() -> io::Result<File> {
    let temporary = File::open("/tmp")?;
    if temporary.metadata()?.uid() != 0 {
        return Err(refused("untrusted runtime parent"));
    }
    let directory = application_data::private_child(&temporary, "elysium-containers")?;
    let named =
        crate::package_candidate_resources::open_directory(Path::new(RUNTIME))?.metadata()?;
    let opened = directory.metadata()?;
    if (named.dev(), named.ino()) != (opened.dev(), opened.ino()) {
        return Err(refused("runtime directory identity changed"));
    }
    Ok(directory)
}

pub(super) fn management_lock() -> io::Result<File> {
    let directory = runtime_directory()?;
    if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(directory)
}

fn prepare_configuration(directory: &File) -> io::Result<()> {
    if !installed()? {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "container runtime not installed",
        ));
    }
    let root = application_data_directory("elysium.system")?;
    if root.join("containers") != Path::new(DATA) {
        return Err(refused("unexpected container data identity"));
    }
    let configuration = serde_json::json!({
        "data-root":DATA,"exec-root":"/tmp/elysium-containers/exec","pidfile":"/tmp/elysium-containers/daemon.pid",
        "hosts":["unix:///var/run/docker.sock"],"storage-driver":"overlay2","features":{"containerd-snapshotter":false},
        "bridge":"none","iptables":false,"ip6tables":false,"ip-forward":false,"ip-masq":false,"userland-proxy":false,
        "log-level":"warn","log-driver":"local","log-opts":{"max-size":"10m","max-file":"3"}
    });
    write_runtime_file(directory, &serde_json::to_vec(&configuration)?)
}

pub fn container_runtime_configuration() -> io::Result<serde_json::Value> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(refused("container configuration requires root"));
    }
    if super::boot_mode::containers_suppressed()? {
        return Ok(serde_json::json!({"status":"SAFE_MODE"}));
    }
    if !policy()?.enabled {
        return Ok(serde_json::json!({"status":"DISABLED"}));
    }
    prepare_configuration(&runtime_directory()?)?;
    Ok(serde_json::json!({"status":"READY"}))
}
pub fn container_recovery_snapshot() -> io::Result<serde_json::Value> {
    use super::container_supervision::{self, Supervision};
    let state = if !installed()? {
        "notInstalled"
    } else if !policy()?.enabled {
        "disabled"
    } else if super::boot_mode::containers_suppressed()? {
        "safeMode"
    } else {
        match container_supervision::snapshot()? {
            Supervision::Unregistered => "unregistered",
            Supervision::Running => "running",
            Supervision::Retrying => "retrying",
            Supervision::Isolated => "isolated",
        }
    };
    Ok(
        serde_json::json!({"schemaVersion":1,"state":state,"retryLimit":3,"retryDelaySeconds":5,"requiresManualRetry":state == "isolated"}),
    )
}
pub fn set_containers_enabled(enabled: bool) -> io::Result<serde_json::Value> {
    let guard = crate::system_mutation::Shared::acquire()?;
    let directory = management_lock()?;
    let old = policy()?;
    if enabled && !super::boot_mode::containers_suppressed()? {
        prepare_configuration(&directory)?;
    }
    guard.validate()?;
    if old.enabled != enabled {
        replace_file(
            Path::new(POLICY),
            &serde_json::to_vec(&Policy {
                schema_version: 1,
                enabled,
            })?,
            0o600,
        )?;
    }
    let action = if !enabled {
        "stop"
    } else if !super::boot_mode::containers_suppressed()?
        && super::container_supervision::snapshot()?
            == super::container_supervision::Supervision::Isolated
    {
        "restart"
    } else {
        "start"
    };
    let mut command = Command::new("/etc/init.d/elysium-containers");
    command
        .arg(action)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    let output =
        crate::package_command::capture(&mut command, 16 * 1024, Duration::from_secs(20), false)
            .map_err(io::Error::other)?;
    if !output.status.success() {
        return Err(refused(
            "container service did not accept its configuration",
        ));
    }
    Ok(serde_json::json!({"status":"CONFIGURED","enabled":enabled}))
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Info {
    version: String,
    storage_driver: String,
    containers: u32,
    running: u32,
    paused: u32,
    stopped: u32,
    #[serde(skip_serializing)]
    root: String,
}
fn info(bytes: &[u8]) -> io::Result<Info> {
    let info: Info = serde_json::from_slice(bytes)?;
    if info.root != DATA
        || info.storage_driver != "overlay2"
        || info.version.is_empty()
        || info.version.len() > 64
        || !info
            .version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+_-".contains(&b))
        || info.containers > 100000
        || info
            .running
            .checked_add(info.paused)
            .and_then(|n| n.checked_add(info.stopped))
            != Some(info.containers)
    {
        return Err(refused("container engine identity or counters differ"));
    }
    Ok(info)
}
pub fn container_snapshot() -> io::Result<serde_json::Value> {
    static QUERY: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = QUERY
        .try_lock()
        .map_err(|_| refused("container observation busy"))?;
    let enabled = policy()?.enabled;
    let available = installed()?;
    let mut state = if !available {
        "notInstalled"
    } else if !enabled {
        "disabled"
    } else {
        "unavailable"
    };
    let mut error = None;
    let mut engine = None;
    if available && enabled {
        let observe = || -> io::Result<Info> {
            let root = data::open_root()?;
            let directory = crate::package_candidate_resources::open_directory(Path::new(DATA))?;
            if root.metadata()?.dev() != directory.metadata()?.dev() {
                return Err(refused("container data is not shared"));
            }
            let socket = fs::symlink_metadata("/var/run/docker.sock")?;
            if !socket.file_type().is_socket() || socket.uid() != 0 {
                return Err(refused("untrusted engine socket"));
            }
            let mut command = Command::new("/usr/bin/docker");
            command.args(["info","--format",r#"{"version":{{json .ServerVersion}},"storageDriver":{{json .Driver}},"containers":{{.Containers}},"running":{{.ContainersRunning}},"paused":{{.ContainersPaused}},"stopped":{{.ContainersStopped}},"root":{{json .DockerRootDir}}}"#])
                .env_clear().env("PATH","/usr/sbin:/usr/bin:/sbin:/bin").env("DOCKER_HOST","unix:///var/run/docker.sock").env("DOCKER_CONFIG","/tmp/elysium-containers/client");
            let output = crate::package_command::capture(
                &mut command,
                16 * 1024,
                Duration::from_secs(2),
                false,
            )
            .map_err(io::Error::other)?;
            if !output.status.success() {
                return Err(refused("engine not responsive"));
            }
            info(&output.stdout)
        };
        match observe() {
            Ok(value) => {
                state = "running";
                engine = Some(value)
            }
            Err(_) => error = Some("engineUnavailable"),
        }
    }
    Ok(
        serde_json::json!({"schemaVersion":1,"source":"openwrt","readOnly":true,"available":available,"enabled":enabled,"state":state,"engine":engine,"error":error}),
    )
}

pub(super) fn boot_ready() -> io::Result<()> {
    if !super::boot_mode::containers_suppressed()?
        && policy()?.enabled
        && container_snapshot()?["state"] != "running"
    {
        return Err(refused("enabled container runtime is not restored"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_runtime_under_shared_temporary_parent_is_atomic_and_refuses_links() {
        use std::os::unix::fs::symlink;
        let outer =
            std::env::temp_dir().join(format!("elysium-container-tmp-{}", std::process::id()));
        fs::create_dir(&outer).unwrap();
        fs::set_permissions(&outer, fs::Permissions::from_mode(0o1777)).unwrap();
        let parent = File::open(&outer).unwrap();
        let private = application_data::private_child(&parent, "private").unwrap();
        write_runtime_file(&private, b"first").unwrap();
        write_runtime_file(&private, b"second").unwrap();
        assert_eq!(
            fs::read(outer.join("private/daemon.json")).unwrap(),
            b"second"
        );
        fs::remove_file(outer.join("private/daemon.json")).unwrap();
        fs::write(outer.join("outside"), b"preserve").unwrap();
        symlink("../outside", outer.join("private/daemon.json")).unwrap();
        assert!(write_runtime_file(&private, b"must not write").is_err());
        assert_eq!(fs::read(outer.join("outside")).unwrap(), b"preserve");
        fs::remove_dir_all(&outer).unwrap();
    }
    #[test]
    fn engine_observation_rejects_foreign_data_and_inconsistent_counters() {
        let valid = serde_json::json!({"version":"29.6.1","storageDriver":"overlay2","containers":3,"running":1,"paused":1,"stopped":1,"root":DATA});
        let public =
            serde_json::to_value(info(&serde_json::to_vec(&valid).unwrap()).unwrap()).unwrap();
        assert!(public.get("root").is_none());
        for (key, value) in [
            ("root", serde_json::json!("/tmp/foreign")),
            ("running", serde_json::json!(4)),
            ("storageDriver", serde_json::json!("vfs")),
            ("version", serde_json::json!("bad\nvalue")),
        ] {
            let mut changed = valid.clone();
            changed[key] = value;
            assert!(info(&serde_json::to_vec(&changed).unwrap()).is_err());
        }
    }
}
