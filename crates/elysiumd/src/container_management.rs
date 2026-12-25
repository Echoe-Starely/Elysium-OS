//! Bounded inventory and owner-authorized state changes for existing containers.
use super::*;
use std::{
    collections::BTreeSet,
    process::Command,
    time::{Duration, Instant},
};

#[path = "container_creation.rs"]
pub(crate) mod creation;
#[path = "container_image_import.rs"]
pub(crate) mod image_import;
const MAX_CONTAINERS: usize = 128;
const FORMAT: &str = r#"{"id":{{json .Id}},"name":{{json .Name}},"image":{{json .Config.Image}},"imageId":{{json .Image}},"status":{{json .State.Status}},"exitCode":{{.State.ExitCode}},"restartCount":{{.RestartCount}},"health":{{with index .State "Health"}}{{json .Status}}{{else}}null{{end}},"restartPolicy":{{json .HostConfig.RestartPolicy.Name}},"networkMode":{{json .HostConfig.NetworkMode}}}"#;

#[derive(Debug)]
pub(crate) enum Error {
    InvalidId,
    InvalidSpec,
    Exists,
    ImageAbsent,
    ForeignVolume,
    NotManaged,
    Busy,
    Unavailable,
    Absent,
    Limit,
    Unsupported,
    Unconfirmed,
    Authorization(crate::auth::AuthHttpResponse),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Container {
    id: String,
    name: String,
    image: String,
    image_id: String,
    status: String,
    exit_code: i32,
    restart_count: u32,
    health: Option<String>,
    restart_policy: String,
    network_mode: String,
}
fn id_valid(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
}
fn text_valid(value: &str, maximum: usize) -> bool {
    !value.is_empty() && value.len() <= maximum && !value.chars().any(char::is_control)
}
fn ids(bytes: &[u8]) -> Result<BTreeSet<String>, Error> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Unavailable)?;
    let mut result = BTreeSet::new();
    for line in text.lines() {
        if !id_valid(line) || !result.insert(line.to_owned()) {
            return Err(Error::Unavailable);
        }
        if result.len() > MAX_CONTAINERS {
            return Err(Error::Limit);
        }
    }
    Ok(result)
}
fn record(bytes: &[u8]) -> Result<Container, Error> {
    let mut value: Container = serde_json::from_slice(bytes).map_err(|_| Error::Unavailable)?;
    let name = value.name.strip_prefix('/').ok_or(Error::Unavailable)?;
    if !id_valid(&value.id)
        || !name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || name.len() > 255
        || !name
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || b"_.-".contains(&v))
        || !text_valid(&value.image, 1024)
        || !value.image_id.strip_prefix("sha256:").is_some_and(id_valid)
        || ![
            "created",
            "running",
            "paused",
            "restarting",
            "removing",
            "exited",
            "dead",
        ]
        .contains(&value.status.as_str())
        || !["no", "always", "on-failure", "unless-stopped"]
            .contains(&value.restart_policy.as_str())
        || !text_valid(&value.network_mode, 255)
        || value
            .health
            .as_deref()
            .is_some_and(|v| !["starting", "healthy", "unhealthy"].contains(&v))
    {
        return Err(Error::Unavailable);
    }
    value.name = name.to_owned();
    Ok(value)
}
fn run(
    args: &[&str],
    limit: usize,
    deadline: Instant,
    maximum: Duration,
) -> Result<Vec<u8>, Error> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or(Error::Unavailable)?;
    let mut command = Command::new("/usr/bin/docker");
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("DOCKER_HOST", "unix:///var/run/docker.sock")
        .env("DOCKER_CONFIG", "/tmp/elysium-containers/client");
    let output =
        crate::package_command::capture(&mut command, limit, remaining.min(maximum), false)
            .map_err(|_| Error::Unavailable)?;
    if !output.status.success() {
        return Err(Error::Unavailable);
    }
    Ok(output.stdout)
}
fn list_ids(deadline: Instant) -> Result<BTreeSet<String>, Error> {
    ids(&run(
        &[
            "container",
            "ls",
            "--all",
            "--no-trunc",
            "--quiet",
            "--last",
            "129",
        ],
        12 * 1024,
        deadline,
        Duration::from_secs(2),
    )?)
}
fn inspect(selected: &BTreeSet<String>, deadline: Instant) -> Result<Vec<Container>, Error> {
    if selected.is_empty() {
        return Ok(Vec::new());
    }
    let mut args = vec!["container", "inspect", "--format", FORMAT];
    args.extend(selected.iter().map(String::as_str));
    let bytes = run(&args, 256 * 1024, deadline, Duration::from_secs(3))?;
    let mut result = Vec::with_capacity(selected.len());
    let mut found = BTreeSet::new();
    for line in bytes.split(|v| *v == b'\n').filter(|line| !line.is_empty()) {
        let value = record(line)?;
        if !selected.contains(&value.id) || !found.insert(value.id.clone()) {
            return Err(Error::Unavailable);
        }
        result.push(value);
    }
    if &found != selected {
        return Err(Error::Unavailable);
    }
    result.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(result)
}
fn lock_ready() -> Result<File, Error> {
    let lock = container_runtime::management_lock().map_err(|error| {
        if error.kind() == io::ErrorKind::WouldBlock {
            Error::Busy
        } else {
            Error::Unavailable
        }
    })?;
    if container_runtime::container_snapshot().map_err(|_| Error::Unavailable)?["state"]
        != "running"
    {
        return Err(Error::Unavailable);
    }
    Ok(lock)
}
pub(crate) fn snapshot() -> Result<serde_json::Value, Error> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let _lock = lock_ready()?;
    let selected = list_ids(deadline)?;
    let records = inspect(&selected, deadline)?;
    if selected != list_ids(deadline)? {
        return Err(Error::Unavailable);
    }
    let observed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?
        .as_secs();
    Ok(
        serde_json::json!({"schemaVersion":1,"source":"openwrt","readOnly":true,"observedAtEpochSeconds":observed,"containers":records}),
    )
}
pub(crate) fn set_running(
    id: &str,
    running: bool,
    authorize: impl FnOnce() -> Result<(), crate::auth::AuthHttpResponse>,
) -> Result<serde_json::Value, Error> {
    if !id_valid(id) {
        return Err(Error::InvalidId);
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    let guard = crate::system_mutation::Shared::acquire().map_err(|error| {
        if error.kind() == io::ErrorKind::WouldBlock {
            Error::Busy
        } else {
            Error::Unavailable
        }
    })?;
    let _lock = lock_ready()?;
    if boot_mode::containers_suppressed().map_err(|_| Error::Unavailable)? {
        return Err(Error::Busy);
    }
    if !list_ids(deadline)?.contains(id) {
        return Err(Error::Absent);
    }
    let selected = BTreeSet::from([id.to_owned()]);
    let mut prior = inspect(&selected, deadline)?;
    let prior = prior.pop().ok_or(Error::Unavailable)?;
    let already = desired(&prior.status, running)?;
    authorize().map_err(Error::Authorization)?;
    guard.validate().map_err(|_| Error::Busy)?;
    if !already {
        let args = if running {
            vec!["container", "start", id]
        } else {
            vec!["container", "stop", "--timeout", "10", id]
        };
        // A timed-out client does not prove the engine cancelled its operation.
        run(&args, 4096, deadline, Duration::from_secs(15)).map_err(|_| Error::Unconfirmed)?;
    }
    let mut after = inspect(&selected, deadline).map_err(|_| Error::Unconfirmed)?;
    let after = after.pop().ok_or(Error::Unconfirmed)?;
    if after.image_id != prior.image_id || !desired(&after.status, running).unwrap_or(false) {
        return Err(Error::Unconfirmed);
    }
    Ok(serde_json::json!({"schemaVersion":1,"container":after}))
}
fn desired(status: &str, running: bool) -> Result<bool, Error> {
    match status {
        "running" => Ok(running),
        "created" | "exited" | "dead" => Ok(!running),
        _ => Err(Error::Unsupported),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn metadata_is_bounded_and_never_accepts_private_engine_fields_or_ambiguous_ids() {
        let id = "a".repeat(64);
        assert!(ids(format!("{id}\n{id}\n").as_bytes()).is_err());
        assert!(ids(b"short\n").is_err());
        let many = (0..129).map(|n| format!("{n:064x}\n")).collect::<String>();
        assert!(matches!(ids(many.as_bytes()), Err(Error::Limit)));
        let valid = serde_json::json!({"id":id,"name":"/sample","image":"sample:1","imageId":format!("sha256:{}","b".repeat(64)),"status":"running","exitCode":0,"restartCount":0,"health":null,"restartPolicy":"unless-stopped","networkMode":"none"});
        let public =
            serde_json::to_value(record(&serde_json::to_vec(&valid).unwrap()).unwrap()).unwrap();
        assert_eq!(public["name"], "sample");
        for (key, value) in [
            ("Env", serde_json::json!(["PASSWORD=private"])),
            ("id", serde_json::json!("--help")),
            ("name", serde_json::json!("/bad/name")),
            ("image", serde_json::json!("bad\nimage")),
            ("health", serde_json::json!("fake")),
            ("status", serde_json::json!("healthy")),
        ] {
            let mut invalid = valid.clone();
            invalid[key] = value;
            assert!(
                record(&serde_json::to_vec(&invalid).unwrap()).is_err(),
                "{key}"
            );
        }
    }
    #[test]
    fn existing_states_are_idempotent_and_transition_states_are_not_force_changed() {
        assert!(desired("running", true).unwrap());
        assert!(!desired("running", false).unwrap());
        for status in ["created", "exited", "dead"] {
            assert!(desired(status, false).unwrap());
            assert!(!desired(status, true).unwrap());
        }
        for status in ["paused", "restarting", "removing"] {
            assert!(desired(status, true).is_err());
            assert!(desired(status, false).is_err());
        }
    }
}
