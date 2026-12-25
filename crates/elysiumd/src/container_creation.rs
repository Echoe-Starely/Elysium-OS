//! Create bounded containers from local images and retain named application volumes.
use super::*;
use std::collections::BTreeMap;
const CREATOR: &str = "elysium-os-v1";
const IMAGE_FORMAT: &str = r#"{"id":{{json .Id}},"os":{{json .Os}},"architecture":{{json .Architecture}},"virtualSizeBytes":{{.Size}},"tags":{{json (index . "RepoTags")}},"volumes":{{json (index .Config "Volumes")}},"hasDefaultCommand":{{if or (index .Config "Entrypoint") (index .Config "Cmd")}}true{{else}}false{{end}}}"#;
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawImage {
    id: String,
    os: String,
    architecture: String,
    virtual_size_bytes: u64,
    tags: Option<Vec<String>>,
    volumes: Option<BTreeMap<String, serde_json::Value>>,
    has_default_command: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Image {
    pub(super) id: String,
    os: String,
    architecture: String,
    virtual_size_bytes: u64,
    pub(super) tags: Vec<String>,
    volume_targets: Vec<String>,
    has_default_command: bool,
    platform_supported: bool,
}
use crate::container_deployment_policy::{Create, image_id, target};
fn image(raw: &[u8]) -> Result<Image, Error> {
    let input: RawImage = serde_json::from_slice(raw).map_err(|_| Error::Unavailable)?;
    let mut tags = input.tags.unwrap_or_default();
    tags.sort();
    let volumes = input.volumes.unwrap_or_default();
    if !image_id(&input.id)
        || !text_valid(&input.os, 32)
        || !text_valid(&input.architecture, 32)
        || input.virtual_size_bytes > 16 * 1024u64.pow(4)
        || tags.len() > 32
        || tags.iter().any(|tag| !text_valid(tag, 512))
        || tags.windows(2).any(|pair| pair[0] == pair[1])
        || volumes.len() > 8
        || volumes.iter().any(|(path, value)| {
            !target(path) || !value.as_object().is_some_and(serde_json::Map::is_empty)
        })
    {
        return Err(Error::Unavailable);
    }
    let supported = input.os == "linux" && input.architecture == "amd64";
    Ok(Image {
        id: input.id,
        os: input.os,
        architecture: input.architecture,
        virtual_size_bytes: input.virtual_size_bytes,
        tags,
        volume_targets: volumes.into_keys().collect(),
        has_default_command: input.has_default_command,
        platform_supported: supported,
    })
}
pub(super) fn image_ids(deadline: Instant) -> Result<BTreeSet<String>, Error> {
    let raw = run(
        &["image", "ls", "--all", "--quiet", "--no-trunc"],
        384 * 1024,
        deadline,
        Duration::from_secs(3),
    )?;
    let text = std::str::from_utf8(&raw).map_err(|_| Error::Unavailable)?;
    let mut found = BTreeSet::new();
    for (index, line) in text.lines().enumerate() {
        if index >= 4096 || !image_id(line) {
            return Err(Error::Limit);
        }
        found.insert(line.to_owned());
        if found.len() > 128 {
            return Err(Error::Limit);
        }
    }
    Ok(found)
}
pub(super) fn inspect_images(
    selected: &BTreeSet<String>,
    deadline: Instant,
) -> Result<Vec<Image>, Error> {
    if selected.is_empty() {
        return Ok(Vec::new());
    }
    let mut args = vec!["image", "inspect", "--format", IMAGE_FORMAT];
    args.extend(selected.iter().map(String::as_str));
    let raw = run(&args, 512 * 1024, deadline, Duration::from_secs(3))?;
    let mut found = BTreeSet::new();
    let mut result = Vec::new();
    for line in raw.split(|v| *v == b'\n').filter(|line| !line.is_empty()) {
        let value = image(line)?;
        if !selected.contains(&value.id) || !found.insert(value.id.clone()) {
            return Err(Error::Unavailable);
        }
        result.push(value);
    }
    if &found != selected {
        return Err(Error::Unavailable);
    }
    result.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(result)
}
pub(crate) fn images() -> Result<serde_json::Value, Error> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let _lock = lock_ready()?;
    let ids = image_ids(deadline)?;
    let values = inspect_images(&ids, deadline)?;
    if ids != image_ids(deadline)? {
        return Err(Error::Unavailable);
    }
    Ok(serde_json::json!({"schemaVersion":1,"source":"openwrt","readOnly":true,"images":values}))
}
fn args_run(
    args: &[String],
    limit: usize,
    deadline: Instant,
    maximum: Duration,
) -> Result<Vec<u8>, Error> {
    run(
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
        limit,
        deadline,
        maximum,
    )
}
fn make_volume(name: &str, path: &str, deadline: Instant) -> Result<String, Error> {
    let volume = format!("elysium-app-{name}-{}", bundle::hex_sha256(path.as_bytes()));
    let args = vec![
        "volume".into(),
        "create".into(),
        "--driver".into(),
        "local".into(),
        "--label".into(),
        format!("io.elysium.creator={CREATOR}"),
        "--label".into(),
        format!("io.elysium.application={name}"),
        "--label".into(),
        format!("io.elysium.target={path}"),
        volume.clone(),
    ];
    let filter = format!("name={volume}");
    let existing = run(
        &["volume", "ls", "--quiet", "--filter", &filter],
        32768,
        deadline,
        Duration::from_secs(3),
    )?;
    let names = std::str::from_utf8(&existing).map_err(|_| Error::Unavailable)?;
    if !names.lines().any(|name| name == volume) {
        let response = args_run(&args, 4096, deadline, Duration::from_secs(3))?;
        if std::str::from_utf8(&response).ok().map(str::trim) != Some(volume.as_str()) {
            return Err(Error::Unavailable);
        }
    }
    let format = r#"{"name":{{json .Name}},"driver":{{json .Driver}},"scope":{{json .Scope}},"labels":{{json (index . "Labels")}},"options":{{json (index . "Options")}}}"#;
    let raw = run(
        &["volume", "inspect", "--format", format, &volume],
        8192,
        deadline,
        Duration::from_secs(3),
    )?;
    let value: serde_json::Value = serde_json::from_slice(&raw).map_err(|_| Error::Unavailable)?;
    if value["name"] != volume
        || value["driver"] != "local"
        || value["scope"] != "local"
        || !(value["options"].is_null()
            || value["options"]
                .as_object()
                .is_some_and(serde_json::Map::is_empty))
        || value["labels"]["io.elysium.creator"] != CREATOR
        || value["labels"]["io.elysium.application"] != name
        || value["labels"]["io.elysium.target"] != path
    {
        return Err(Error::ForeignVolume);
    }
    Ok(volume)
}
pub(crate) fn create(
    input: Create,
    authorize: impl Fn() -> Result<(), crate::auth::AuthHttpResponse>,
) -> Result<serde_json::Value, Error> {
    if !input.valid() {
        return Err(Error::InvalidSpec);
    }
    let deadline = Instant::now() + Duration::from_secs(30);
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
    let ids = list_ids(deadline)?;
    if ids.len() >= MAX_CONTAINERS {
        return Err(Error::Limit);
    }
    if inspect(&ids, deadline)?
        .iter()
        .any(|value| value.name == input.name)
    {
        return Err(Error::Exists);
    }
    if !image_ids(deadline)?.contains(&input.image_id) {
        return Err(Error::ImageAbsent);
    }
    let mut values = inspect_images(&BTreeSet::from([input.image_id.clone()]), deadline)?;
    let source = values.pop().ok_or(Error::Unavailable)?;
    if !source.platform_supported || (!source.has_default_command && input.command.is_empty()) {
        return Err(Error::InvalidSpec);
    }
    let mut targets: BTreeSet<String> = source.volume_targets.into_iter().collect();
    if let Some(path) = input.data_target {
        targets.insert(path);
    }
    if targets.len() > 8 {
        return Err(Error::InvalidSpec);
    }
    let memory = input.memory_bytes.to_string();
    let cpus = format!("{}.{:03}", input.cpu_milli / 1000, input.cpu_milli % 1000);
    let mut args = vec![
        "container".into(),
        "create".into(),
        "--pull".into(),
        "never".into(),
        "--name".into(),
        input.name.clone(),
        "--network".into(),
        input.network_mode,
        "--cap-drop".into(),
        "ALL".into(),
        "--security-opt".into(),
        "no-new-privileges".into(),
        "--pids-limit".into(),
        "128".into(),
        "--memory".into(),
        memory.clone(),
        "--memory-swap".into(),
        memory,
        "--cpus".into(),
        cpus,
        "--restart".into(),
        "unless-stopped".into(),
        "--label".into(),
        format!("io.elysium.creator={CREATOR}"),
    ];
    for path in targets {
        authorize().map_err(Error::Authorization)?;
        guard.validate().map_err(|_| Error::Busy)?;
        let volume = make_volume(&input.name, &path, deadline)?;
        args.extend([
            "--mount".into(),
            format!("type=volume,src={volume},dst={path}"),
        ]);
    }
    for variable in input.environment {
        args.extend([
            "--env".into(),
            format!("{}={}", variable.name, variable.value),
        ]);
    }
    args.extend(["--".into(), input.image_id.clone()]);
    args.extend(input.command);
    authorize().map_err(Error::Authorization)?;
    guard.validate().map_err(|_| Error::Busy)?;
    let raw =
        args_run(&args, 4096, deadline, Duration::from_secs(8)).map_err(|_| Error::Unconfirmed)?;
    let id = std::str::from_utf8(&raw)
        .map_err(|_| Error::Unconfirmed)?
        .trim();
    if !id_valid(id) {
        return Err(Error::Unconfirmed);
    }
    let mut value =
        inspect(&BTreeSet::from([id.to_owned()]), deadline).map_err(|_| Error::Unconfirmed)?;
    let value = value.pop().ok_or(Error::Unconfirmed)?;
    if value.name != input.name || value.image_id != input.image_id || value.status != "created" {
        return Err(Error::Unconfirmed);
    }
    Ok(serde_json::json!({"schemaVersion":1,"container":value}))
}
pub(crate) fn remove(
    id: &str,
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
    let mut value = inspect(&BTreeSet::from([id.to_owned()]), deadline)?;
    let value = value.pop().ok_or(Error::Unavailable)?;
    if !["created", "exited", "dead"].contains(&value.status.as_str()) {
        return Err(Error::Unsupported);
    }
    let format = r#"{{with index .Config "Labels"}}{{json (index . "io.elysium.creator")}}{{else}}null{{end}}"#;
    let raw = run(
        &["container", "inspect", "--format", format, id],
        4096,
        deadline,
        Duration::from_secs(3),
    )?;
    if serde_json::from_slice::<Option<String>>(&raw)
        .map_err(|_| Error::Unavailable)?
        .as_deref()
        != Some(CREATOR)
    {
        return Err(Error::NotManaged);
    }
    authorize().map_err(Error::Authorization)?;
    guard.validate().map_err(|_| Error::Busy)?;
    run(
        &["container", "rm", id],
        4096,
        deadline,
        Duration::from_secs(10),
    )
    .map_err(|_| Error::Unconfirmed)?;
    if list_ids(deadline)?.contains(id) {
        return Err(Error::Unconfirmed);
    }
    Ok(serde_json::json!({"schemaVersion":1,"id":id,"removed":true,"volumesPreserved":true}))
}
