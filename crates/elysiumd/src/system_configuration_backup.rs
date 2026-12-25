//! Bounded configuration recovery points on the installed shared Data volume.
use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::time::{SystemTime, UNIX_EPOCH};

const DIRECTORY: &str = "configuration-backups";
const MAX_BACKUPS: usize = 8;
const MAX_BYTES: u64 = 5 * 1024 * 1024;
const TEMPORARY: &str = ".pending";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecoveryPoint {
    id: String,
    created_at_epoch_seconds: u64,
    file_count: usize,
    pub(super) configuration_sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Record {
    schema_version: u8,
    metadata: RecoveryPoint,
    files: BTreeMap<String, String>,
}

pub fn create_recovery_point() -> io::Result<RecoveryPoint> {
    let lock = Lock::acquire()?;
    assert_network_quiescent()?;
    let original = capture_configuration()?;
    let hashes = configuration_hashes(&original);
    let digest = bundle::hex_sha256(&serde_json::to_vec(&hashes)?);
    let _data = data::open_root()?;
    let directory = Path::new(data::DATA_ROOT).join(DIRECTORY);
    ensure_directory(&directory)?;
    require_private_directory(&directory)?;
    clear_interrupted_write(&directory)?;
    let existing = read_points(&directory)?;
    if let Some(last) = existing.last()
        && last.configuration_sha256 == digest
    {
        return Ok(last.clone());
    }
    if existing.len() >= MAX_BACKUPS {
        return Err(refused("configuration recovery point limit reached"));
    }
    let previous = existing
        .last()
        .map_or(0, |point| parse_id(&point.id).unwrap());
    let id = previous
        .checked_add(1)
        .ok_or_else(|| refused("recovery point sequence exhausted"))?;
    let metadata = RecoveryPoint {
        id: format!("{id:020}"),
        created_at_epoch_seconds: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs(),
        file_count: original.len(),
        configuration_sha256: digest,
    };
    let record = Record {
        schema_version: 1,
        metadata: metadata.clone(),
        files: original
            .into_iter()
            .map(|(name, bytes)| (name, STANDARD.encode(bytes)))
            .collect(),
    };
    let bytes = serde_json::to_vec(&record)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(refused("configuration recovery point is too large"));
    }
    let temporary = directory.join(TEMPORARY);
    let target = directory.join(format!("{}.json", metadata.id));
    let result = (|| {
        new_file(&temporary, &bytes, 0o600)?;
        assert_network_quiescent()?;
        if configuration_hashes(&capture_configuration()?) != hashes {
            return Err(refused("configuration changed during backup"));
        }
        lock.validate()?;
        publish(&temporary, &target)?;
        File::open(&directory)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result?;
    Ok(metadata)
}

pub fn list_recovery_points() -> io::Result<Vec<RecoveryPoint>> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "configuration recovery points require local root authority",
        ));
    }
    let _data = data::open_root()?;
    let directory = Path::new(data::DATA_ROOT).join(DIRECTORY);
    match fs::symlink_metadata(&directory) {
        Ok(_) => read_points(&directory),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

fn publish(temporary: &Path, target: &Path) -> io::Result<()> {
    let temporary = CString::new(temporary.as_os_str().as_encoded_bytes())?;
    let target = CString::new(target.as_os_str().as_encoded_bytes())?;
    if unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            temporary.as_ptr(),
            libc::AT_FDCWD,
            target.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn require_private_directory(directory: &Path) -> io::Result<()> {
    check_parents(&directory.join(TEMPORARY))?;
    let metadata = fs::symlink_metadata(directory)?;
    if metadata.mode() & 0o7777 != 0o700 {
        return Err(refused("configuration recovery directory is not private"));
    }
    Ok(())
}

fn clear_interrupted_write(directory: &Path) -> io::Result<()> {
    let path = directory.join(TEMPORARY);
    match fs::symlink_metadata(&path) {
        Ok(meta) if private_file(&meta) => fs::remove_file(path),
        Ok(_) => Err(refused("invalid interrupted configuration backup")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn private_file(metadata: &fs::Metadata) -> bool {
    metadata.is_file()
        && metadata.uid() == 0
        && metadata.nlink() == 1
        && metadata.mode() & 0o7777 == 0o600
        && metadata.len() <= MAX_BYTES
}

fn parse_id(value: &str) -> Option<u64> {
    if value.len() != 20 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse::<u64>().ok().filter(|id| *id > 0)
}

pub(super) fn supported_backup_path(name: &str) -> bool {
    if let Some(name) = name.strip_prefix("etc/config/") {
        return CONFIGS.contains(&name);
    }
    if let Some(name) = name.strip_prefix("etc/elysium/network-role-state.d/role-plan-") {
        return name.strip_suffix(".json").and_then(parse_id).is_some();
    }
    matches!(
        name,
        "etc/elysium/auth/admin.json"
            | "etc/elysium/access-policy.json"
            | "etc/elysium/containers.json"
            | "etc/elysium/update/channel.json"
            | "etc/dropbear/authorized_keys"
            | "etc/dropbear/dropbear_ed25519_host_key"
            | "etc/dropbear/dropbear_rsa_host_key"
    )
}

pub(crate) fn is_recovery_point_id(value: &str) -> bool {
    parse_id(value).is_some()
}

pub(super) fn read_recovery_point(
    id: &str,
) -> io::Result<(RecoveryPoint, BTreeMap<String, Vec<u8>>)> {
    if !is_recovery_point_id(id) {
        return Err(refused("invalid configuration recovery point ID"));
    }
    let _data = data::open_root()?;
    let directory = Path::new(data::DATA_ROOT).join(DIRECTORY);
    require_private_directory(&directory)?;
    read_point(&directory.join(format!("{id}.json")), id)
}

fn read_point(path: &Path, id: &str) -> io::Result<(RecoveryPoint, BTreeMap<String, Vec<u8>>)> {
    if !private_file(&fs::symlink_metadata(path)?) {
        return Err(refused("invalid configuration recovery point file"));
    }
    let record: Record = serde_json::from_slice(&trusted_file(path, MAX_BYTES)?)?;
    if record.schema_version != 1
        || record.metadata.id != id
        || record.metadata.file_count != record.files.len()
        || !record.files.contains_key("etc/elysium/auth/admin.json")
    {
        return Err(refused("invalid configuration recovery point metadata"));
    }
    let files = record
        .files
        .into_iter()
        .map(|(name, content)| {
            if !supported_backup_path(&name) {
                return Err(refused("unsupported configuration recovery point path"));
            }
            let bytes = STANDARD
                .decode(content)
                .map_err(|_| refused("invalid encoded configuration backup"))?;
            let limit = if name.starts_with("etc/config/") {
                256 * 1024
            } else {
                64 * 1024
            };
            if bytes.len() > limit {
                return Err(refused("configuration recovery point file is too large"));
            }
            Ok((name, bytes))
        })
        .collect::<io::Result<BTreeMap<_, _>>>()?;
    let hashes = configuration_hashes(&files);
    if bundle::hex_sha256(&serde_json::to_vec(&hashes)?) != record.metadata.configuration_sha256 {
        return Err(refused("configuration recovery point digest differs"));
    }
    Ok((record.metadata, files))
}

fn read_points(directory: &Path) -> io::Result<Vec<RecoveryPoint>> {
    require_private_directory(directory)?;
    let mut points = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == TEMPORARY {
            continue;
        }
        let id = name
            .to_str()
            .and_then(|name| name.strip_suffix(".json"))
            .filter(|id| parse_id(id).is_some())
            .ok_or_else(|| refused("unexpected file in the recovery point store"))?;
        if points.len() >= MAX_BACKUPS {
            return Err(refused("configuration recovery point limit exceeded"));
        }
        points.push(read_point(&entry.path(), id)?.0);
    }
    points.sort_unstable_by(|left, right| left.id.cmp(&right.id));
    Ok(points)
}
