//! Persistent minimum free space for native file upload admission.
use super::*;

pub(super) const DEFAULT_BYTES: u64 = 16 * 1024 * 1024;
pub(super) const MAX_BYTES: u64 = 16 * 1024u64.pow(4);
const DIRECTORY: &std::ffi::CStr = c"storage-policy";
const FILE_NAME: &std::ffi::CStr = c"upload-reserve.json";

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Setting {
    schema_version: u8,
    minimum_free_bytes: u64,
}

pub(super) fn valid(value: u64) -> bool {
    (DEFAULT_BYTES..=MAX_BYTES).contains(&value)
}

fn open_directory(data: &File) -> io::Result<File> {
    let folder = storage_files::open_beneath(data, DIRECTORY, libc::O_RDONLY | libc::O_DIRECTORY)?;
    let meta = folder.metadata()?;
    if meta.uid() != 0 || meta.mode() & 0o7777 != 0o700 {
        return Err(refused("storage policy directory is not trusted"));
    }
    Ok(folder)
}

pub(super) fn read(data: &File) -> io::Result<u64> {
    let folder = match open_directory(data) {
        Ok(value) => value,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(DEFAULT_BYTES),
        Err(error) => return Err(error),
    };
    let Some(raw) = private_state::read_bounded(&folder, FILE_NAME, 512)? else {
        return Ok(DEFAULT_BYTES);
    };
    if raw.trim_ascii_start().first() != Some(&b'{') {
        return Err(refused("stored upload reserve is invalid"));
    }
    let setting: Setting = serde_json::from_slice(&raw)?;
    if setting.schema_version != 1 || !valid(setting.minimum_free_bytes) {
        return Err(refused("stored upload reserve is invalid"));
    }
    Ok(setting.minimum_free_bytes)
}

pub(super) fn write(data: &File, value: u64) -> io::Result<()> {
    application_data::private_child(data, "storage-policy")?;
    let folder = open_directory(data)?;
    let mut bytes = serde_json::to_vec(&Setting {
        schema_version: 1,
        minimum_free_bytes: value,
    })?;
    bytes.push(b'\n');
    private_state::replace_recoverable(&folder, FILE_NAME, c"upload-reserve.next", &bytes)
}

pub(super) fn response(minimum: u64) -> serde_json::Value {
    serde_json::json!({
        "schemaVersion": 1,
        "scope": "nativeFileUploads",
        "minimumFreeBytes": minimum,
        "defaultMinimumFreeBytes": DEFAULT_BYTES,
        "maximumMinimumFreeBytes": MAX_BYTES,
    })
}
