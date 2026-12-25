//! Inspect a selected, unmounted secondary partition with read-only block access.
use super::*;
use std::{
    os::unix::fs::FileExt,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};

const BLOCK_SIZE: libc::c_ulong = 0x8008_1272; // Linux x86_64 BLKGETSIZE64
const DISK_SEQUENCE: libc::c_ulong = 0x8008_1280; // Linux x86_64 BLKGETDISKSEQ
const MAX_WAIT: Duration = Duration::from_secs(2);
static ACTIVE: AtomicBool = AtomicBool::new(false);

#[derive(Debug)]
pub(crate) enum PreviewError {
    Invalid,
    NotFound,
    Protected,
    Changed,
    InvalidGeometry,
    Busy,
    Timeout,
    Unavailable,
}

struct Permit;
impl Drop for Permit {
    fn drop(&mut self) {
        ACTIVE.store(false, Ordering::Release);
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Preview {
    schema_version: u8,
    partition_id: String,
    partition_bytes: u64,
    format: &'static str,
    filesystem: Option<Geometry>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Geometry {
    capacity_bytes: u64,
    block_bytes: u64,
    clean_flag: bool,
    journal_replay_required: bool,
}

pub(crate) fn observe(input: &str) -> Result<Preview, PreviewError> {
    let id = parse_id(input)?;
    ACTIVE
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .map_err(|_| PreviewError::Busy)?;
    let permit = Permit;
    let (sender, receiver) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("storage-volume-preview".into())
        .spawn(move || {
            let result = read_partition(id);
            drop(permit);
            let _ = sender.send(result);
        })
        .map_err(|_| PreviewError::Unavailable)?;
    receiver
        .recv_timeout(MAX_WAIT)
        .map_err(|error| match error {
            mpsc::RecvTimeoutError::Timeout => PreviewError::Timeout,
            mpsc::RecvTimeoutError::Disconnected => PreviewError::Unavailable,
        })?
}

fn parse_id(input: &str) -> Result<String, PreviewError> {
    let id = storage_disks::device_identifier(input).map_err(|_| PreviewError::Invalid)?;
    if id != input {
        return Err(PreviewError::Invalid);
    }
    Ok(id)
}

fn available_partition(id: &str) -> Result<u64, PreviewError> {
    use storage_disks::SecondaryPartition;
    let selected = storage_disks::secondary_partition(id).map_err(|error| {
        if error.kind() == io::ErrorKind::WouldBlock {
            PreviewError::Busy
        } else {
            PreviewError::Unavailable
        }
    })?;
    match selected {
        SecondaryPartition::Available(capacity) => Ok(capacity),
        SecondaryPartition::Absent => Err(PreviewError::NotFound),
        SecondaryPartition::Protected => Err(PreviewError::Protected),
    }
}

fn read_partition(id: String) -> Result<Preview, PreviewError> {
    inspect_partition(&id).map(|(preview, _, _)| preview)
}

pub(super) fn inspect_partition(input: &str) -> Result<(Preview, File, u64), PreviewError> {
    let id = parse_id(input)?;
    let capacity = available_partition(&id)?;
    if capacity < 2048 {
        return Err(PreviewError::InvalidGeometry);
    }
    let path = sysfs_partition(&id)?;
    let parent = path.parent().ok_or(PreviewError::Changed)?;
    let name = path
        .file_name()
        .and_then(|entry| entry.to_str())
        .ok_or(PreviewError::Changed)?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
    {
        return Err(PreviewError::Changed);
    }
    let sequence = read_disk_sequence(parent)?;
    let device = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(Path::new("/dev").join(name))
        .map_err(|_| PreviewError::Unavailable)?;
    let meta = device.metadata().map_err(|_| PreviewError::Unavailable)?;
    if meta.mode() & 0o002 != 0
        || device_key(&device).map_err(|_| PreviewError::Changed)? != id
        || block_info(&device, BLOCK_SIZE)? != capacity
        || block_info(&device, DISK_SEQUENCE)? != sequence
    {
        return Err(PreviewError::Changed);
    }
    let mut superblock = [0; 1024];
    device
        .read_exact_at(&mut superblock, 1024)
        .map_err(|_| PreviewError::Unavailable)?;
    if sysfs_partition(&id)? != path
        || read_disk_sequence(parent)? != sequence
        || block_info(&device, DISK_SEQUENCE)? != sequence
        || block_info(&device, BLOCK_SIZE)? != capacity
        || available_partition(&id)? != capacity
    {
        return Err(PreviewError::Changed);
    }
    let (format, filesystem) = identify(&superblock, capacity)?;
    Ok((
        Preview {
            schema_version: 1,
            partition_id: id,
            partition_bytes: capacity,
            format,
            filesystem,
        },
        device,
        sequence,
    ))
}

impl Preview {
    pub(super) fn clean_ext4(&self) -> bool {
        self.format == "ext4"
            && self
                .filesystem
                .as_ref()
                .is_some_and(|geometry| geometry.clean_flag && !geometry.journal_replay_required)
    }
}

pub(super) fn validate_held(
    device: &File,
    preview: &Preview,
    sequence: u64,
) -> Result<(), PreviewError> {
    if block_info(device, DISK_SEQUENCE)? != sequence
        || block_info(device, BLOCK_SIZE)? != preview.partition_bytes
    {
        return Err(PreviewError::Changed);
    }
    Ok(())
}

fn sysfs_partition(id: &str) -> Result<PathBuf, PreviewError> {
    let path = fs::canonicalize(Path::new("/sys/dev/block").join(id))
        .map_err(|_| PreviewError::Changed)?;
    if !path.starts_with("/sys/devices")
        || path.starts_with("/sys/devices/virtual")
        || !path
            .join("partition")
            .try_exists()
            .map_err(|_| PreviewError::Changed)?
    {
        return Err(PreviewError::Changed);
    }
    Ok(path)
}

fn read_disk_sequence(parent: &Path) -> Result<u64, PreviewError> {
    storage_disks::number(&parent.join("diskseq")).map_err(|_| PreviewError::Changed)
}

fn block_info(device: &File, request: libc::c_ulong) -> Result<u64, PreviewError> {
    let mut value = 0u64;
    if unsafe { libc::ioctl(device.as_raw_fd(), request as _, &mut value) } != 0 {
        return Err(PreviewError::Unavailable);
    }
    Ok(value)
}

fn identify(
    raw: &[u8; 1024],
    partition_bytes: u64,
) -> Result<(&'static str, Option<Geometry>), PreviewError> {
    if raw[0x38..0x3a] != [0x53, 0xef] {
        return Ok(("unrecognized", None));
    }
    let (capacity_bytes, block_bytes) =
        data_growth::ext_geometry(raw).map_err(|_| PreviewError::InvalidGeometry)?;
    if capacity_bytes < 2048 || capacity_bytes > partition_bytes {
        return Err(PreviewError::InvalidGeometry);
    }
    let features = u32::from_le_bytes(raw[0x60..0x64].try_into().unwrap());
    let state = u16::from_le_bytes(raw[0x3a..0x3c].try_into().unwrap());
    let format = if features & 0x40 != 0 {
        "ext4"
    } else {
        "extFamily"
    };
    Ok((
        format,
        Some(Geometry {
            capacity_bytes,
            block_bytes,
            clean_flag: state == 1,
            journal_replay_required: features & 0x4 != 0,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filesystem_kind_and_clean_flags_obey_geometry_limits() {
        let mib = 1024 * 1024;
        let mut raw = [0; 1024];
        let (kind, none) = identify(&raw, 16 * mib).unwrap();
        assert_eq!(kind, "unrecognized");
        assert!(none.is_none());

        raw[0x38..0x3a].copy_from_slice(&[0x53, 0xef]);
        raw[0x18..0x1c].copy_from_slice(&2u32.to_le_bytes());
        raw[0x04..0x08].copy_from_slice(&4096u32.to_le_bytes());
        raw[0x3a..0x3c].copy_from_slice(&1u16.to_le_bytes());
        raw[0x60..0x64].copy_from_slice(&0x40u32.to_le_bytes());
        let (kind, geometry) = identify(&raw, 16 * mib).unwrap();
        let geometry = geometry.unwrap();
        assert_eq!(kind, "ext4");
        assert_eq!(
            (geometry.capacity_bytes, geometry.block_bytes),
            (16 * mib, 4096)
        );
        assert!(geometry.clean_flag && !geometry.journal_replay_required);
        assert!(matches!(
            identify(&raw, 8 * mib),
            Err(PreviewError::InvalidGeometry)
        ));

        raw[0x3a..0x3c].copy_from_slice(&2u16.to_le_bytes());
        raw[0x60..0x64].copy_from_slice(&4u32.to_le_bytes());
        let (kind, geometry) = identify(&raw, 16 * mib).unwrap();
        let geometry = geometry.unwrap();
        assert_eq!(kind, "extFamily");
        assert!(!geometry.clean_flag && geometry.journal_replay_required);
    }

    #[test]
    fn accepts_only_the_canonical_observed_device_number() {
        assert_eq!(parse_id("254:17").unwrap(), "254:17");
        for value in [
            "/dev/vdb1",
            "0254:17",
            "254:017",
            "254:17&volume=x",
            "254:17 ",
            "254::17",
        ] {
            assert!(
                matches!(parse_id(value), Err(PreviewError::Invalid)),
                "{value}"
            );
        }
    }
}
