//! Development-only U3 preparation. Derives inactive device from installed GPT;
//! never accepts a target path and never changes boot selection.
use crate::system_update_bundle::{self as bundle, PayloadKind, UpdatePolicy};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
};

const STATE: &str = "/etc/elysium/update";
const CONFIGS: &[&str] = &[
    "network", "dhcp", "firewall", "mwan3", "ddns", "system", "elysiumd", "rpcd", "dropbear",
];
const ROOT_BYTES: u64 = bundle::ROOT_BYTES;
const MAX_ROOT_SLOT_BYTES: u64 = 16 * 1024 * 1024 * 1024;

fn valid_root_slot_capacity(sectors: u64) -> bool {
    sectors.checked_mul(512).is_some_and(|bytes| {
        (ROOT_BYTES..=MAX_ROOT_SLOT_BYTES).contains(&bytes) && bytes.is_multiple_of(1024 * 1024)
    })
}
#[path = "app_install.rs"]
pub(crate) mod app_install;
#[path = "app_platform.rs"]
pub(crate) mod app_platform;

pub fn bootstrap_applications(repair: bool) -> io::Result<()> {
    app_platform::bootstrap::run(repair)
}
#[path = "app_release.rs"]
pub(crate) mod app_release;
#[path = "app_services.rs"]
pub(crate) mod app_services;
#[path = "app_update.rs"]
pub(crate) mod app_update;
#[path = "system_update_boot.rs"]
mod boot;
#[path = "system_update_single.rs"]
pub(crate) mod single;
pub use boot::{arm, arm_configuration_restore, cancel, health};
pub(crate) use boot::{arm_matching, cancel_matching, reboot_matching};
#[path = "system_update_configuration.rs"]
mod configuration;
pub use configuration::inherit_configuration;
#[path = "system_configuration_backup.rs"]
mod configuration_backup;
pub(crate) use configuration_backup::is_recovery_point_id;
pub use configuration_backup::{create_recovery_point, list_recovery_points};
#[path = "system_configuration_restore.rs"]
mod configuration_restore;
pub use configuration_restore::ConfigurationRestore;
#[path = "system_restart.rs"]
mod restart;
pub(crate) use restart::prepare_system_restart;
#[path = "system_update_status.rs"]
mod status;
pub(crate) use status::restore_snapshot;
pub use status::snapshot as status_snapshot;
#[path = "system_update_data.rs"]
mod data;
pub use data::mount_data_volume;
#[path = "application_data.rs"]
mod application_data;
pub(crate) use application_data::chat_data_directory;
pub use application_data::{application_data_directory, storage_pool_snapshot};
#[path = "system_boot_journal.rs"]
mod boot_journal;
pub use boot_journal::{boot_journal_snapshot, initialize_boot_journal, observe_boot_journal};
#[path = "system_boot_mode.rs"]
mod boot_mode;
#[path = "container_management.rs"]
pub(crate) mod container_management;
#[path = "container_runtime.rs"]
mod container_runtime;
#[path = "container_supervision.rs"]
mod container_supervision;
#[path = "private_runtime_state.rs"]
mod private_state;
pub(crate) use private_state::{
    read_bounded as read_app_record, replace_recoverable as replace_app_record,
};
#[path = "world_management.rs"]
mod world_management;
pub use boot_mode::{BootMode, boot_mode_snapshot, initialize_boot_mode, set_next_boot_mode};
pub use world_management::{
    WorldRuntimeChange, world_apply, world_boot_guard_required, world_dashboard, world_delete,
    world_disable, world_download_error, world_enable, world_import, world_logs,
    world_measure_targets, world_mode, world_nodes, world_profile_revision, world_refresh,
    world_refresh_resources, world_refresh_subscription, world_rule_resources_error, world_runtime_change,
    world_runtime_configuration, world_runtime_connections, world_runtime_delay,
    world_runtime_groups, world_save_subscription, world_select, world_source_text, world_sources,
    world_recover_interrupted_trial, world_status, world_transition_error, world_validate_yaml,
};
#[path = "storage_directories.rs"]
pub(crate) mod directories;
#[path = "storage_file_move.rs"]
pub(crate) mod file_move;
#[path = "storage_file_upload.rs"]
pub(crate) mod file_upload;
#[path = "storage_recycle.rs"]
pub(crate) mod recycle;
#[path = "storage_disks.rs"]
pub(crate) mod storage_disks;
#[path = "storage_external.rs"]
pub(crate) mod storage_external;
#[path = "storage_files.rs"]
pub(crate) mod storage_files;
pub use storage_external::file_cli as external_file_cli;
pub use storage_external::run_cli as browse_external_page_cli;
#[path = "storage_filesystem_preview.rs"]
pub(crate) mod storage_filesystem_preview;
#[path = "storage_usage.rs"]
pub(crate) mod storage_usage;
pub use container_runtime::{
    container_recovery_snapshot, container_runtime_configuration, container_snapshot,
    set_containers_enabled,
};
#[path = "system_update_data_growth.rs"]
mod data_growth;
pub use data_growth::{grow_data_volume, repair_factory_gpt};
#[path = "system_data_partition_expand.rs"]
mod data_partition_expand;
pub(crate) use data_partition_expand::foreign_backup_valid as maintenance_foreign_backup_valid;
pub(crate) use data_partition_expand::stale_backup_valid as maintenance_stale_backup_valid;
pub(crate) use data_partition_expand::known_backup_valid as maintenance_known_backup_valid;
#[path = "storage_maintenance.rs"]
pub mod storage_maintenance;
pub use data_partition_expand::{
    data_partition_plan, expand_data_partition, expand_data_partition_to,
};
#[path = "system_root_growth.rs"]
mod root_growth;
pub use root_growth::grow_root_volume;
#[path = "system_locale_device.rs"]
pub(crate) mod locale;
#[path = "system_access_policy.rs"]
mod access_policy;
pub(crate) use access_policy::{ssh_settings, update_ssh};
pub use access_policy::apply_access_policy;
#[path = "system_update_remote.rs"]
mod remote;
#[path = "system_download.rs"]
mod download;
pub(crate) use download::{Control as DownloadControl, Download, Route as DownloadRoute};
#[path = "system_github.rs"]
mod system_github;
pub(crate) use remote::{download_release, release_snapshot};
#[path = "system_update_sparse.rs"]
mod sparse;
pub(crate) use sparse::append_sparse;

#[path = "system_update_spool.rs"]
mod spool;
pub(crate) use spool::{
    UploadError, discard_upload, prepare_staged, stage_upload, staged_status,
};

fn refused(message: &str) -> io::Error {
    io::Error::other(message)
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstalledPolicy {
    pub schema_version: u32,
    pub development: bool,
    pub release_counter: u64,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Partition {
    partuuid: String,
    start_sector: u64,
    sectors: u64,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Layout {
    schema_version: u32,
    layout: String,
    disk_guid: String,
    partitions: BTreeMap<String, Partition>,
    root_image_sha256: String,
    development: bool,
    boot_metadata: String,
    #[serde(default, skip_serializing_if = "growth_disabled")]
    data_growth: bool,
}
const SINGLE_LAYOUT: &str = "elysium-single-v1-development";
fn valid_candidate(active:&str,candidate:&str) -> bool {
    matches!((active,candidate),("A","B") | ("B","A") | ("system","system"))
}

impl Layout {
    fn system_capacity(&self) -> io::Result<u64> {
        if self.layout != SINGLE_LAYOUT {
            return Ok(0);
        }
        self.partitions.get("system")
            .and_then(|part| part.sectors.checked_mul(512))
            .filter(|size| (ROOT_BYTES..=bundle::MAX_SINGLE_ROOT_BYTES).contains(size))
            .ok_or_else(|| refused("invalid installed system capacity"))
    }

    fn partition_names(&self) -> io::Result<&'static [&'static str]> {
        let names: &[&str] = match (self.layout.as_str(), self.boot_metadata.as_str()) {
            ("elysium-ab-v1-development", "split-env-v1") => &["efi", "A", "B", "data"],
            (SINGLE_LAYOUT, "single-root-v1") => &["efi", "system", "data"],
            _ => return Err(refused("unknown installed disk layout")),
        };
        if self.schema_version != 1 || !self.development || self.partitions.len() != names.len()
            || names.iter().any(|name| !self.partitions.contains_key(*name))
        {
            return Err(refused("installed partition map differs from its layout"));
        }
        Ok(names)
    }
}
fn growth_disabled(value: &bool) -> bool {
    !*value
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreparedUpdate {
    pub schema_version: u32,
    pub phase: String,
    pub active_slot: String,
    pub candidate_slot: String,
    pub release_counter: u64,
    pub version: String,
    pub manifest_sha256: String,
    pub kernel_sha256: String,
    pub kernel_bytes: u64,
    pub root_payload_sha256: String,
    pub filesystem_uuid: String,
    pub configuration_sha256: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration_restore: Option<ConfigurationRestore>,
    pub boot_selection_changed: bool,
    pub wan_required: bool,
}

fn check_parents(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| refused("missing trusted state parent"))?;
    let relative = parent
        .strip_prefix("/")
        .map_err(|_| refused("absolute trusted state path required"))?;
    check_directory_chain(Path::new("/"), relative)
}
fn check_directory_chain(anchor: &Path, relative: &Path) -> io::Result<()> {
    let mut cursor = anchor.to_path_buf();
    let mut directories = vec![cursor.clone()];
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err(refused("directory traversal refused"));
        };
        cursor.push(name);
        directories.push(cursor.clone());
    }
    for directory in directories {
        let m = fs::symlink_metadata(directory)?;
        if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o022 != 0 {
            return Err(refused("trusted state parent is linked or writable"));
        }
    }
    Ok(())
}
fn trusted_file(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    check_parents(path)?;
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.uid() != 0 || m.nlink() != 1 || m.mode() & 0o022 != 0 || m.len() > max {
        return Err(refused("untrusted installed state file"));
    }
    let mut value = Vec::new();
    Read::by_ref(&mut f).take(max + 1).read_to_end(&mut value)?;
    if value.len() as u64 > max {
        return Err(refused("installed state file grew"));
    }
    Ok(value)
}
fn json_file<T: for<'a> Deserialize<'a>>(path: &Path) -> io::Result<T> {
    serde_json::from_slice(&trusted_file(path, 64 * 1024)?).map_err(io::Error::other)
}
fn new_file(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    check_parents(path)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}
fn ensure_directory(path: &Path) -> io::Result<()> {
    let mut ancestors: Vec<_> = path.ancestors().collect();
    ancestors.reverse();
    for directory in ancestors {
        match fs::symlink_metadata(directory) {
            Ok(m) if m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0 => (),
            Ok(_) => return Err(refused("candidate directory is linked or writable")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(directory)?;
                fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
fn replace_file(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let temporary = path.with_extension(format!("update-{}", std::process::id()));
    new_file(&temporary, bytes, mode)?;
    fs::rename(&temporary, path)?;
    File::open(path.parent().unwrap())?.sync_all()
}
struct Lock {
    _file: File,
    native: crate::package_native_lock::NativeApkLock,
    _coordinator: Option<crate::package_coordinator::Coordinator>,
    mutation: crate::system_mutation::Exclusive,
}
impl Lock {
    fn acquire() -> io::Result<Self> {
        let lock = Self::for_maintenance()?;
        if Path::new(storage_maintenance::ARMED_LOCK).try_exists()? {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "storage maintenance awaits reboot",
            ));
        }
        Ok(lock)
    }
    fn for_maintenance() -> io::Result<Self> {
        let mutation = crate::system_mutation::Exclusive::acquire()
            .map_err(|e| io::Error::new(e.kind(), format!("system mutation coordination: {e}")))?;
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open("/tmp/elysium-system-update.lock")?;
        let m = f.metadata()?;
        if !m.is_file()
            || m.uid() != 0
            || m.nlink() != 1
            || m.mode() & 0o777 != 0o600
            || m.len() != 0
        {
            return Err(refused("invalid update lock"));
        }
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(refused("another system update is active"));
        }
        let package_root = Path::new("/etc/elysium/package-transactions");
        let coordinator = if package_root.try_exists()? {
            let value =
                crate::package_coordinator::Coordinator::open(package_root).map_err(|e| {
                    io::Error::new(e.kind(), format!("package transaction coordination: {e}"))
                })?;
            value.assert_system_update_quiescent()?;
            Some(value)
        } else {
            None
        };
        let native =
            crate::package_native_lock::NativeApkLock::acquire_for_system_update(&mutation)
                .map_err(|e| io::Error::new(e.kind(), format!("native APK coordination: {e}")))?;
        Ok(Self {
            _file: f,
            mutation,
            native,
            _coordinator: coordinator,
        })
    }
    fn validate(&self) -> io::Result<()> {
        self.mutation.validate()?;
        self.native.validate()
    }
}

fn uuid_bytes(value: &str) -> io::Result<[u8; 16]> {
    if value.len() != 36
        || ![8, 13, 18, 23]
            .into_iter()
            .all(|i| value.as_bytes()[i] == b'-')
    {
        return Err(refused("invalid partition UUID"));
    }
    let raw = value.replace('-', "");
    if raw.len() != 32
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(refused("invalid partition UUID"));
    }
    let mut bytes = [0; 16];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).map_err(io::Error::other)?;
    }
    bytes[..4].reverse();
    bytes[4..6].reverse();
    bytes[6..8].reverse();
    Ok(bytes)
}
fn slot_from_cmdline(text: &str, layout: &Layout) -> io::Result<String> {
    let tokens: Vec<_> = text.split_whitespace().collect();
    let slots: Vec<_> = tokens
        .iter()
        .filter_map(|s| s.strip_prefix("elysium.slot="))
        .collect();
    let roots: Vec<_> = tokens
        .iter()
        .filter_map(|s| s.strip_prefix("root=PARTUUID="))
        .collect();
    let layouts: Vec<_> = tokens.iter().filter_map(|s| s.strip_prefix("elysium.layout=")).collect();
    if layout.layout == SINGLE_LAYOUT {
        layout.partition_names()?;
        if layouts == ["single-v1"] && (slots.is_empty() || slots == ["system"])
            && roots.len() == 1 && roots[0] == layout.partitions["system"].partuuid
            && tokens.iter().filter(|s| s.starts_with("root=")).count() == 1
        {
            return Ok("system".into());
        }
        return Err(refused("running root does not match installed single system"));
    }
    if slots.len() != 1
        || roots.len() != 1
        || !["A", "B"].contains(&slots[0])
        || layouts != ["ab-v1"]
        || layout
            .partitions
            .get(slots[0])
            .is_none_or(|p| p.partuuid != roots[0])
    {
        return Err(refused("running root does not match installed A/B layout"));
    }
    Ok(slots[0].into())
}
fn mounted_devices(text: &str) -> io::Result<BTreeMap<String, Vec<String>>> {
    let mut devices: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if text.len() > 1024 * 1024 {
        return Err(refused("mount inventory exceeds limit"));
    }
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 10 || fields[2].split(':').count() != 2 {
            return Err(refused("invalid mount inventory"));
        }
        devices
            .entry(fields[2].into())
            .or_default()
            .push(fields[4].into());
    }
    Ok(devices)
}
fn device_key(file: &File) -> io::Result<String> {
    let m = file.metadata()?;
    if !m.file_type().is_block_device() || m.uid() != 0 {
        return Err(refused("expected root-owned block device"));
    }
    Ok(format!(
        "{}:{}",
        libc::major(m.rdev()),
        libc::minor(m.rdev())
    ))
}
fn open_device(path: &Path, write: bool) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_EXCL)
        .open(path)
}
struct Devices {
    inactive: File,
    inactive_path: PathBuf,
    efi_path: PathBuf,
    active_path: PathBuf,
}
fn devices(layout: &Layout, active: &str) -> io::Result<Devices> {
    if !matches!(active, "A" | "B") || layout.layout != "elysium-ab-v1-development" {
        return Err(refused("inactive system device requires an A/B layout"));
    }
    let mounts = mounted_devices(&fs::read_to_string("/proc/self/mountinfo")?)?;
    let (paths, active_path) = partition_paths(layout, active, &mounts)?;
    let inactive = if active == "A" { "B" } else { "A" };
    if !valid_root_slot_capacity(layout.partitions[inactive].sectors) {
        return Err(refused("unexpected inactive slot capacity"));
    }
    let inactive_path = paths
        .get(inactive)
        .ok_or_else(|| refused("missing inactive slot device"))?
        .clone();
    let file = open_device(&inactive_path, true)?;
    if mounts.contains_key(&device_key(&file)?) {
        return Err(refused("inactive slot is mounted"));
    }
    let efi_path = paths
        .get("efi")
        .ok_or_else(|| refused("missing EFI device"))?
        .clone();
    let efi = open_device(&efi_path, false)?;
    if mounts.contains_key(&device_key(&efi)?) {
        return Err(refused("EFI is already mounted"));
    }
    Ok(Devices {
        inactive: file,
        inactive_path,
        efi_path,
        active_path,
    })
}
fn running_system_disk(mounts: &BTreeMap<String, Vec<String>>) -> io::Result<(PathBuf, PathBuf)> {
    let root_dev = File::open("/")?.metadata()?.dev();
    let key = format!("{}:{}", libc::major(root_dev), libc::minor(root_dev));
    if !mounts
        .get(&key)
        .is_some_and(|paths| paths.iter().any(|p| p == "/"))
    {
        return Err(refused("running root is absent from the mount inventory"));
    }
    let partition = fs::canonicalize(Path::new("/sys/dev/block").join(&key))?;
    if !partition.join("partition").is_file() {
        return Err(refused("running root is not a disk partition"));
    }
    let name = partition
        .file_name()
        .ok_or_else(|| refused("missing root partition name"))?;
    let path = Path::new("/dev").join(name);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)?;
    if device_key(&file)? != key {
        return Err(refused("running root device identity differs"));
    }
    let parent = partition
        .parent()
        .ok_or_else(|| refused("missing parent of root partition"))?;
    Ok((parent.to_owned(), path))
}

fn partition_paths(
    layout: &Layout,
    active: &str,
    mounts: &BTreeMap<String, Vec<String>>,
) -> io::Result<(BTreeMap<&'static str, PathBuf>, PathBuf)> {
    let (sysdisk, active_path) = running_system_disk(mounts)?;
    let disk_name = sysdisk.file_name().unwrap();
    let mut disk = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(Path::new("/dev").join(disk_name))?;
    let mut header = [0; 512];
    disk.seek(SeekFrom::Start(512))?;
    disk.read_exact(&mut header)?;
    if &header[..8] != b"EFI PART"
        || header[56..72] != uuid_bytes(&layout.disk_guid)?
        || u32::from_le_bytes(header[80..84].try_into().unwrap()) != 128
        || u32::from_le_bytes(header[84..88].try_into().unwrap()) != 128
        || u64::from_le_bytes(header[72..80].try_into().unwrap()) != 2
    {
        return Err(refused("installed GPT identity differs"));
    }
    disk.seek(SeekFrom::Start(1024))?;
    let mut entries = [0; 512];
    disk.read_exact(&mut entries)?;
    let growth_limit = if layout.data_growth {
        let sectors = fs::read_to_string(sysdisk.join("size"))?
            .trim()
            .parse::<u64>()
            .map_err(io::Error::other)?;
        if fs::read_to_string(sysdisk.join("queue/logical_block_size"))?.trim() != "512" {
            return Err(refused("data growth requires 512-byte logical sectors"));
        }
        let count = layout.partition_names()?.len();
        match data_growth::validate_gpt(&mut disk, &header, sectors, count) {
            Ok(limit) => Some(limit),
            Err(error) => {
                let original = data_growth::factory_last_sector(layout)
                    .and_then(|last| last.checked_add(1))
                    .filter(|original| *original < sectors);
                let Some(original) = original else {
                    return Err(error);
                };
                // A byte-for-byte factory copy has two valid GPT copies at the
                // original geometry. Only the exact original extent is allowed.
                data_growth::validate_gpt(&mut disk, &header, original, count)?;
                None
            }
        }
    } else {
        None
    };
    let paths = verify_running_partitions(
        layout,
        active,
        &sysdisk,
        &active_path,
        &entries,
        growth_limit,
    )?;
    Ok((paths, active_path))
}

fn verify_running_partitions(
    layout: &Layout,
    active: &str,
    sysdisk: &Path,
    active_path: &Path,
    entries: &[u8],
    growth_limit: Option<u64>,
) -> io::Result<BTreeMap<&'static str, PathBuf>> {
    let mut paths = BTreeMap::new();
    let names = layout.partition_names()?;
    if entries.len() < names.len() * 128 {
        return Err(refused("installed GPT partition array is truncated"));
    }
    for (i, name) in names.iter().enumerate() {
        let p = layout
            .partitions
            .get(*name)
            .ok_or_else(|| refused("missing installed partition"))?;
        let entry = &entries[i * 128..(i + 1) * 128];
        let start = u64::from_le_bytes(entry[32..40].try_into().unwrap());
        let end = u64::from_le_bytes(entry[40..48].try_into().unwrap());
        let actual_sectors = end.checked_sub(start).and_then(|n| n.checked_add(1));
        if entry[16..32] != uuid_bytes(&p.partuuid)?
            || start != p.start_sector
            || !data_growth::partition_size_matches(
                p,
                actual_sectors,
                if *name == "data" { growth_limit } else { None },
            )
        {
            return Err(refused("installed GPT partition differs"));
        }
        for child in fs::read_dir(sysdisk)? {
            let child = child?;
            if !child.path().join("partition").is_file() {
                continue;
            }
            let partition_number = fs::read_to_string(child.path().join("partition"))?
                .trim()
                .parse::<usize>()
                .map_err(io::Error::other)?;
            if partition_number != i + 1 {
                continue;
            }
            let real_start = fs::read_to_string(child.path().join("start"))?
                .trim()
                .parse::<u64>()
                .map_err(io::Error::other)?;
            let real_size = fs::read_to_string(child.path().join("size"))?
                .trim()
                .parse::<u64>()
                .map_err(io::Error::other)?;
            if real_start != start || Some(real_size) != actual_sectors {
                return Err(refused("kernel partition view differs"));
            }
            paths.insert(*name, Path::new("/dev").join(child.file_name()));
        }
    }
    if paths.len() != names.len() || paths.get(active).is_none_or(|path| path != active_path) {
        return Err(refused(
            "installed partition paths do not match the running root",
        ));
    }
    Ok(paths)
}
struct Mount {
    path: PathBuf,
}
impl Mount {
    fn new(device: &Path, kind: &str, label: &str) -> io::Result<Self> {
        Self::with_options(device, kind, label, false)
    }
    fn read_only(device: &Path, kind: &str, label: &str) -> io::Result<Self> {
        if kind != "ext4" {
            return Err(refused("read-only inheritance requires an ext4 source"));
        }
        Self::with_options(device, kind, label, true)
    }
    fn with_options(device: &Path, kind: &str, label: &str, read_only: bool) -> io::Result<Self> {
        let path = PathBuf::from(format!(
            "/mnt/elysium-update-{label}-{}",
            std::process::id()
        ));
        check_parents(&path)?;
        fs::create_dir(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        let source =
            CString::new(device.as_os_str().as_encoded_bytes()).map_err(io::Error::other)?;
        let target = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        let kind = CString::new(kind).unwrap();
        let options =
            (read_only && kind.as_bytes() == b"ext4").then(|| CString::new("noload").unwrap());
        let flags = libc::MS_NODEV
            | libc::MS_NOSUID
            | libc::MS_NOEXEC
            | if read_only { libc::MS_RDONLY } else { 0 };
        if unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                kind.as_ptr(),
                flags,
                options
                    .as_ref()
                    .map_or(std::ptr::null(), |value| value.as_ptr().cast()),
            )
        } != 0
        {
            let e = io::Error::last_os_error();
            let _ = fs::remove_dir(&path);
            return Err(e);
        }
        Ok(Self { path })
    }
    fn sync(&self) -> io::Result<()> {
        let dir = File::open(&self.path)?;
        if unsafe { libc::syncfs(dir.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    fn close(self) -> io::Result<()> {
        self.sync()?;
        let path = CString::new(self.path.as_os_str().as_encoded_bytes()).unwrap();
        if unsafe { libc::umount2(path.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        fs::remove_dir(&self.path)
    }
}
impl Drop for Mount {
    fn drop(&mut self) {
        let path = CString::new(self.path.as_os_str().as_encoded_bytes()).unwrap();
        let _ = unsafe { libc::umount2(path.as_ptr(), 0) };
        let _ = fs::remove_dir(&self.path);
    }
}
fn capture_configuration() -> io::Result<BTreeMap<String, Vec<u8>>> {
    capture_configuration_at(Path::new("/"))
}
fn capture_configuration_at(base: &Path) -> io::Result<BTreeMap<String, Vec<u8>>> {
    let mut files = BTreeMap::new();
    for name in CONFIGS {
        let relative = format!("etc/config/{name}");
        let path = base.join(&relative);
        if path.try_exists()? {
            files.insert(relative, trusted_file(&path, 256 * 1024)?);
        }
    }
    for relative in [
        "etc/elysium/auth/admin.json",
        "etc/elysium/access-policy.json",
        "etc/elysium/containers.json",
        "etc/elysium/update/channel.json",
        "etc/dropbear/authorized_keys",
        "etc/dropbear/dropbear_ed25519_host_key",
        "etc/dropbear/dropbear_rsa_host_key",
    ] {
        let path = base.join(relative);
        if path.try_exists()? {
            files.insert(relative.into(), trusted_file(&path, 64 * 1024)?);
        }
    }
    if !files.contains_key("etc/elysium/auth/admin.json") {
        return Err(refused("set the administrator password before updating"));
    }
    let roles = base.join("etc/elysium/network-role-state.d");
    let mut latest = None;
    if roles.try_exists()? {
        for entry in fs::read_dir(&roles)? {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| refused("invalid role filename"))?;
            if name.len() == 35
                && name.starts_with("role-plan-")
                && name.ends_with(".json")
                && name.as_bytes()[10..30].iter().all(|b| b.is_ascii_digit())
                && latest.as_ref().is_none_or(|old: &String| name > *old)
            {
                latest = Some(name);
            }
        }
    }
    if let Some(name) = latest {
        files.insert(
            format!("etc/elysium/network-role-state.d/{name}"),
            trusted_file(&roles.join(name), 64 * 1024)?,
        );
    }
    Ok(files)
}
fn configuration_hashes(files: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, String> {
    files
        .iter()
        .map(|(name, data)| (name.clone(), bundle::hex_sha256(data)))
        .collect()
}
fn assert_network_quiescent() -> io::Result<()> {
    crate::openwrt_uci::require_committed_network(Path::new("/etc/config"))?;
    if Path::new(crate::network_control::DEFAULT_PENDING_PATH).try_exists()? {
        return Err(refused("finish the pending network transaction first"));
    }
    let journal = crate::network_role_transaction_store::NetworkRoleTransactionStore::new(
        crate::network_control::DEFAULT_JOURNAL_DIRECTORY,
    );
    if journal
        .load_latest()
        .map_err(io::Error::other)?
        .is_some_and(|s| {
            !matches!(
                s.transaction.state,
                crate::network_role_transaction::NetworkRoleTransactionState::Committed
                    | crate::network_role_transaction::NetworkRoleTransactionState::RolledBack
            )
        })
    {
        return Err(refused("finish network recovery before a system update"));
    }
    Ok(())
}
pub fn prepare(path: &Path) -> io::Result<PreparedUpdate> {
    prepare_matching(path, None)
}

pub fn prepare_configuration_restore(path: &Path, point: &str) -> io::Result<PreparedUpdate> {
    prepare_with_settings(path, None, Some(point))
}

fn prepare_matching(path: &Path, expected_manifest: Option<&str>) -> io::Result<PreparedUpdate> {
    prepare_with_settings(path, expected_manifest, None)
}

fn prepare_with_settings(
    path: &Path,
    expected_manifest: Option<&str>,
    recovery_point: Option<&str>,
) -> io::Result<PreparedUpdate> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(refused("system preparation requires local root authority"));
    }
    let lock = Lock::acquire()?;
    let policy: InstalledPolicy = json_file(&Path::new(STATE).join("policy.json"))?;
    let layout: Layout = json_file(Path::new("/etc/elysium/ab-layout.json"))?;
    if policy.schema_version != 1
        || !policy.development
        || layout.partition_names().is_err()
    {
        return Err(refused(
            "installed development update policy and split boot metadata required",
        ));
    }
    assert_network_quiescent()?;
    access_policy::assert_current()?;
    let active = slot_from_cmdline(&fs::read_to_string("/proc/cmdline")?, &layout)?;
    let single = active == "system";
    let candidate = match active.as_str() { "system" => "system", "A" => "B", _ => "A" };
    let key: [u8; 32] = trusted_file(&Path::new(STATE).join("public-key.bin"), 32)?
        .try_into()
        .map_err(|_| refused("invalid installed update key length"))?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let mut verified = bundle::verify(
        file,
        &key,
        &UpdatePolicy {
            installed_counter: policy.release_counter,
            allow_development: true,
        },
    )
    .map_err(io::Error::other)?;
    if verified.manifest().layout != layout.layout || expected_manifest.is_some_and(|digest| digest != verified.manifest_sha256()) {
        return Err(refused("staged update differs from the selected manifest"));
    }
    let payload_bytes = verified.manifest().rootfs.bytes;
    let (mut dev, mut staging) = if single {
        single::prepare_device(&layout, path, verified.manifest_sha256(), payload_bytes)?
    } else {
        let dev = devices(&layout, &active)?;
        boot::assert_unarmed(&dev.efi_path, &active)?;
        (dev, None)
    };
    let current_configuration = capture_configuration()?;
    let current_hashes = configuration_hashes(&current_configuration);
    let (configuration, configuration_restore) = if let Some(point) = recovery_point {
        let (settings, restore) =
            configuration_restore::prepare_settings(&current_configuration, point)?;
        (settings, Some(restore))
    } else {
        (current_configuration, None)
    };
    lock.validate()?;
    let mut receipt = PreparedUpdate {
        schema_version: 1,
        phase: "preparing".into(),
        active_slot: active.clone(),
        candidate_slot: candidate.into(),
        release_counter: verified.manifest().release_counter,
        version: verified.manifest().version.clone(),
        manifest_sha256: verified.manifest_sha256().into(),
        kernel_sha256: verified.manifest().kernel.sha256.clone(),
        kernel_bytes: verified.manifest().kernel.bytes,
        root_payload_sha256: verified.manifest().rootfs.sha256.clone(),
        filesystem_uuid: layout.partitions[candidate].partuuid.clone(),
        configuration_sha256: configuration_hashes(&configuration),
        configuration_restore,
        boot_selection_changed: false,
        wan_required: boot::wan_ready()?,
    };
    replace_file(
        &Path::new(STATE).join("prepared.json"),
        &serde_json::to_vec(&receipt)?,
        0o600,
    )?;
    // No boot metadata is changed, including on any failure after this point.
    dev.inactive.seek(SeekFrom::Start(0))?;
    verified
        .copy_payload(PayloadKind::Rootfs, &mut dev.inactive)
        .map_err(io::Error::other)?;
    dev.inactive.sync_all()?;
    dev.inactive.seek(SeekFrom::Start(0))?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 128 * 1024];
    let mut left = payload_bytes;
    while left > 0 {
        let n = left.min(buffer.len() as u64) as usize;
        dev.inactive.read_exact(&mut buffer[..n])?;
        hash.update(&buffer[..n]);
        left -= n as u64;
    }
    if format!("{:x}", hash.finalize()) != receipt.root_payload_sha256 {
        return Err(refused("inactive root readback differs"));
    }
    // Exclusive block claim must be released before mounting the same partition.
    drop(dev.inactive);
    let mut tune = std::process::Command::new("/usr/sbin/tune2fs");
    tune.args(["-U", receipt.filesystem_uuid.as_str()])
        .arg(&dev.inactive_path)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    let tuned = crate::package_command::capture(
        &mut tune,
        64 * 1024,
        std::time::Duration::from_secs(20),
        false,
    )
    .map_err(io::Error::other)?;
    if !tuned.status.success() {
        return Err(refused("inactive filesystem identity setup failed"));
    }
    let mut readback = open_device(&dev.inactive_path, false)?;
    readback.seek(SeekFrom::Start(1024 + 104))?;
    let mut actual_uuid = [0; 16];
    readback.read_exact(&mut actual_uuid)?;
    let mut expected_uuid = uuid_bytes(&receipt.filesystem_uuid)?;
    expected_uuid[..4].reverse();
    expected_uuid[4..6].reverse();
    expected_uuid[6..8].reverse();
    if actual_uuid != expected_uuid {
        return Err(refused("inactive filesystem UUID readback differs"));
    }
    drop(readback);
    let root = Mount::new(&dev.inactive_path, "ext4", "root")?;
    let image: serde_json::Value = json_file(&root.path.join("etc/elysium/image.json"))?;
    if image["package"]["version"] != receipt.version || image["development"] != true {
        return Err(refused(
            "candidate installed version differs from signed manifest",
        ));
    }
    if trusted_file(&root.path.join("usr/share/elysium/access-policy-v1"), 64)?
        != b"elysium-access-policy-v1\n"
    {
        return Err(refused(
            "candidate does not support the installed access policy",
        ));
    }
    let application_data_marker = "usr/share/elysium/application-data-v1";
    access_policy::check_candidate(&root.path)?;
    let network_services_marker = "usr/share/elysium/native-network-services-v1";
    if Path::new("/").join(network_services_marker).try_exists()?
        && trusted_file(&root.path.join(network_services_marker), 64)?
            != b"elysium-native-network-services-v1\n"
    {
        return Err(refused(
            "candidate does not preserve native network service startup",
        ));
    }
    if Path::new("/").join(application_data_marker).try_exists()?
        && trusted_file(&root.path.join(application_data_marker), 64)?
            != b"elysium-application-data-v1\n"
    {
        return Err(refused(
            "candidate does not support shared application data",
        ));
    }
    let boot_marker = "usr/share/elysium/boot-mode-v1";
    if Path::new("/").join(boot_marker).try_exists()?
        && trusted_file(&root.path.join(boot_marker), 64)? != b"elysium-boot-mode-v1\n"
    {
        return Err(refused("candidate does not preserve safe boot support"));
    }
    if container_runtime::installed()? {
        for relative in [
            "usr/bin/docker",
            "usr/bin/dockerd",
            "usr/share/elysium/container-runtime-v1",
        ] {
            let metadata = fs::symlink_metadata(root.path.join(relative))?;
            if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                return Err(refused(
                    "candidate does not preserve installed container runtime",
                ));
            }
        }
    }
    if receipt.configuration_restore.is_some()
        && trusted_file(
            &root.path.join("usr/share/elysium/configuration-restore-v1"),
            64,
        )? != b"elysium-configuration-restore-v1\n"
    {
        return Err(refused("candidate does not support configuration restore"));
    }
    for (relative, bytes) in &configuration {
        let target = root.path.join(relative);
        if let Some(parent) = target.parent() {
            ensure_directory(parent)?;
        }
        check_parents(&target)?;
        replace_file(&target, bytes, 0o600)?;
    }
    if layout.data_growth
        && trusted_file(&root.path.join("usr/share/elysium/data-growth-v1"), 32)?
            != b"elysium-data-growth-v1\n"
    {
        return Err(refused(
            "candidate does not support the installed data growth policy",
        ));
    }
    replace_file(
        &root.path.join("etc/elysium/ab-layout.json"),
        &serde_json::to_vec(&layout)?,
        0o644,
    )?;
    ensure_directory(&root.path.join("etc/elysium/update"))?;
    replace_file(
        &root.path.join("etc/elysium/update/public-key.bin"),
        &key,
        0o644,
    )?;
    let next_policy = InstalledPolicy {
        schema_version: 1,
        development: true,
        release_counter: receipt.release_counter,
    };
    replace_file(
        &root.path.join("etc/elysium/update/policy.json"),
        &serde_json::to_vec(&next_policy)?,
        0o644,
    )?;
    let defaults = root.path.join("etc/uci-defaults/90-elysium-first-boot");
    check_parents(&defaults)?;
    if defaults.try_exists()? {
        fs::remove_file(defaults)?;
    }
    for (name, target) in [
        ("S20elysium-native-network", "elysium-native-network"),
        (
            "S14elysium-update-configuration",
            "elysium-update-configuration",
        ),
        ("S09elysium-package-rpcd", "elysium-package-rpcd"),
        ("S15elysium-network-recovery", "elysium-network-recovery"),
        ("S17elysium-access-policy", "elysium-access-policy"),
        ("S75elysium-networkd", "elysium-networkd"),
        ("S80elysiumd", "elysiumd"),
        ("S95elysium-containers", "elysium-containers"),
        ("S99elysium-update-health", "elysium-update-health"),
    ] {
        let link = root.path.join("etc/rc.d").join(name);
        check_parents(&link)?;
        if fs::symlink_metadata(&link).is_ok() {
            fs::remove_file(&link)?;
        }
        std::os::unix::fs::symlink(format!("../init.d/{target}"), link)?;
    }
    if root.path.join(boot_marker).try_exists()? {
        if trusted_file(&root.path.join(boot_marker), 64)? != b"elysium-boot-mode-v1\n" {
            return Err(refused("unsupported candidate boot mode"));
        }
        trusted_file(&root.path.join("etc/init.d/elysium-boot-mode"), 16 * 1024)?;
        let link = root.path.join("etc/rc.d/S19elysium-boot-mode");
        check_parents(&link)?;
        if fs::symlink_metadata(&link).is_ok() {
            fs::remove_file(&link)?;
        }
        std::os::unix::fs::symlink("../init.d/elysium-boot-mode", link)?;
    }
    let data_service = root.path.join("etc/init.d/elysium-data-volume");
    if data_service.try_exists()? {
        trusted_file(&data_service, 16 * 1024)?;
        let link = root.path.join("etc/rc.d/S18elysium-data-volume");
        check_parents(&link)?;
        if fs::symlink_metadata(&link).is_ok() {
            fs::remove_file(&link)?;
        }
        std::os::unix::fs::symlink("../init.d/elysium-data-volume", link)?;
    }
    if layout.data_growth {
        let service = root.path.join("etc/init.d/elysium-data-growth");
        trusted_file(&service, 16 * 1024)?;
        let link = root.path.join("etc/rc.d/S99elysium-data-growth");
        check_parents(&link)?;
        if fs::symlink_metadata(&link).is_ok() {
            fs::remove_file(&link)?;
        }
        std::os::unix::fs::symlink("../init.d/elysium-data-growth", link)?;
    }
    if configuration_hashes(&capture_configuration()?) != current_hashes {
        return Err(refused("configuration changed during preparation"));
    }
    let (root, configured_bytes) = if single {
        if policy.release_counter != 1281 {
            app_platform::bootstrap::check_migration(&image, policy.release_counter)?;
        }
        single::ensure_carry_room(root, &mut staging, payload_bytes, layout.system_capacity()?, &expected_uuid)?
    } else {
        (root, payload_bytes)
    };
    let pinned_apps = if single {
        let api = verified.manifest().application_api
            .ok_or_else(|| refused("target does not preserve installed applications"))?;
        app_install::store::carry(&root.path, policy.release_counter, receipt.release_counter, api)?;
        app_install::store::proof(&root.path, Path::new(data::DATA_ROOT), receipt.release_counter)?
    } else { serde_json::Value::Null };
    if receipt.configuration_restore.is_some()
        && configuration_hashes(&capture_configuration_at(&root.path)?)
            != receipt.configuration_sha256
    {
        return Err(refused("restored settings differ after candidate write"));
    }
    let pending = root.path.join("etc/elysium/update/pending.json");
    receipt.phase = "prepared".into();
    replace_file(&pending, &serde_json::to_vec(&receipt)?, 0o600)?;
    root.close()?;
    if let Some(staging) = staging {
        drop(staging);
        single::record_candidate(&receipt, pinned_apps, configured_bytes)?;
        replace_file(&Path::new(STATE).join("prepared.json"), &serde_json::to_vec(&receipt)?, 0o600)?;
        return Ok(receipt);
    }
    let efi = Mount::new(&dev.efi_path, "vfat", "efi")?;
    let kernel = efi.path.join(format!("boot/vmlinuz-{candidate}.new"));
    if let Ok(metadata) = fs::symlink_metadata(&kernel) {
        if !metadata.is_file() {
            return Err(refused("candidate temporary kernel is not a regular file"));
        }
        fs::remove_file(&kernel)?;
    }
    let mut target = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&kernel)?;
    verified
        .copy_payload(PayloadKind::Kernel, &mut target)
        .map_err(io::Error::other)?;
    target.sync_all()?;
    drop(target);
    fs::rename(kernel, efi.path.join(format!("boot/vmlinuz-{candidate}")))?;
    boot::check_kernel(
        &efi.path.join(format!("boot/vmlinuz-{candidate}")),
        receipt.kernel_bytes,
        &receipt.kernel_sha256,
    )?;
    efi.close()?;
    // The running root identity remains available for audit, never opened for write.
    let _ = dev.active_path;
    replace_file(
        &Path::new(STATE).join("prepared.json"),
        &serde_json::to_vec(&receipt)?,
        0o600,
    )?;
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inactive_root_slot_capacity_is_bounded_and_mib_aligned() {
        for mib in [512, 513, 15360, 16384] {
            assert!(valid_root_slot_capacity(mib * 2048));
        }
        for sectors in [0, 511 * 2048, 512 * 2048 + 1, 16384 * 2048 + 2048, u64::MAX] {
            assert!(!valid_root_slot_capacity(sectors));
        }
    }
    fn layout() -> Layout {
        Layout {
            schema_version: 1,
            layout: "elysium-ab-v1-development".into(),
            disk_guid: "00112233-4455-6677-8899-aabbccddeeff".into(),
            partitions: [
                (
                    "A".into(),
                    Partition {
                        partuuid: "a".into(),
                        start_sector: 1,
                        sectors: 2,
                    },
                ),
                (
                    "B".into(),
                    Partition {
                        partuuid: "b".into(),
                        start_sector: 3,
                        sectors: 2,
                    },
                ),
            ]
            .into(),
            root_image_sha256: "f".repeat(64),
            development: true,
            boot_metadata: "split-env-v1".into(),
            data_growth: false,
        }
    }
    #[test]
    fn disabled_growth_preserves_the_legacy_layout_schema() {
        let mut value = layout();
        let legacy = serde_json::to_value(&value).unwrap();
        assert!(legacy.get("dataGrowth").is_none());
        assert!(
            !serde_json::from_value::<Layout>(legacy)
                .unwrap()
                .data_growth
        );
        value.data_growth = true;
        let enabled = serde_json::to_value(&value).unwrap();
        assert_eq!(enabled["dataGrowth"], true);
        assert!(
            serde_json::from_value::<Layout>(enabled)
                .unwrap()
                .data_growth
        );
    }
    #[test]
    fn root_slot_binding_refuses_ambiguous_or_mismatched_boot_parameters() {
        let l = layout();
        assert_eq!(
            slot_from_cmdline("root=PARTUUID=a elysium.slot=A elysium.layout=ab-v1", &l).unwrap(),
            "A"
        );
        for text in [
            "root=PARTUUID=b elysium.slot=A elysium.layout=ab-v1",
            "root=PARTUUID=a elysium.slot=A elysium.slot=B elysium.layout=ab-v1",
            "root=PARTUUID=a elysium.slot=A",
            "root=/dev/vda2 elysium.slot=A elysium.layout=ab-v1",
        ] {
            assert!(slot_from_cmdline(text, &l).is_err());
        }
    }
    #[test]
    fn gpt_uuid_encoding_matches_on_disk_endianness_and_rejects_invalid_input() {
        assert_eq!(
            uuid_bytes("00112233-4455-6677-8899-aabbccddeeff").unwrap(),
            [
                0x33, 0x22, 0x11, 0, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ]
        );
        for value in [
            "00112233-4455-6677-8899-aabbccddeefx",
            "00112233445566778899aabbccddeeff",
            "00112233-4455-6677-8899-AABBCCDDEEFF",
        ] {
            assert!(uuid_bytes(value).is_err());
        }
    }
    #[test]
    fn mount_inventory_tracks_every_mounted_alias() {
        let parsed=mounted_devices("1 0 252:2 / / rw - ext4 /dev/vda2 rw\n2 1 252:3 / /mnt rw - ext4 /dev/vda3 rw\n3 1 252:3 / /other rw - ext4 /dev/vda3 rw\n").unwrap();
        assert_eq!(parsed["252:3"], ["/mnt", "/other"]);
        assert!(mounted_devices("broken\n").is_err());
    }
    #[test]
    fn candidate_directory_links_and_parent_escapes_are_rejected() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "elysium-update-path-test-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let root = base.join("candidate");
        let outside = base.join("protected");
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("etc")).unwrap();
        fs::create_dir(&outside).unwrap();
        let protected = outside.join("S80elysiumd");
        fs::write(&protected, b"original-active-service").unwrap();
        assert!(check_directory_chain(&root, Path::new("etc")).is_ok());
        std::os::unix::fs::symlink(&outside, root.join("etc/rc.d")).unwrap();
        assert!(check_directory_chain(&root, Path::new("etc/rc.d")).is_err());
        assert!(check_directory_chain(&root, Path::new("../protected")).is_err());
        assert!(check_directory_chain(&root, Path::new("/etc")).is_err());
        assert_eq!(fs::read(&protected).unwrap(), b"original-active-service");
        fs::remove_dir_all(base).unwrap();
    }
}
