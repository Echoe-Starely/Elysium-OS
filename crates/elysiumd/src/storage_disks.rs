//! Read the kernel block inventory without opening secondary devices.
use super::*;
use std::sync::Mutex;

const MAX_ENTRIES: usize = 128;
const MAX_DISKS: usize = 32;
const MAX_PARTITIONS: usize = 32;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Snapshot {
    schema_version: u8,
    complete: bool,
    disks: Vec<Disk>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Disk {
    id: String,
    capacity_bytes: u64,
    logical_sector_bytes: u32,
    read_only: bool,
    removable: bool,
    mounted: bool,
    system_disk: bool,
    partitions: Vec<Partition>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Partition {
    id: String,
    number: u32,
    start_bytes: u64,
    capacity_bytes: u64,
    mounted: bool,
    role: &'static str,
}

pub(crate) fn snapshot() -> io::Result<Snapshot> {
    static ACTIVE: Mutex<()> = Mutex::new(());
    let _permit = ACTIVE.try_lock().map_err(|_| io::ErrorKind::WouldBlock)?;
    let inventory = bounded_text(Path::new("/proc/self/mountinfo"), 262144)?;
    let mounts = mounted_devices(&inventory)?;
    // Confirm the mount record against the named directory without opening a
    // block device. Volume write admission still uses the installed layout.
    let data_device = fs::symlink_metadata(data::DATA_ROOT)
        .ok()
        .filter(|meta| meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o022 == 0)
        .map(|meta| format!("{}:{}", libc::major(meta.dev()), libc::minor(meta.dev())));
    collect(
        Path::new("/sys/class/block"),
        Path::new("/sys/devices"),
        &mounts,
        data_device.as_deref(),
    )
}

pub(super) enum SecondaryPartition {
    Available(u64),
    Absent,
    Protected,
}

pub(super) fn secondary_partition(id: &str) -> io::Result<SecondaryPartition> {
    let state = snapshot()?;
    let running_root_found = state
        .disks
        .iter()
        .flat_map(|disk| &disk.partitions)
        .any(|part| part.role == "system");
    if !state.complete
        || !running_root_found
        || state.disks.iter().filter(|disk| disk.system_disk).count() != 1
    {
        return Err(refused("the running system disk could not be identified"));
    }
    let Some((disk, part)) = state.disks.iter().find_map(|disk| {
        disk.partitions
            .iter()
            .find(|part| part.id == id)
            .map(|part| (disk, part))
    }) else {
        return Ok(SecondaryPartition::Absent);
    };
    if disk.system_disk || disk.mounted || part.mounted {
        return Ok(SecondaryPartition::Protected);
    }
    Ok(SecondaryPartition::Available(part.capacity_bytes))
}

fn collect(
    class: &Path,
    devices: &Path,
    mounts: &BTreeMap<String, Vec<String>>,
    data_device: Option<&str>,
) -> io::Result<Snapshot> {
    let mut paths = BTreeMap::new();
    let mut identifiers = std::collections::BTreeSet::new();
    let mut partitions = BTreeMap::<PathBuf, Vec<Partition>>::new();
    let mut complete = true;
    for (index, entry) in fs::read_dir(class)?.enumerate() {
        if index >= MAX_ENTRIES {
            complete = false;
            break;
        }
        let path = match entry.and_then(|entry| fs::canonicalize(entry.path())) {
            Ok(path) => path,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                complete = false;
                continue;
            }
            Err(error) => return Err(error),
        };
        if !path.starts_with(devices) || path.starts_with(devices.join("virtual")) {
            continue;
        }
        let identifier = device_identifier(&bounded_text(&path.join("dev"), 64)?)?;
        if !identifiers.insert(identifier.clone()) {
            return Err(refused("duplicate block device identity"));
        }
        match bounded_text(&path.join("partition"), 16) {
            Ok(number) => {
                let parent = path
                    .parent()
                    .ok_or_else(|| refused("partition has no parent"))?;
                let group = partitions.entry(parent.to_owned()).or_default();
                if group.len() >= MAX_PARTITIONS {
                    complete = false;
                    continue;
                }
                group.push(partition(&path, identifier, &number, mounts, data_device)?);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if paths.len() >= MAX_DISKS {
                    complete = false;
                    continue;
                }
                if paths.insert(path, identifier).is_some() {
                    return Err(refused("duplicate disk inventory entry"));
                }
            }
            Err(error) => return Err(error),
        }
    }

    let mut disks = Vec::with_capacity(paths.len());
    for (path, id) in paths {
        let capacity_bytes = sectors_to_bytes(number(&path.join("size"))?)?;
        let logical_sector_bytes = u32::try_from(number(&path.join("queue/logical_block_size"))?)
            .map_err(io::Error::other)?;
        if !logical_sector_bytes.is_power_of_two() || !(512..=65536).contains(&logical_sector_bytes)
        {
            return Err(refused("invalid logical sector size"));
        }
        let mut children = partitions.remove(&path).unwrap_or_default();
        children.sort_unstable_by_key(|part| part.number);
        if children
            .windows(2)
            .any(|pair| pair[0].number == pair[1].number)
            || children.iter().any(|part| {
                part.start_bytes
                    .checked_add(part.capacity_bytes)
                    .is_none_or(|end| end > capacity_bytes)
            })
        {
            return Err(refused("invalid disk partition geometry"));
        }
        let system_disk = is_mounted_at(mounts, &id, "/")
            || children
                .iter()
                .any(|part| matches!(part.role, "system" | "data"));
        if system_disk {
            for part in &mut children {
                if part.role == "other" {
                    part.role = "systemReserved";
                }
            }
        }
        let mounted = mounts.contains_key(&id) || children.iter().any(|part| part.mounted);
        disks.push(Disk {
            id,
            capacity_bytes,
            logical_sector_bytes,
            read_only: flag(&path.join("ro"))?,
            removable: flag(&path.join("removable"))?,
            mounted,
            system_disk,
            partitions: children,
        });
    }
    disks.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    Ok(Snapshot {
        schema_version: 1,
        complete: complete && partitions.is_empty(),
        disks,
    })
}

fn partition(
    path: &Path,
    id: String,
    raw_number: &str,
    mounts: &BTreeMap<String, Vec<String>>,
    data_device: Option<&str>,
) -> io::Result<Partition> {
    let number = parse::<u32>(raw_number)?;
    let start_bytes = sectors_to_bytes(self::number(&path.join("start"))?)?;
    let capacity_bytes = sectors_to_bytes(self::number(&path.join("size"))?)?;
    if number == 0 || capacity_bytes == 0 {
        return Err(refused("invalid partition size or number"));
    }
    let role = if is_mounted_at(mounts, &id, "/") {
        "system"
    } else if data_device == Some(id.as_str()) && is_mounted_at(mounts, &id, data::DATA_ROOT) {
        "data"
    } else {
        "other"
    };
    let mounted = mounts.contains_key(&id);
    Ok(Partition {
        id,
        number,
        start_bytes,
        capacity_bytes,
        mounted,
        role,
    })
}

fn is_mounted_at(mounts: &BTreeMap<String, Vec<String>>, device: &str, path: &str) -> bool {
    mounts
        .get(device)
        .is_some_and(|locations| locations.iter().any(|value| value == path))
}

fn bounded_text(path: &Path, limit: u64) -> io::Result<String> {
    let mut text = String::new();
    File::open(path)?
        .take(limit + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > limit {
        return Err(refused("block inventory field is too large"));
    }
    Ok(text)
}

fn parse<T: std::str::FromStr>(text: &str) -> io::Result<T> {
    let value = text.trim();
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(refused("invalid block inventory number"));
    }
    value
        .parse()
        .map_err(|_| refused("block inventory number is out of range"))
}

pub(super) fn device_identifier(raw: &str) -> io::Result<String> {
    let (major, minor) = raw
        .trim()
        .split_once(':')
        .ok_or_else(|| refused("invalid block device identity"))?;
    let major = parse::<u32>(major)?;
    let minor = parse::<u32>(minor)?;
    Ok(format!("{major}:{minor}"))
}

pub(super) fn number(path: &Path) -> io::Result<u64> {
    parse(&bounded_text(path, 32)?)
}

fn sectors_to_bytes(sectors: u64) -> io::Result<u64> {
    sectors
        .checked_mul(512)
        .ok_or_else(|| refused("block capacity is out of range"))
}

fn flag(path: &Path) -> io::Result<bool> {
    match number(path)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(refused("invalid block inventory flag")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn node(root: &Path, name: &str, fields: &[(&str, &str)]) -> PathBuf {
        let path = root.join(name);
        fs::create_dir_all(&path).unwrap();
        for (field, value) in fields {
            let file = path.join(field);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, value).unwrap();
        }
        path
    }

    #[test]
    fn observed_roles_follow_mount_identity_and_external_disks_are_unmounted() {
        let temp =
            std::env::temp_dir().join(format!("elysium-storage-disks-{}", std::process::id()));
        fs::create_dir(&temp).unwrap();
        let root = temp.join("devices");
        let class = temp.join("class");
        fs::create_dir(&class).unwrap();
        let disk_fields = [
            ("size", "16384"),
            ("queue/logical_block_size", "512"),
            ("ro", "0"),
            ("removable", "0"),
        ];
        let system = node(&root, "pci/virtio0/block/vda", &disk_fields);
        fs::write(system.join("dev"), "254:0\n").unwrap();
        let external = node(&root, "pci/nvme/nvme0n1", &disk_fields);
        fs::write(external.join("dev"), "259:0\n").unwrap();
        fs::write(external.join("ro"), "1").unwrap();
        fs::write(external.join("queue/logical_block_size"), "4096").unwrap();
        symlink(&system, class.join("vda")).unwrap();
        symlink(&external, class.join("nvme0n1")).unwrap();
        for (name, index, id, offset) in [
            ("vda1", "1", "254:1", "2048"),
            ("vda2", "2", "254:2", "4096"),
            ("vda4", "4", "254:4", "8192"),
        ] {
            let path = node(
                &system,
                name,
                &[
                    ("partition", index),
                    ("dev", id),
                    ("start", offset),
                    ("size", "1024"),
                ],
            );
            symlink(path, class.join(name)).unwrap();
        }
        let loop_device = node(&root, "virtual/block/loop0", &[("dev", "7:0")]);
        symlink(loop_device, class.join("loop0")).unwrap();
        let mounts = BTreeMap::from([
            ("254:2".into(), vec!["/".into()]),
            ("254:4".into(), vec![data::DATA_ROOT.into()]),
        ]);
        let result = collect(&class, &root, &mounts, Some("254:4")).unwrap();
        assert!(result.complete);
        assert_eq!(result.disks.len(), 2);
        let boot = &result.disks[0];
        assert!(boot.system_disk && boot.mounted);
        assert_eq!(
            boot.partitions.iter().map(|p| p.role).collect::<Vec<_>>(),
            ["systemReserved", "system", "data"]
        );
        assert_eq!(boot.partitions[2].start_bytes, 4 * 1024 * 1024);
        assert_eq!(boot.partitions[2].capacity_bytes, 512 * 1024);
        let spare = &result.disks[1];
        assert!(!spare.system_disk && !spare.mounted && spare.read_only);
        assert_eq!(spare.logical_sector_bytes, 4096);
        assert_eq!(spare.capacity_bytes, 8 * 1024 * 1024);
        let absent = collect(&class, &root, &mounts, Some("254:9")).unwrap();
        assert_eq!(absent.disks[0].partitions[2].role, "systemReserved");
        fs::write(system.join("vda4/start"), "16383").unwrap();
        assert!(collect(&class, &root, &mounts, Some("254:4")).is_err());
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn inventory_numbers_reject_overflows_and_noncanonical_contents() {
        assert_eq!(device_identifier(" 08:16\n").unwrap(), "8:16");
        assert!(device_identifier("8:16:2").is_err());
        assert!(parse::<u32>("+8").is_err());
        assert!(sectors_to_bytes(u64::MAX).is_err());
    }
}
