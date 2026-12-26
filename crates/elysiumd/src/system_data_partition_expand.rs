//! Extend only the final Data partition; never move a start or touch a root payload.
//! Linux ABI: include/uapi/linux/blkpg.h, BLKPG_RESIZE_PARTITION (v6.12).
use super::*;

const TABLE: usize = 16 * 1024;
const SECTOR: u64 = 512;
const MIB_SECTORS: u64 = 2048;
// Keep the factory Data extent compatible with the physical-disk growth
// ceiling used below.  A 50 GiB development image is a normal supported
// layout, and must not be rejected merely because the old test fixture cap
// was 4 GiB.
const MIN_DATA_MIB: u64 = 128;
const MAX_DATA_MIB: u64 = 16 * 1024 * 1024;
#[cfg(test)]
const DATA_END: usize = 3 * 128 + 40;

fn read<const N: usize>(disk: &mut File, lba: u64) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    disk.seek(SeekFrom::Start(
        lba.checked_mul(SECTOR)
            .ok_or_else(|| refused("sector overflow"))?,
    ))?;
    disk.read_exact(&mut bytes)?;
    Ok(bytes)
}
fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}
fn crc(bytes: &[u8]) -> u32 {
    let mut value = u32::MAX;
    for byte in bytes {
        value ^= u32::from(*byte);
        for _ in 0..8 {
            value = (value >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(value & 1));
        }
    }
    !value
}

fn canonical_entries(layout: &Layout) -> io::Result<[u8; TABLE]> {
    let names = layout.partition_names()?;
    if !layout.data_growth {
        return Err(refused("Data expansion disabled"));
    }
    let disk_guid = uuid_bytes(&layout.disk_guid)?;
    if disk_guid == [0; 16] {
        return Err(refused("disk GUID must be nonzero"));
    }
    let mut ids = vec![disk_guid];
    let mut entries = [0; TABLE];
    let mut expected_start = 2048;
    let mut root_sectors = 0;
    for (index, &name) in names.iter().enumerate() {
        let part = layout
            .partitions
            .get(name)
            .ok_or_else(|| refused("missing partition"))?;
        let valid_size = match name {
            "efi" => part.sectors == 64 * MIB_SECTORS,
            "A" => valid_root_slot_capacity(part.sectors),
            "B" => part.sectors == root_sectors,
            "system" => {
                (ROOT_BYTES / SECTOR..=32 * 1024 * MIB_SECTORS).contains(&part.sectors)
                    && part.sectors.is_multiple_of(MIB_SECTORS)
            }
            _ => {
                (MIN_DATA_MIB * MIB_SECTORS..=MAX_DATA_MIB * MIB_SECTORS).contains(&part.sectors)
                    && part.sectors.is_multiple_of(MIB_SECTORS)
            }
        };
        if part.start_sector != expected_start || !valid_size {
            return Err(refused("noncanonical system partition geometry"));
        }
        if index == 1 {
            root_sectors = part.sectors;
        }
        let guid = uuid_bytes(&part.partuuid)?;
        if guid == [0; 16] || ids.contains(&guid) {
            return Err(refused("partition GUIDs must be distinct"));
        }
        ids.push(guid);
        let entry = &mut entries[index * 128..(index + 1) * 128];
        entry[..16].copy_from_slice(&uuid_bytes(if index == 0 {
            "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
        } else {
            "0fc63daf-8483-4772-8e79-3d69d8477de4"
        })?);
        entry[16..32].copy_from_slice(&guid);
        entry[32..40].copy_from_slice(&part.start_sector.to_le_bytes());
        expected_start = expected_start
            .checked_add(part.sectors)
            .ok_or_else(|| refused("partition extent overflow"))?;
        entry[40..48].copy_from_slice(&(expected_start - 1).to_le_bytes());
        for (field, unit) in entry[56..]
            .chunks_exact_mut(2)
            .zip(format!("Elysium-{name}").encode_utf16())
        {
            field.copy_from_slice(&unit.to_le_bytes());
        }
    }
    Ok(entries)
}

fn header(guid: &[u8], entries: &[u8; TABLE], last: u64, backup: bool) -> [u8; 512] {
    let mut h = [0; 512];
    h[..8].copy_from_slice(b"EFI PART");
    for (at, value) in [
        (8, 0x10000u32),
        (12, 92),
        (80, 128),
        (84, 128),
        (88, crc(entries)),
    ] {
        h[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    for (at, value) in [
        (24, if backup { last } else { 1 }),
        (32, if backup { 1 } else { last }),
        (40, 34),
        (48, last - 33),
        (72, if backup { last - 32 } else { 2 }),
    ] {
        h[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    h[56..72].copy_from_slice(guid);
    let checksum = crc(&h[..92]);
    h[16..20].copy_from_slice(&checksum.to_le_bytes());
    h
}

/// Only a complete CRC-valid old GPT is replaceable; arbitrary tail bytes are not.
pub(crate) fn stale_backup_valid(h: &[u8; 512], entries: &[u8; TABLE], last: u64) -> bool {
    recognized_backup(h, entries, last, None)
}

/// A compactly reflashed image may leave an older backup at the physical end.
/// Exact disk and partition identities authenticate that backup even after its
/// display labels were changed. Other installations retain the legacy checks.
pub(crate) fn known_backup_valid(
    h: &[u8; 512],
    entries: &[u8; TABLE],
    last: u64,
    disk_id: &[u8; 16],
    installed: &[u8],
) -> bool {
    installed.len() == TABLE
        && h[56..72] == disk_id[..]
        && recognized_backup(h, entries, last, Some(installed))
}

fn recognized_backup(
    h: &[u8; 512],
    entries: &[u8; TABLE],
    last: u64,
    installed: Option<&[u8]>,
) -> bool {
    let count = if installed.is_some_and(|t| t[384..400] == [0; 16]) {
        3
    } else {
        4
    };
    if last < 34
        || &h[..8] != b"EFI PART"
        || entries[count * 128..].iter().any(|byte| *byte != 0)
        || h[56..72] == [0; 16]
        || *h != header(&h[56..72], entries, last, true)
    {
        return false;
    }
    let mut ids = vec![h[56..72].to_vec()];
    let mut end = 2048;
    let mut root_sectors = 0;
    for (index, entry) in entries[..count * 128].chunks_exact(128).enumerate() {
        let start = u64_at(entry, 32);
        let last_block = u64_at(entry, 40);
        let kind = uuid_bytes(if index == 0 {
            "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
        } else {
            "0fc63daf-8483-4772-8e79-3d69d8477de4"
        })
        .unwrap();
        let sectors = last_block.checked_sub(start).and_then(|n| n.checked_add(1));
        let valid_size = match (index, sectors) {
            (0, Some(n)) => n == 64 * MIB_SECTORS,
            (1, Some(n)) if count == 3 => {
                (ROOT_BYTES / SECTOR..=32 * 1024 * MIB_SECTORS).contains(&n)
                    && n.is_multiple_of(MIB_SECTORS)
            }
            (1, Some(n)) => {
                root_sectors = n;
                valid_root_slot_capacity(n)
            }
            (2, Some(n)) if count == 4 => n == root_sectors,
            (i, Some(n)) if i == count - 1 => {
                (MIN_DATA_MIB * MIB_SECTORS..=MAX_DATA_MIB * MIB_SECTORS).contains(&n)
                    && n.is_multiple_of(MIB_SECTORS)
            }
            _ => false,
        };
        let mut name = [0; 72];
        for (field, unit) in name
            .chunks_exact_mut(2)
            .zip(format!("Elysium-{}", ["efi", "A", "B", "data"][index]).encode_utf16())
        {
            field.copy_from_slice(&unit.to_le_bytes());
        }
        if entry[..16] != kind
            || entry[16..32] == [0; 16]
            || ids.iter().any(|id| id.as_slice() == &entry[16..32])
            || start != end
            || !valid_size
            || last_block > last - 33
            || u64_at(entry, 48) != 0
            || match installed {
                Some(current) => {
                    current.get(index * 128 + 16..index * 128 + 32) != Some(&entry[16..32])
                }
                None => entry[56..] != name,
            }
        {
            return false;
        }
        ids.push(entry[16..32].to_vec());
        end = last_block + 1;
    }
    true
}

/// Recognize a previous installation's backup GPT in the final 33 sectors.
/// The caller must independently verify both copies of the active factory GPT.
pub(crate) fn foreign_backup_valid(
    h: &[u8; 512],
    entries: &[u8; TABLE],
    last: u64,
    installed_guid: &[u8; 16],
) -> bool {
    let first_usable = u64_at(h, 40);
    let last_usable = u64_at(h, 48);
    if last < 67
        || h[56..72] == [0; 16]
        || h[56..72] == installed_guid[..]
        || first_usable < 34
        || first_usable > last_usable
        || last_usable > last - 33
    {
        return false;
    }
    // Some writers reserve additional alignment space before the first or
    // after the last usable LBA. All other header fields, including the array
    // checksum, must describe the exact metadata read at the physical end.
    let mut expected = header(&h[56..72], entries, last, true);
    expected[40..56].copy_from_slice(&h[40..56]);
    expected[16..20].fill(0);
    let checksum = crc(&expected[..92]);
    expected[16..20].copy_from_slice(&checksum.to_le_bytes());
    if *h != expected {
        return false;
    }
    let mut ids = std::collections::BTreeSet::new();
    let mut ranges = Vec::new();
    for entry in entries.chunks_exact(128) {
        if entry[..16] == [0; 16] {
            if entry[16..].iter().any(|&b| b != 0) {
                return false;
            }
            continue;
        }
        let id = &entry[16..32];
        let start = u64_at(entry, 32);
        let end = u64_at(entry, 40);
        if id == [0; 16]
            || id == &h[56..72]
            || !ids.insert(id)
            || start < first_usable
            || start > end
            || end > last_usable
        {
            return false;
        }
        ranges.push((start, end));
    }
    ranges.sort_unstable();
    !ranges.is_empty() && ranges.windows(2).all(|r| r[0].1 < r[1].0)
}

struct Expansion {
    partition_count: usize,
    last: u64,
    end: u64,
    factory: [u8; TABLE],
    expanded: [u8; TABLE],
    primary: [u8; 512],
    backup: [u8; 512],
    mbr: [u8; 512],
    backup_ready: bool,
    primary_ready: bool,
    mbr_ready: bool,
    stale_backup: bool,
    snapshot: Vec<(u64, Vec<u8>)>,
}
// Only the final Data end may differ from the installed four-partition template.
fn canonical_data_end(
    entries: &[u8; TABLE],
    factory: &[u8; TABLE],
    maximum: u64,
    end_field: usize,
) -> Option<u64> {
    let end = u64_at(entries, end_field).checked_add(1)?;
    (entries[..end_field] == factory[..end_field]
        && entries[end_field + 8..] == factory[end_field + 8..]
        && end > u64_at(factory, end_field)
        && end <= maximum
        && end.is_multiple_of(MIB_SECTORS))
    .then_some(end)
}
impl Expansion {
    #[cfg(test)]
    fn read(disk: &mut File, layout: &Layout, sectors: u64) -> io::Result<Self> {
        Self::read_target(disk, layout, sectors, None, None)
    }
    fn read_target(
        disk: &mut File,
        layout: &Layout,
        sectors: u64,
        requested_bytes: Option<u64>,
        kernel_data_sectors: Option<u64>,
    ) -> io::Result<Self> {
        let mut factory = canonical_entries(layout)?;
        let partition_count = layout.partition_names()?.len();
        let end_field = (partition_count - 1) * 128 + 40;
        let factory_last = data_growth::factory_last_sector(layout)
            .ok_or_else(|| refused("factory extent overflow"))?;
        if !(1218 * MIB_SECTORS..=16 * 1024 * 1024 * MIB_SECTORS).contains(&sectors) {
            return Err(refused("unsupported physical disk capacity"));
        }
        let last = sectors - 1;
        let maximum = (last - 32) / MIB_SECTORS * MIB_SECTORS;
        let part = &layout.partitions["data"];
        if maximum < part.start_sector + part.sectors {
            return Err(refused("physical disk is smaller than installed Data"));
        }
        let guid = uuid_bytes(&layout.disk_guid)?;
        let source_primary = read::<512>(disk, 1)?;
        let source_entries = read::<TABLE>(disk, 2)?;
        // GPT names are user-editable. Keep their original UTF-16 fields;
        // the header and mirror comparisons below also cover these bytes.
        for (expected, actual) in factory[..partition_count * 128]
            .chunks_exact_mut(128)
            .zip(source_entries[..partition_count * 128].chunks_exact(128))
        {
            expected[56..].copy_from_slice(&actual[56..]);
        }
        let physical_header = read::<512>(disk, last)?;
        let physical_entries = read::<TABLE>(disk, last - 32)?;
        let old_primary = header(&guid, &factory, factory_last, false);
        let raw = factory_last < sectors && source_primary == old_primary;
        let source_end = canonical_data_end(&source_entries, &factory, maximum, end_field)
            .ok_or_else(|| refused("unrecognized primary GPT Data geometry"))?;
        let source_valid = source_primary == header(&guid, &source_entries, last, false)
            || (raw && source_entries == factory);
        let backup_end = canonical_data_end(&physical_entries, &factory, maximum, end_field)
            .filter(|_| physical_header == header(&guid, &physical_entries, last, true));
        let kernel_end = kernel_data_sectors.and_then(|size| part.start_sector.checked_add(size));
        if kernel_data_sectors.is_some()
            && kernel_end.is_none_or(|end| {
                !end.is_multiple_of(MIB_SECTORS)
                    || end <= u64_at(&factory, end_field)
                    || end > source_end.max(backup_end.unwrap_or(0))
            })
        {
            return Err(refused(
                "kernel Data length is outside the verified GPT extent",
            ));
        }
        // A verified newer backup may be ahead of the primary, or both GPT copies
        // may already be ahead of the kernel. Finish that exact extent first.
        let recovery_end = backup_end.filter(|&backup| {
            backup > source_end || !source_valid || kernel_end.is_some_and(|kernel| kernel < backup)
        });
        let end = if let Some(bytes) = requested_bytes {
            let target = part
                .start_sector
                .checked_add(bytes / SECTOR)
                .ok_or_else(|| refused("Data target overflow"))?;
            if !bytes.is_multiple_of(SECTOR * MIB_SECTORS)
                || target < source_end
                || target > maximum
                || kernel_end.is_some_and(|kernel| target < kernel)
                || recovery_end.is_some_and(|recovery| recovery != target)
            {
                return Err(refused("requested Data capacity is outside the live plan"));
            }
            target
        } else {
            recovery_end.unwrap_or(maximum)
        };
        if end < source_end || kernel_end.is_some_and(|kernel| end < kernel) {
            return Err(refused("Data recovery would reduce the observed extent"));
        }
        let mut expanded = factory;
        expanded[end_field..end_field + 8].copy_from_slice(&(end - 1).to_le_bytes());
        let primary = header(&guid, &expanded, last, false);
        let backup = header(&guid, &expanded, last, true);
        let backup_ready = physical_header == backup && physical_entries == expanded;
        let complete = source_primary == primary && source_entries == expanded;
        let recognized_primary = source_valid
            || (backup_ready
                && (source_primary == primary
                    || (source_entries == expanded
                        && (raw || source_primary == header(&guid, &factory, last, false)))));
        if !recognized_primary {
            return Err(refused("unrecognized primary GPT expansion state"));
        }
        let original_tail = if raw && factory_last != last {
            let factory_header = read::<512>(disk, factory_last)?;
            let factory_table = read::<TABLE>(disk, factory_last - 32)?;
            if factory_header != header(&guid, &factory, factory_last, true)
                || factory_table != factory
            {
                return Err(refused("original factory backup GPT differs"));
            }
            let mut tail = factory_table.to_vec();
            tail.extend_from_slice(&factory_header);
            Some(tail)
        } else {
            None
        };
        // Reflashing the same image can leave its previous installation's
        // backup at the physical end with the same disk GUID. Trust the
        // compact source only after checking its original primary and backup.
        // A backup compatible with this installation can be a pending write.
        let stale_backup = original_tail.is_some()
            && backup_end.is_none()
            && (known_backup_valid(&physical_header, &physical_entries, last, &guid, &factory)
                || stale_backup_valid(&physical_header, &physical_entries, last)
                || foreign_backup_valid(&physical_header, &physical_entries, last, &guid));
        let empty_tail = physical_header == [0; 512] && physical_entries == [0; TABLE];
        let relocated_tail = backup_end == Some(source_end)
            || (source_valid
                && physical_header == header(&guid, &source_entries, last, true)
                && physical_entries == expanded);
        if !backup_ready && !stale_backup && !empty_tail && !relocated_tail {
            return Err(refused(
                "physical tail contains unknown or corrupt GPT data",
            ));
        }
        if original_tail.is_none() && !backup_ready && !relocated_tail {
            return Err(refused("installed backup GPT is not valid"));
        }
        let mut mbr = read::<512>(disk, 0)?;
        let old_span = factory_last.min(u64::from(u32::MAX)) as u32;
        let span = last.min(u64::from(u32::MAX)) as u32;
        let observed = u32::from_le_bytes(mbr[458..462].try_into().unwrap());
        if !matches!(mbr[446], 0 | 0x80)
            || mbr[450] != 0xee
            || mbr[454..458] != 1u32.to_le_bytes()
            || mbr[462..510].iter().any(|byte| *byte != 0)
            || mbr[510..] != [0x55, 0xaa]
            || (observed != old_span && observed != span)
        {
            return Err(refused("unexpected protective MBR"));
        }
        let original_mbr = mbr;
        mbr[458..462].copy_from_slice(&span.to_le_bytes());
        let mut prefix = original_mbr.to_vec();
        prefix.extend_from_slice(&source_primary);
        prefix.extend_from_slice(&source_entries);
        let mut tail = physical_entries.to_vec();
        tail.extend_from_slice(&physical_header);
        let mut snapshot = vec![(0, prefix), (last - 32, tail)];
        if let Some(source_tail) = original_tail {
            snapshot.push((factory_last - 32, source_tail));
        }
        Ok(Self {
            partition_count,
            last,
            end,
            factory,
            expanded,
            primary,
            backup,
            mbr,
            backup_ready,
            primary_ready: complete,
            mbr_ready: observed == span,
            stale_backup,
            snapshot,
        })
    }
    fn complete(&self) -> bool {
        self.primary_ready && self.backup_ready && self.mbr_ready
    }
    fn apply(&self, disk: &mut File) -> io::Result<()> {
        for (start, bytes) in &self.snapshot {
            let mut current = vec![0; bytes.len()];
            disk.seek(SeekFrom::Start(start * SECTOR))?;
            disk.read_exact(&mut current)?;
            if &current != bytes {
                return Err(refused("partition metadata changed after planning"));
            }
        }
        if !self.backup_ready {
            durable_write(disk, self.last - 32, &self.expanded)?;
            durable_write(disk, self.last, &self.backup)?;
        }
        if !self.primary_ready {
            let mut sectors = self.primary.to_vec();
            sectors.extend_from_slice(&self.expanded[..512]);
            durable_write(disk, 1, &sectors)?;
        }
        let primary = read::<512>(disk, 1)?;
        data_growth::validate_gpt(disk, &primary, self.last + 1, self.partition_count)?;
        if !self.mbr_ready {
            durable_write(disk, 0, &self.mbr)?;
        }
        Ok(())
    }
}
fn durable_write(disk: &mut File, lba: u64, bytes: &[u8]) -> io::Result<()> {
    disk.seek(SeekFrom::Start(lba * SECTOR))?;
    disk.write_all(bytes)?;
    disk.sync_all()?;
    let mut actual = vec![0; bytes.len()];
    disk.seek(SeekFrom::Start(lba * SECTOR))?;
    disk.read_exact(&mut actual)?;
    if actual != bytes {
        return Err(refused("partition metadata readback differs"));
    }
    Ok(())
}

#[repr(C)]
struct BlkpgPartition {
    start: i64,
    length: i64,
    number: i32,
    devname: [u8; 64],
    volname: [u8; 64],
}
#[repr(C)]
struct BlkpgArgument {
    operation: i32,
    flags: i32,
    length: i32,
    data: *mut libc::c_void,
}
fn resize_partition(disk: &File, number: i32, start: u64, sectors: u64) -> io::Result<()> {
    let mut part = BlkpgPartition {
        start: i64::try_from(
            start
                .checked_mul(SECTOR)
                .ok_or_else(|| refused("start overflow"))?,
        )
        .map_err(io::Error::other)?,
        length: i64::try_from(
            sectors
                .checked_mul(SECTOR)
                .ok_or_else(|| refused("length overflow"))?,
        )
        .map_err(io::Error::other)?,
        number,
        devname: [0; 64],
        volname: [0; 64],
    };
    let mut arg = BlkpgArgument {
        operation: 3,
        flags: 0,
        length: std::mem::size_of::<BlkpgPartition>() as i32,
        data: std::ptr::from_mut(&mut part).cast(),
    };
    if unsafe { libc::ioctl(disk.as_raw_fd(), 0x1269u32 as _, &mut arg) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

struct KernelRefresh {
    attempted: bool,
    ready: bool,
    errno: Option<i32>,
    bytes: u64,
}
fn refresh_kernel(
    current: u64,
    start: u64,
    target: u64,
    notify: impl FnOnce() -> io::Result<()>,
    readback: impl FnOnce() -> io::Result<(u64, u64, u64)>,
) -> KernelRefresh {
    let attempted = current != target;
    let errno = if attempted {
        notify()
            .err()
            .map(|error| error.raw_os_error().unwrap_or(-1))
    } else {
        None
    };
    let observed = readback().ok();
    KernelRefresh {
        attempted,
        errno,
        ready: errno.is_none() && observed == Some((start, target, target * SECTOR)),
        bytes: observed
            .map(|(_, sectors, _)| sectors * SECTOR)
            .unwrap_or(current * SECTOR),
    }
}

fn finish_growth(
    mut result: serde_json::Value,
    refresh: KernelRefresh,
    grow: impl FnOnce() -> io::Result<serde_json::Value>,
) -> serde_json::Value {
    result["partitionTableExpanded"] = serde_json::json!(true);
    result["kernelRefreshAttempted"] = serde_json::json!(refresh.attempted);
    result["currentPartitionBytes"] = serde_json::json!(refresh.bytes);
    result["kernelPartitionBytes"] = serde_json::json!(refresh.bytes);
    result["filesystemGrowthAttempted"] = serde_json::json!(refresh.ready);
    if !refresh.ready {
        result["status"] = serde_json::json!("PARTITION_READY_REBOOT_REQUIRED");
        result["rebootRequired"] = serde_json::json!(true);
        result["kernelRefreshErrno"] = serde_json::json!(refresh.errno);
        return result;
    }
    result["status"] = serde_json::json!("PARTITION_READY_FILESYSTEM_GROWTH_PENDING");
    if let Ok(growth) = grow() {
        // UNAVAILABLE/DISABLED is not successful growth. The existing helper must
        // return a verified exact post-growth byte count before reporting READY.
        if matches!(growth["status"].as_str(), Some("GROWN" | "UNCHANGED"))
            && growth["partitionBytes"] == result["targetPartitionBytes"]
            && growth["bytes"].as_u64().is_some_and(|bytes| Some(bytes) == result["targetFilesystemBytes"].as_u64())
        {
            result["filesystemBytes"] = growth["bytes"].clone();
            result["status"] = serde_json::json!("READY");
        }
        result["filesystemGrowth"] = growth;
    }
    result
}

fn stable_updates() -> io::Result<()> {
    for name in ["prepared.json", "pending.json"] {
        let path = Path::new(STATE).join(name);
        if path.try_exists()? {
            let value: PreparedUpdate = json_file(&path)?;
            if value.schema_version != 1 || value.phase != "confirmed" {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "finish the pending system update first",
                ));
            }
        }
    }
    Ok(())
}
fn size(path: &Path) -> io::Result<u64> {
    fs::read_to_string(path)?
        .trim()
        .parse()
        .map_err(io::Error::other)
}
pub(super) fn device_bytes(device: &File) -> io::Result<u64> {
    let mut bytes = 0;
    if unsafe { libc::ioctl(device.as_raw_fd(), 0x8008_1272u32 as _, &mut bytes) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(bytes)
}
struct Context {
    lock: Lock,
    _directory: File,
    disk: File,
    data: File,
    data_sysfs: PathBuf,
    layout: Layout,
    expansion: Expansion,
    current: u64,
    filesystem: u64,
    target_filesystem: u64,
    plan_id: String,
}
impl Context {
    fn open(write: bool, target_bytes: Option<u64>) -> io::Result<Self> {
        if unsafe { libc::geteuid() } != 0 {
            return Err(refused("Data expansion requires local root"));
        }
        let lock = Lock::acquire()?;
        if write {
            assert_network_quiescent()?;
            stable_updates()?;
        }
        let layout: Layout = json_file(Path::new("/etc/elysium/ab-layout.json"))?;
        canonical_entries(&layout)?;
        let active = slot_from_cmdline(&fs::read_to_string("/proc/cmdline")?, &layout)?;
        let mounts = mounted_devices(&fs::read_to_string("/proc/self/mountinfo")?)?;
        let (sysdisk, active_path) = running_system_disk(&mounts)?;
        let path = Path::new("/dev").join(
            sysdisk
                .file_name()
                .ok_or_else(|| refused("missing disk name"))?,
        );
        let mut disk = OpenOptions::new()
            .read(true)
            .write(write)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)?;
        if !disk.metadata()?.file_type().is_block_device()
            || device_key(&disk)? != fs::read_to_string(sysdisk.join("dev"))?.trim()
            || size(&sysdisk.join("queue/logical_block_size"))? != SECTOR
        {
            return Err(refused("running disk identity differs"));
        }
        if unsafe { libc::flock(disk.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let sectors = size(&sysdisk.join("size"))?;
        if device_bytes(&disk)?
            != sectors
                .checked_mul(SECTOR)
                .ok_or_else(|| refused("disk capacity overflow"))?
        {
            return Err(refused("disk capacity readback differs"));
        }
        let partition_count = layout.partition_names()?.len() as u64;
        let mut data_sysfs = None;
        for child in fs::read_dir(&sysdisk)? {
            let child = child?;
            if child.path().join("partition").is_file() {
                let number = size(&child.path().join("partition"))?;
                if !(1..=partition_count).contains(&number) {
                    return Err(refused("unknown kernel partition"));
                }
                if number == partition_count {
                    data_sysfs = Some(child.path());
                }
            }
        }
        let data_sysfs = data_sysfs.ok_or_else(|| refused("missing Data partition"))?;
        let current = size(&data_sysfs.join("size"))?;
        let part = &layout.partitions["data"];
        let expansion =
            Expansion::read_target(&mut disk, &layout, sectors, target_bytes, Some(current))?;
        let mut kernel_entries = expansion.factory;
        let end_field = (partition_count as usize - 1) * 128 + 40;
        kernel_entries[end_field..end_field + 8]
            .copy_from_slice(&(part.start_sector + current - 1).to_le_bytes());
        let paths = verify_running_partitions(
            &layout,
            &active,
            &sysdisk,
            &active_path,
            &kernel_entries,
            Some(expansion.end),
        )?;
        let root_device = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&active_path)?;
        device_key(&root_device)?;
        if File::open("/")?.metadata()?.dev() != root_device.metadata()?.rdev() {
            return Err(refused("active root device differs"));
        }
        let mut data = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&paths["data"])?;
        data::validate_mount(Path::new(data::DATA_ROOT), &data, &device_key(&data)?)?;
        let directory =
            crate::package_candidate_resources::open_directory(Path::new(data::DATA_ROOT))?;
        if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // resize2fs writes through the partition device. Read through that same
        // verified device, not a potentially stale overlapping whole-disk cache.
        data.seek(SeekFrom::Start(1024))?;
        let mut superblock = [0; 1024];
        data.read_exact(&mut superblock)?;
        let mut uuid = uuid_bytes(&part.partuuid)?;
        uuid[..4].reverse();
        uuid[4..6].reverse();
        uuid[6..8].reverse();
        let (filesystem, _) = data_growth::ext_geometry(&superblock)?;
        let target_filesystem = crate::ext4_resize::filesystem_target(
            &superblock, (expansion.end - part.start_sector) * SECTOR,
        )?;
        if superblock[104..120] != uuid
            || filesystem < MIN_DATA_MIB * MIB_SECTORS * SECTOR
            || filesystem > current * SECTOR
            || device_bytes(&data)? != current * SECTOR
        {
            return Err(refused("Data filesystem identity/capacity differs"));
        }
        let policy: InstalledPolicy = json_file(&Path::new(STATE).join("policy.json"))?;
        if policy.schema_version != 1 || !policy.development || policy.release_counter == 0 {
            return Err(refused("invalid installed policy"));
        }
        let mut digest = Sha256::new();
        digest.update(b"Elysium Data partition expansion v1\0");
        digest.update(serde_json::to_vec(&layout)?);
        digest.update(active.as_bytes());
        digest.update(device_key(&disk)?.as_bytes());
        digest.update(policy.release_counter.to_le_bytes());
        digest.update(current.to_le_bytes());
        digest.update(filesystem.to_le_bytes());
        for (start, bytes) in &expansion.snapshot {
            digest.update(start.to_le_bytes());
            digest.update(bytes);
        }
        let plan_id = digest
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        lock.validate()?;
        Ok(Self {
            lock,
            _directory: directory,
            disk,
            data,
            data_sysfs,
            layout,
            expansion,
            current,
            filesystem,
            target_filesystem,
            plan_id,
        })
    }
    fn json(&self) -> serde_json::Value {
        let part = &self.layout.partitions["data"];
        let target = (self.expansion.end - part.start_sector) * SECTOR;
        let status = if self.expansion.complete()
            && self.current * SECTOR == target
            && self.filesystem == self.target_filesystem
        {
            "READY"
        } else if self.expansion.complete() {
            "PARTITION_READY"
        } else {
            "EXPANSION_AVAILABLE"
        };
        serde_json::json!({"schemaVersion":1,"planId":self.plan_id,"status":status,
            "diskGuid":self.layout.disk_guid,"dataPartuuid":part.partuuid,"currentPartitionBytes":self.current*SECTOR,
            "targetPartitionBytes":target,"targetFilesystemBytes":self.target_filesystem,"filesystemBytes":self.filesystem,
            "kernelPartitionBytes":self.current*SECTOR,"rebootRequired":false,"staleBackupGptDetected":self.expansion.stale_backup,
            "dataStartSector":part.start_sector,"partitionMoveRequired":false,"powerLossAtomic":false})
    }
    fn backup(&self) -> io::Result<PathBuf> {
        // This must remain readable if an interrupted GPT update prevents Data mounting.
        // It is recovery evidence, not a claim of automatic power-loss recovery.
        let path = Path::new("/etc/elysium/storage-capacity-recovery").join(&self.plan_id);
        let root = File::open("/")?;
        let mut space = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::fstatvfs(root.as_raw_fd(), space.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let space = unsafe { space.assume_init() };
        let needed = self
            .expansion
            .snapshot
            .iter()
            .map(|(_, bytes)| bytes.len() as u64)
            .sum::<u64>()
            + 2 * 1024 * 1024;
        if space.f_bavail.saturating_mul(space.f_frsize) < needed {
            return Err(refused(
                "insufficient system space for durable recovery metadata",
            ));
        }
        ensure_directory(&path)?;
        let meta = fs::symlink_metadata(&path)?;
        if meta.mode() & 0o777 != 0o700 {
            return Err(refused("recovery directory is not private"));
        }
        for (index, (start, bytes)) in self.expansion.snapshot.iter().enumerate() {
            let file = path.join(format!("region-{index}.bin"));
            if file.try_exists()? {
                if trusted_file(&file, TABLE as u64 + 1024)? != *bytes {
                    return Err(refused("existing recovery bytes differ"));
                }
            } else {
                new_file(&file, bytes, 0o600)?;
            }
            if trusted_file(&file, TABLE as u64 + 1024)? != *bytes {
                return Err(refused("recovery backup readback differs"));
            }
            let _ = start;
        }
        let manifest = serde_json::json!({"schemaVersion":1,"planId":self.plan_id,"diskGuid":self.layout.disk_guid,
            "regions":self.expansion.snapshot.iter().enumerate().map(|(i,(start,bytes))|serde_json::json!({"file":format!("region-{i}.bin"),"startSector":start,"bytes":bytes.len(),"sha256":bundle::hex_sha256(bytes)})).collect::<Vec<_>>()});
        let encoded = serde_json::to_vec(&manifest)?;
        let file = path.join("manifest.json");
        if !file.try_exists()? {
            new_file(&file, &encoded, 0o600)?;
        }
        if trusted_file(&file, 64 * 1024)? != encoded {
            return Err(refused("recovery manifest differs"));
        }
        File::open(&path)?.sync_all()?;
        File::open(path.parent().unwrap())?.sync_all()?;
        File::open(path.parent().unwrap().parent().unwrap())?.sync_all()?;
        Ok(path)
    }
}

pub fn data_partition_plan() -> io::Result<serde_json::Value> {
    Ok(Context::open(false, None)?.json())
}

pub fn expand_data_partition(expected_plan_id: &str) -> io::Result<serde_json::Value> {
    expand_data_partition_to(expected_plan_id, None)
}

pub fn expand_data_partition_to(
    expected_plan_id: &str,
    target_bytes: Option<u64>,
) -> io::Result<serde_json::Value> {
    if expected_plan_id.len() != 64
        || !expected_plan_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(refused("invalid Data expansion plan identifier"));
    }
    let mut context = Context::open(true, target_bytes)?;
    if context.plan_id != expected_plan_id {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "Data expansion plan changed; inspect it again",
        ));
    }
    let mut result = context.json();
    result["appliedPlanId"] = serde_json::json!(expected_plan_id);
    let part = &context.layout.partitions["data"];
    let start = part.start_sector;
    let target = context.expansion.end - start;
    if !context.expansion.complete() {
        let backup = context.backup()?;
        context.lock.validate()?;
        assert_network_quiescent()?;
        stable_updates()?;
        context.expansion.apply(&mut context.disk)?;
        result["recoveryBackup"] = serde_json::json!(backup);
    }
    let refresh = refresh_kernel(
        context.current,
        start,
        target,
        || {
            resize_partition(
                &context.disk,
                context.expansion.partition_count as i32,
                start,
                target,
            )
        },
        || {
            Ok((
                size(&context.data_sysfs.join("start"))?,
                size(&context.data_sysfs.join("size"))?,
                device_bytes(&context.data)?,
            ))
        },
    );
    context.lock.validate()?;
    drop(context);
    Ok(finish_growth(
        result,
        refresh,
        data_growth::grow_data_volume,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Fixture {
        path: PathBuf,
        disk: File,
        layout: Layout,
        sectors: u64,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }
    fn layout_with_data(root_mib: u64, identity: u8, data_mib: u64) -> Layout {
        let ids: Vec<_> = (0..5)
            .map(|index| format!("{identity:02x}112233-4455-6677-8899-aabbccddee{index:02x}"))
            .collect();
        let root = root_mib * MIB_SECTORS;
        let mut partitions = serde_json::Map::new();
        let mut start = 2048;
        for (index, (name, sectors)) in [
            ("efi", 64 * MIB_SECTORS),
            ("A", root),
            ("B", root),
            ("data", data_mib * MIB_SECTORS),
        ]
        .into_iter()
        .enumerate()
        {
            partitions.insert(
                name.into(),
                serde_json::json!({"partuuid":ids[index+1],"startSector":start,"sectors":sectors}),
            );
            start += sectors;
        }
        serde_json::from_value(serde_json::json!({"schemaVersion":1,"layout":"elysium-ab-v1-development","diskGuid":ids[0],
            "partitions":partitions,"rootImageSha256":"0".repeat(64),"development":true,"bootMetadata":"split-env-v1","dataGrowth":true})).unwrap()
    }
    #[test]
    fn compact_single_root_can_expand_only_the_final_data_partition() {
        for size in [511, 512, 640, 1024] {
            let mut value = layout_with_data(size, 7, 128);
            value.layout = SINGLE_LAYOUT.into();
            value.boot_metadata = "single-root-v1".into();
            let root = value.partitions.remove("A").unwrap();
            value.partitions.remove("B");
            value.partitions.get_mut("data").unwrap().start_sector -= root.sectors;
            value.partitions.insert("system".into(), root);
            assert_eq!(canonical_entries(&value).is_ok(), size >= 512);
        }
    }

    fn layout(root_mib: u64, identity: u8) -> Layout {
        layout_with_data(root_mib, identity, 768)
    }
    fn fixture(root_mib: u64) -> Fixture {
        let layout = layout(root_mib, 1);
        let sectors = 128 * 1024 * MIB_SECTORS;
        let path = std::env::temp_dir().join(format!(
            "elysium-data-expand-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut disk = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        disk.set_len(sectors * SECTOR).unwrap();
        let entries = canonical_entries(&layout).unwrap();
        let guid = uuid_bytes(&layout.disk_guid).unwrap();
        let last = data_growth::factory_last_sector(&layout).unwrap();
        let mut mbr = [0; 512];
        mbr[450] = 0xee;
        mbr[454..458].copy_from_slice(&1u32.to_le_bytes());
        mbr[458..462].copy_from_slice(&(last as u32).to_le_bytes());
        mbr[510..].copy_from_slice(&[0x55, 0xaa]);
        durable_write(&mut disk, 0, &mbr).unwrap();
        durable_write(&mut disk, 1, &header(&guid, &entries, last, false)).unwrap();
        durable_write(&mut disk, 2, &entries).unwrap();
        durable_write(&mut disk, last - 32, &entries).unwrap();
        durable_write(&mut disk, last, &header(&guid, &entries, last, true)).unwrap();
        Fixture {
            path,
            disk,
            layout,
            sectors,
        }
    }
    fn write_stale_tail(f: &mut Fixture) {
        let old = layout(512, 2);
        let mut entries = canonical_entries(&old).unwrap();
        let last = f.sectors - 1;
        let end = (last - 32) / MIB_SECTORS * MIB_SECTORS;
        entries[DATA_END..DATA_END + 8].copy_from_slice(&(end - 1).to_le_bytes());
        let h = header(&uuid_bytes(&old.disk_guid).unwrap(), &entries, last, true);
        assert!(stale_backup_valid(&h, &entries, last));
        durable_write(&mut f.disk, last - 32, &entries).unwrap();
        durable_write(&mut f.disk, last, &h).unwrap();
    }
    #[test]
    fn native_data_expand_compact_and_r1180_preserve_payloads_and_starts() {
        for root_mib in [512, 15 * 1024] {
            let mut f = fixture(root_mib);
            let marker = b"original payload must remain unchanged";
            let locations = [
                f.layout.partitions["A"].start_sector + 2,
                f.layout.partitions["B"].start_sector + 2,
                f.layout.partitions["data"].start_sector + 2,
                f.sectors - 2048,
            ];
            for lba in locations {
                durable_write(&mut f.disk, lba, marker).unwrap();
            }
            let plan = Expansion::read(&mut f.disk, &f.layout, f.sectors).unwrap();
            assert!(!plan.complete());
            assert!(!plan.stale_backup);
            plan.apply(&mut f.disk).unwrap();
            let grown = Expansion::read(&mut f.disk, &f.layout, f.sectors).unwrap();
            assert!(grown.complete());
            for lba in locations {
                let actual = read::<39>(&mut f.disk, lba).unwrap();
                assert_eq!(&actual[..marker.len()], marker);
            }
            for index in 0..4 {
                assert_eq!(
                    &plan.factory[index * 128..index * 128 + 40],
                    &grown.expanded[index * 128..index * 128 + 40]
                );
            }
            assert_eq!(u64_at(&grown.expanded, DATA_END), grown.end - 1);
            grown.apply(&mut f.disk).unwrap();
        }
    }
    #[test]
    fn partial_growth_can_resume_and_grow_again_without_consuming_the_tail() {
        let mut f = fixture(512);
        write_stale_tail(&mut f);
        let start = f.layout.partitions["data"].start_sector;
        let mut kernel_size = f.layout.partitions["data"].sectors;
        for bytes in [2_u64 << 30, 3_u64 << 30] {
            let partial = Expansion::read_target(
                &mut f.disk,
                &f.layout,
                f.sectors,
                Some(bytes),
                Some(kernel_size),
            )
            .unwrap();
            assert_eq!(partial.end - start, bytes / SECTOR);
            durable_write(&mut f.disk, partial.last - 32, &partial.expanded).unwrap();
            durable_write(&mut f.disk, partial.last, &partial.backup).unwrap();
            let recovery =
                Expansion::read_target(&mut f.disk, &f.layout, f.sectors, None, Some(kernel_size))
                    .unwrap();
            assert_eq!(recovery.end, partial.end);
            assert!(
                Expansion::read_target(
                    &mut f.disk,
                    &f.layout,
                    f.sectors,
                    Some(bytes + 1024 * 1024),
                    Some(kernel_size)
                )
                .is_err()
            );
            recovery.apply(&mut f.disk).unwrap();
            kernel_size = bytes / SECTOR;
            let remaining =
                Expansion::read_target(&mut f.disk, &f.layout, f.sectors, None, Some(kernel_size))
                    .unwrap();
            assert!(remaining.end > start + kernel_size);
            assert!(!remaining.complete());
            assert!(
                Expansion::read_target(
                    &mut f.disk,
                    &f.layout,
                    f.sectors,
                    Some(bytes / 2),
                    Some(kernel_size)
                )
                .is_err()
            );
        }
    }

    #[test]
    fn fifty_gib_factory_data_extent_is_canonical() {
        let large = layout_with_data(512, 1, 50 * 1024);
        assert!(canonical_entries(&large).is_ok());
        let oversized = layout_with_data(512, 1, MAX_DATA_MIB + 1);
        assert!(canonical_entries(&oversized).is_err());
    }
    #[test]
    fn custom_partition_names_survive_factory_relocation_and_later_growth() {
        let mut f = fixture(512);
        let mut entries = canonical_entries(&f.layout).unwrap();
        let guid = uuid_bytes(&f.layout.disk_guid).unwrap();
        let last = data_growth::factory_last_sector(&f.layout).unwrap();
        for (part, label) in entries[..512]
            .chunks_exact_mut(128)
            .zip(["", "系统 A", "备用", "My Data"])
        {
            part[56..].fill(0);
            for (dest, unit) in part[56..].chunks_exact_mut(2).zip(label.encode_utf16()) {
                dest.copy_from_slice(&unit.to_le_bytes());
            }
        }
        durable_write(&mut f.disk, 2, &entries).unwrap();
        durable_write(&mut f.disk, 1, &header(&guid, &entries, last, false)).unwrap();
        // A good primary alone cannot authenticate a new name.
        assert!(Expansion::read(&mut f.disk, &f.layout, f.sectors).is_err());
        durable_write(&mut f.disk, last - 32, &entries).unwrap();
        durable_write(&mut f.disk, last, &header(&guid, &entries, last, true)).unwrap();
        for target in [2_u64 << 30, 3_u64 << 30] {
            let plan =
                Expansion::read_target(&mut f.disk, &f.layout, f.sectors, Some(target), None)
                    .unwrap();
            plan.apply(&mut f.disk).unwrap();
            let mut expected = entries;
            expected[DATA_END..DATA_END + 8].copy_from_slice(&(plan.end - 1).to_le_bytes());
            assert_eq!(read::<TABLE>(&mut f.disk, 2).unwrap(), expected);
            assert_eq!(
                read::<TABLE>(&mut f.disk, plan.last - 32).unwrap(),
                expected
            );
        }
    }
    #[test]
    fn same_disk_guid_orphan_requires_both_factory_tables_and_a_valid_old_backup() {
        let mut f = fixture(512);
        let old = layout(1024, 1);
        let entries = canonical_entries(&old).unwrap();
        let guid = uuid_bytes(&f.layout.disk_guid).unwrap();
        let last = f.sectors - 1;
        let h = header(&guid, &entries, last, true);
        durable_write(&mut f.disk, last - 32, &entries).unwrap();
        durable_write(&mut f.disk, last, &h).unwrap();
        let plan =
            Expansion::read_target(&mut f.disk, &f.layout, f.sectors, Some(2 << 30), None).unwrap();
        assert!(plan.stale_backup);
        assert_eq!(
            plan.end,
            f.layout.partitions["data"].start_sector + (2 << 30) / SECTOR
        );
        let factory_last = data_growth::factory_last_sector(&f.layout).unwrap();
        let original = read::<512>(&mut f.disk, factory_last).unwrap();
        durable_write(&mut f.disk, factory_last, &[0; 512]).unwrap();
        assert!(Expansion::read(&mut f.disk, &f.layout, f.sectors).is_err());
        durable_write(&mut f.disk, factory_last, &original).unwrap();
        let mut corrupt = h;
        corrupt[16] ^= 0x80;
        durable_write(&mut f.disk, last, &corrupt).unwrap();
        assert!(Expansion::read(&mut f.disk, &f.layout, f.sectors).is_err());
        durable_write(&mut f.disk, last, &h).unwrap();
        plan.apply(&mut f.disk).unwrap();
        assert_eq!(
            read::<TABLE>(&mut f.disk, last - 32).unwrap(),
            plan.expanded
        );
    }
    #[test]
    fn foreign_tail_requires_complete_consistent_gpt_for_a_different_disk() {
        let mut f = fixture(512);
        let installed = uuid_bytes(&f.layout.disk_guid).unwrap();
        let old = uuid_bytes(&layout(512, 2).disk_guid).unwrap();
        let last = f.sectors - 1;
        let mut entries = [0; TABLE];
        // Windows ESP, MSR and Basic Data. The array order need not match
        // the physical order, and Windows partition attributes may be set.
        for (index, (kind, start, end)) in [
            ("c12a7328-f81f-11d2-ba4b-00a0c93ec93b", 2048_u64, 534527_u64),
            ("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7", 567296, last - 2048),
            ("e3c9e316-0b5c-4db8-817d-f92df00215ae", 534528, 567295),
        ]
        .into_iter()
        .enumerate()
        {
            let e = &mut entries[index * 128..(index + 1) * 128];
            e[..16].copy_from_slice(&uuid_bytes(kind).unwrap());
            e[16..32].copy_from_slice(&[index as u8 + 1; 16]);
            e[32..40].copy_from_slice(&start.to_le_bytes());
            e[40..48].copy_from_slice(&end.to_le_bytes());
            e[48..56].copy_from_slice(&1_u64.to_le_bytes());
        }
        let backup_header = |id: &[u8; 16], table: &[u8; TABLE]| {
            let mut h = header(id, table, last, true);
            h[40..48].copy_from_slice(&2048_u64.to_le_bytes());
            h[16..20].fill(0);
            let sum = crc(&h[..92]);
            h[16..20].copy_from_slice(&sum.to_le_bytes());
            h
        };
        let h = backup_header(&old, &entries);
        assert!(foreign_backup_valid(&h, &entries, last, &installed));
        let forged = backup_header(&installed, &entries);
        assert!(!foreign_backup_valid(&forged, &entries, last, &installed));
        let mut corrupt = h;
        corrupt[16] ^= 1;
        assert!(!foreign_backup_valid(&corrupt, &entries, last, &installed));
        let mut overlap = entries;
        overlap[128 + 32..128 + 40].copy_from_slice(&567295_u64.to_le_bytes());
        assert!(!foreign_backup_valid(&h, &overlap, last, &installed));
        assert!(!foreign_backup_valid(
            &backup_header(&old, &overlap),
            &overlap,
            last,
            &installed
        ));
        let mut duplicate = entries;
        duplicate[128 + 16..128 + 32].copy_from_slice(&entries[16..32]);
        assert!(!foreign_backup_valid(
            &backup_header(&old, &duplicate),
            &duplicate,
            last,
            &installed
        ));
        durable_write(&mut f.disk, last - 32, &entries).unwrap();
        durable_write(&mut f.disk, last, &h).unwrap();
        let plan =
            Expansion::read_target(&mut f.disk, &f.layout, f.sectors, Some(2 << 30), None).unwrap();
        assert!(plan.stale_backup);
        // A full-sized primary alone cannot authorize replacing a foreign tail.
        let primary = header(&installed, &plan.factory, last, false);
        durable_write(&mut f.disk, 1, &primary).unwrap();
        assert!(Expansion::read(&mut f.disk, &f.layout, f.sectors).is_err());
        let original_last = data_growth::factory_last_sector(&f.layout).unwrap();
        durable_write(
            &mut f.disk,
            1,
            &header(&installed, &plan.factory, original_last, false),
        )
        .unwrap();
        plan.apply(&mut f.disk).unwrap();
        assert_eq!(
            read::<TABLE>(&mut f.disk, last - 32).unwrap(),
            plan.expanded
        );
    }
    #[test]
    fn native_data_expand_accepts_crc_valid_old_tail_without_erasing_old_data() {
        let mut f = fixture(15 * 1024);
        write_stale_tail(&mut f);
        let marker = b"old unallocated bytes are outside the GPT write";
        let lba = f.sectors - 34;
        durable_write(&mut f.disk, lba, marker).unwrap();
        let plan = Expansion::read(&mut f.disk, &f.layout, f.sectors).unwrap();
        assert!(plan.stale_backup);
        plan.apply(&mut f.disk).unwrap();
        assert_eq!(
            &read::<48>(&mut f.disk, lba).unwrap()[..marker.len()],
            marker
        );
        assert!(
            Expansion::read(&mut f.disk, &f.layout, f.sectors)
                .unwrap()
                .complete()
        );
    }
    #[test]
    fn native_data_expand_rejects_unknown_or_corrupt_tail_and_altered_snapshot() {
        let mut f = fixture(512);
        durable_write(&mut f.disk, f.sectors - 1, b"unknown").unwrap();
        assert!(Expansion::read(&mut f.disk, &f.layout, f.sectors).is_err());
        write_stale_tail(&mut f);
        let mut h = read::<512>(&mut f.disk, f.sectors - 1).unwrap();
        h[16] ^= 1;
        durable_write(&mut f.disk, f.sectors - 1, &h).unwrap();
        assert!(Expansion::read(&mut f.disk, &f.layout, f.sectors).is_err());
        write_stale_tail(&mut f);
        let plan = Expansion::read(&mut f.disk, &f.layout, f.sectors).unwrap();
        durable_write(&mut f.disk, 0, b"altered").unwrap();
        assert!(plan.apply(&mut f.disk).is_err());
        assert_eq!(
            read::<512>(&mut f.disk, f.sectors - 1).unwrap()[56..72],
            uuid_bytes(&layout(512, 2).disk_guid).unwrap()
        );
    }
    #[test]
    fn native_data_expand_rejects_geometry_guid_and_noncanonical_primary() {
        let mut f = fixture(512);
        let mut bad = layout(512, 1);
        bad.partitions.get_mut("B").unwrap().start_sector += 2048;
        assert!(canonical_entries(&bad).is_err());
        bad = layout(512, 1);
        bad.partitions.get_mut("data").unwrap().partuuid = bad.disk_guid.clone();
        assert!(canonical_entries(&bad).is_err());
        bad = layout(512, 1);
        bad.disk_guid = "00000000-0000-0000-0000-000000000000".into();
        assert!(canonical_entries(&bad).is_err());
        let mut entries = canonical_entries(&f.layout).unwrap();
        entries[512] = 1;
        let last = data_growth::factory_last_sector(&f.layout).unwrap();
        durable_write(&mut f.disk, 2, &entries).unwrap();
        durable_write(
            &mut f.disk,
            1,
            &header(
                &uuid_bytes(&f.layout.disk_guid).unwrap(),
                &entries,
                last,
                false,
            ),
        )
        .unwrap();
        assert!(Expansion::read(&mut f.disk, &f.layout, f.sectors).is_err());
    }
    #[test]
    fn native_data_expand_resumes_only_coherent_known_write_boundaries() {
        for stage in 0..4 {
            let mut f = fixture(512);
            let plan = Expansion::read(&mut f.disk, &f.layout, f.sectors).unwrap();
            durable_write(&mut f.disk, plan.last - 32, &plan.expanded).unwrap();
            if stage >= 1 {
                durable_write(&mut f.disk, plan.last, &plan.backup).unwrap();
            }
            if stage >= 2 {
                durable_write(&mut f.disk, 1, &plan.primary).unwrap();
            }
            if stage >= 3 {
                durable_write(&mut f.disk, 2, &plan.expanded[..512]).unwrap();
            }
            // Before the final backup header exists, its nonzero table is not
            // a complete GPT. Evidence is retained; no automatic recovery claim.
            if stage == 0 {
                assert!(Expansion::read(&mut f.disk, &f.layout, f.sectors).is_err());
                continue;
            }
            let recovery = Expansion::read(&mut f.disk, &f.layout, f.sectors).unwrap();
            recovery.apply(&mut f.disk).unwrap();
            assert!(
                Expansion::read(&mut f.disk, &f.layout, f.sectors)
                    .unwrap()
                    .complete()
            );
        }
    }
    fn result() -> serde_json::Value {
        serde_json::json!({"targetPartitionBytes":100*SECTOR,"targetFilesystemBytes":99*SECTOR,"filesystemBytes":50*SECTOR,"rebootRequired":false})
    }
    #[test]
    fn native_data_expand_kernel_failure_or_mismatch_never_runs_filesystem_growth() {
        for error in [true, false] {
            let refresh = refresh_kernel(
                50,
                2048,
                100,
                || {
                    if error {
                        Err(io::Error::from_raw_os_error(libc::EBUSY))
                    } else {
                        Ok(())
                    }
                },
                || Ok((2048, 50, 50 * SECTOR)),
            );
            let value = finish_growth(result(), refresh, || {
                panic!("must not grow an unrefreshed partition")
            });
            assert_eq!(value["status"], "PARTITION_READY_REBOOT_REQUIRED");
            assert_eq!(value["filesystemGrowthAttempted"], false);
            assert_eq!(value["kernelPartitionBytes"], 50 * SECTOR);
        }
    }
    #[test]
    fn native_data_expand_growth_requires_verified_exact_final_size() {
        for actual in [None, Some(99 * SECTOR), Some(100 * SECTOR)] {
            let refresh =
                refresh_kernel(50, 2048, 100, || Ok(()), || Ok((2048, 100, 100 * SECTOR)));
            let value = finish_growth(result(), refresh, || {
                Ok(serde_json::json!({"status":"GROWN","bytes":actual,"partitionBytes":100*SECTOR}))
            });
            assert_eq!(
                value["status"],
                if actual == Some(99 * SECTOR) {
                    "READY"
                } else {
                    "PARTITION_READY_FILESYSTEM_GROWTH_PENDING"
                }
            );
        }
        let refresh = refresh_kernel(
            100,
            2048,
            100,
            || panic!("no redundant ioctl"),
            || Ok((2048, 100, 100 * SECTOR)),
        );
        assert!(refresh.ready);
        assert!(!refresh.attempted);
    }
    #[test]
    fn native_data_expand_blkpg_layout_matches_linux_x86_64_abi() {
        assert_eq!(std::mem::size_of::<BlkpgPartition>(), 152);
        assert_eq!(std::mem::offset_of!(BlkpgPartition, number), 16);
        assert_eq!(std::mem::size_of::<BlkpgArgument>(), 24);
        assert_eq!(std::mem::offset_of!(BlkpgArgument, data), 16);
    }
}
