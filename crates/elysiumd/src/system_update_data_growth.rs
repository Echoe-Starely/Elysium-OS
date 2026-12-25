//! Grow only an explicitly enabled, already mounted Data filesystem. Never edit GPT at runtime.
use super::*;

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

fn le64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn le32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn header_valid(header: &[u8; 512], current: u64, alternate: u64, table: u64) -> bool {
    let mut copy = *header;
    let expected = le32(header, 16);
    copy[16..20].fill(0);
    &header[..8] == b"EFI PART"
        && le32(header, 8) == 0x10000
        && le32(header, 12) == 92
        && crc32(&copy[..92]) == expected
        && header[20..24] == [0; 4]
        && header[92..].iter().all(|v| *v == 0)
        && le64(header, 24) == current
        && le64(header, 32) == alternate
        && le64(header, 40) == 34
        && le64(header, 72) == table
        && le32(header, 80) == 128
        && le32(header, 84) == 128
}

pub(super) fn validate_gpt(disk: &mut File, header: &[u8; 512], sectors: u64, partitions: usize) -> io::Result<u64> {
    if !matches!(partitions, 3 | 4) || !(706 * 2048..=16 * 1024 * 1024 * 2048).contains(&sectors) {
        return Err(refused(
            "data growth disk capacity is outside its supported range",
        ));
    }
    let last = sectors - 1;
    if !header_valid(header, 1, last, 2) || le64(header, 48) != last - 33 {
        return Err(refused("data growth primary GPT differs"));
    }
    let mut backup = [0; 512];
    disk.seek(SeekFrom::Start(last * 512))?;
    disk.read_exact(&mut backup)?;
    if !header_valid(&backup, last, 1, last - 32)
        || header[40..72] != backup[40..72]
        || header[80..92] != backup[80..92]
    {
        return Err(refused("data growth backup GPT differs"));
    }
    let mut entries = [0; 16 * 1024];
    disk.seek(SeekFrom::Start(1024))?;
    disk.read_exact(&mut entries)?;
    let mut backup_entries = [0; 16 * 1024];
    disk.seek(SeekFrom::Start((last - 32) * 512))?;
    disk.read_exact(&mut backup_entries)?;
    if crc32(&entries) != le32(header, 88)
        || entries != backup_entries
        || entries[partitions * 128..].iter().any(|v| *v != 0)
    {
        return Err(refused("data growth GPT arrays differ"));
    }
    for (index, entry) in entries[..partitions * 128].chunks_exact(128).enumerate() {
        let expected = if index == 0 {
            "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
        } else {
            "0fc63daf-8483-4772-8e79-3d69d8477de4"
        };
        if entry[..16] != uuid_bytes(expected)? || le64(entry, 48) != 0 {
            return Err(refused("data growth GPT partition type or flags differ"));
        }
    }
    // Exclusive end of the last MiB-aligned extent before the backup GPT.
    Ok((last - 32) / 2048 * 2048)
}

pub(super) fn partition_size_matches(
    partition: &Partition,
    actual: Option<u64>,
    growth_end: Option<u64>,
) -> bool {
    actual.is_some_and(|size| {
        size == partition.sectors
            || (size > partition.sectors
                && size.is_multiple_of(2048)
                && growth_end
                    .and_then(|end| end.checked_sub(partition.start_sector))
                    .is_some_and(|limit| size <= limit))
    })
}

fn read_at<const N: usize>(file: &mut File, sector: u64) -> io::Result<[u8; N]> {
    let mut result = [0; N];
    file.seek(SeekFrom::Start(sector * 512))?;
    file.read_exact(&mut result)?;
    Ok(result)
}

fn relocate_header(
    mut header: [u8; 512],
    current: u64,
    alternate: u64,
    last: u64,
    table: u64,
) -> [u8; 512] {
    for (offset, value) in [(24, current), (32, alternate), (48, last - 33), (72, table)] {
        header[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    header[16..20].fill(0);
    let crc = crc32(&header[..92]);
    header[16..20].copy_from_slice(&crc.to_le_bytes());
    header
}

pub(super) fn factory_last_sector(layout: &Layout) -> Option<u64> {
    let data = layout.partitions.get("data")?;
    // The factory writer leaves 1 MiB after the unexpanded Data extent.
    data.start_sector
        .checked_add(data.sectors)?
        .checked_add(2047)
}

/// Repair only the known, unexpanded factory table written byte-for-byte to a
/// larger drive. Working partition start and length values are never changed.
pub fn repair_factory_gpt(apply: bool) -> io::Result<serde_json::Value> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(refused("factory table recovery requires local root"));
    }
    let layout: Layout = json_file(Path::new("/etc/elysium/ab-layout.json"))?;
    if layout.partition_names().is_err()
        || !layout.data_growth
    {
        return Err(refused("unrecognized installed factory layout"));
    }
    let _guard = crate::system_mutation::Exclusive::acquire()?;
    let active = slot_from_cmdline(&fs::read_to_string("/proc/cmdline")?, &layout)?;
    let mounts = mounted_devices(&fs::read_to_string("/proc/self/mountinfo")?)?;
    let (sysdisk, active_path) = running_system_disk(&mounts)?;
    let name = sysdisk
        .file_name()
        .ok_or_else(|| refused("missing system disk identity"))?;
    let path = Path::new("/dev").join(name);
    let mut disk = OpenOptions::new()
        .read(true)
        .write(apply)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)?;
    let metadata = disk.metadata()?;
    if !metadata.file_type().is_block_device()
        || device_key(&disk)? != fs::read_to_string(sysdisk.join("dev"))?.trim()
        || fs::read_to_string(sysdisk.join("queue/logical_block_size"))?.trim() != "512"
    {
        return Err(refused("unexpected running disk device"));
    }
    let sectors = fs::read_to_string(sysdisk.join("size"))?
        .trim()
        .parse::<u64>()
        .map_err(io::Error::other)?;
    if !(1218 * 2048..=16 * 1024 * 1024 * 2048).contains(&sectors) {
        return Err(refused("unsupported recovery disk capacity"));
    }
    let physical_last = sectors - 1;
    let header = read_at::<512>(&mut disk, 1)?;
    if header[56..72] != uuid_bytes(&layout.disk_guid)? {
        return Err(refused(
            "recovery disk identity differs from the installed system",
        ));
    }
    let entries = read_at::<{ 16 * 1024 }>(&mut disk, 2)?;
    if let Ok(limit) = validate_gpt(&mut disk, &header, sectors, layout.partition_names()?.len()) {
        verify_running_partitions(
            &layout,
            &active,
            &sysdisk,
            &active_path,
            &entries,
            Some(limit),
        )?;
        return Ok(serde_json::json!({"status":"ALREADY_VALID","disk":path}));
    }
    let original_last = factory_last_sector(&layout)
        .filter(|last| *last < physical_last)
        .ok_or_else(|| refused("disk is not larger than the original factory image"))?;
    validate_gpt(&mut disk, &header, original_last + 1, layout.partition_names()?.len())?;
    verify_running_partitions(&layout, &active, &sysdisk, &active_path, &entries, None)?;

    let backup = read_at::<512>(&mut disk, original_last)?;
    let new_primary = relocate_header(header, 1, physical_last, physical_last, 2);
    let new_backup = relocate_header(backup, physical_last, 1, physical_last, physical_last - 32);
    let mut protective = read_at::<512>(&mut disk, 0)?;
    if protective[510..] != [0x55, 0xaa]
        || protective[450] != 0xee
        || le32(&protective, 454) != 1
        || u64::from(le32(&protective, 458)) != original_last
        || protective[462..510].iter().any(|byte| *byte != 0)
    {
        return Err(refused("unexpected protective partition table"));
    }
    protective[458..462]
        .copy_from_slice(&(physical_last.min(u64::from(u32::MAX)) as u32).to_le_bytes());
    let tail_table = read_at::<{ 16 * 1024 }>(&mut disk, physical_last - 32)?;
    let tail_header = read_at::<512>(&mut disk, physical_last)?;
    if (tail_table != entries && tail_table.iter().any(|byte| *byte != 0))
        || (tail_header != new_backup && tail_header.iter().any(|byte| *byte != 0))
    {
        return Err(refused("disk tail contains unknown data; recovery refused"));
    }
    if apply {
        disk.seek(SeekFrom::Start((physical_last - 32) * 512))?;
        disk.write_all(&entries)?;
        disk.write_all(&new_backup)?;
        disk.sync_all()?;
        if read_at::<{ 16 * 1024 }>(&mut disk, physical_last - 32)? != entries
            || read_at::<512>(&mut disk, physical_last)? != new_backup
        {
            return Err(refused("new backup table did not survive readback"));
        }
        // Keep the original backup intact and activate the new one only after
        // the backup write and readback complete.
        disk.seek(SeekFrom::Start(512))?;
        disk.write_all(&new_primary)?;
        disk.sync_all()?;
        let installed_primary = read_at::<512>(&mut disk, 1)?;
        validate_gpt(&mut disk, &installed_primary, sectors, layout.partition_names()?.len())?;
        disk.seek(SeekFrom::Start(0))?;
        disk.write_all(&protective)?;
        disk.sync_all()?;
        if read_at::<512>(&mut disk, 0)? != protective {
            return Err(refused("protective table did not survive readback"));
        }
    }
    Ok(
        serde_json::json!({"status":if apply {"REPAIRED"} else {"REPAIR_AVAILABLE"},
        "disk":path,"originalLastLba":original_last,"physicalLastLba":physical_last,"partitionsChanged":false}),
    )
}

fn filesystem_bytes(superblock: &[u8; 1024], partuuid: &str) -> io::Result<(u64, u64)> {
    let mut expected = uuid_bytes(partuuid)?;
    expected[..4].reverse();
    expected[4..6].reverse();
    expected[6..8].reverse();
    if superblock[104..120] != expected {
        return Err(refused("data filesystem type or identity differs"));
    }
    ext_geometry(superblock)
}

pub(super) fn ext_geometry(superblock: &[u8; 1024]) -> io::Result<(u64, u64)> {
    let shift = le32(superblock, 24);
    if superblock[56..58] != [0x53, 0xef] || shift > 6 {
        return Err(refused("data filesystem type or identity differs"));
    }
    let high = if le32(superblock, 96) & 0x80 != 0 {
        u64::from(le32(superblock, 336)) << 32
    } else {
        0
    };
    let blocks = high | u64::from(le32(superblock, 4));
    let block_bytes = 1024u64 << shift;
    let bytes = blocks
        .checked_mul(block_bytes)
        .ok_or_else(|| refused("data filesystem capacity overflow"))?;
    if bytes == 0 {
        return Err(refused("empty data filesystem"));
    }
    Ok((bytes, block_bytes))
}

fn capacity(device: &mut File, partuuid: &str, partition_bytes: u64) -> io::Result<(u64, u64)> {
    let mut superblock = [0; 1024];
    device.seek(SeekFrom::Start(1024))?;
    device.read_exact(&mut superblock)?;
    let (current, _) = filesystem_bytes(&superblock, partuuid)?;
    Ok((current, crate::ext4_resize::filesystem_target(&superblock, partition_bytes)?))
}

pub fn grow_data_volume() -> io::Result<serde_json::Value> {
    // A first boot can be confirming an upgrade while the Data growth worker
    // starts. Reopen the disk and recheck its identity after releasing all locks.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        match grow_data_once() {
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_secs(5));
            }
            result => return result,
        }
    }
}

fn grow_data_once() -> io::Result<serde_json::Value> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(refused("data growth requires local root"));
    }
    let layout_path = Path::new("/etc/elysium/ab-layout.json");
    if !layout_path.try_exists()? {
        return Ok(serde_json::json!({"status":"UNAVAILABLE"}));
    }
    let layout: Layout = json_file(layout_path)?;
    if !layout.data_growth {
        return Ok(serde_json::json!({"status":"DISABLED"}));
    }
    if layout.partition_names().is_err()
    {
        return Err(refused("unexpected data growth policy"));
    }
    let active = slot_from_cmdline(&fs::read_to_string("/proc/cmdline")?, &layout)?;
    let mounts = mounted_devices(&fs::read_to_string("/proc/self/mountinfo")?)?;
    let (paths, _) = partition_paths(&layout, &active, &mounts)?;
    let path = &paths["data"];
    let mut device = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    data::validate_mount(Path::new(data::DATA_ROOT), &device, &device_key(&device)?)?;
    let mut device_bytes = 0u64;
    if unsafe { libc::ioctl(device.as_raw_fd(), 0x8008_1272u32 as _, &mut device_bytes) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let part = &layout.partitions["data"];
    let (before, target_bytes) = capacity(&mut device, &part.partuuid, device_bytes)?;
    if before < 128 * 1024 * 1024 || before > target_bytes {
        return Err(refused(
            "data filesystem capacity differs from its partition",
        ));
    }
    if before == target_bytes {
        return Ok(serde_json::json!({"status":"UNCHANGED","bytes":before,"partitionBytes":device_bytes}));
    }
    let growth_directory =
        crate::package_candidate_resources::open_directory(Path::new(data::DATA_ROOT))?;
    if unsafe { libc::flock(growth_directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let guard = crate::system_mutation::Shared::acquire()?;
    let (before, target_bytes) = capacity(&mut device, &part.partuuid, device_bytes)?;
    if before == target_bytes {
        return Ok(serde_json::json!({"status":"UNCHANGED","bytes":before,"partitionBytes":device_bytes}));
    }
    if before < 128 * 1024 * 1024 || before > target_bytes {
        return Err(refused("data capacity changed before growth"));
    }
    guard.validate()?;
    // This command runs in a separate procd worker after normal network startup.
    if unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 10) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut command = std::process::Command::new("/usr/sbin/resize2fs");
    command
        .arg(path)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    let result = crate::package_command::capture(
        &mut command,
        64 * 1024,
        std::time::Duration::from_secs(180),
        false,
    )
    .map_err(io::Error::other)?;
    if !result.status.success() {
        return Err(refused(
            "data filesystem growth failed; it can be retried after restart",
        ));
    }
    let mounted = File::open(data::DATA_ROOT)?;
    if unsafe { libc::syncfs(mounted.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let (after, _) = capacity(&mut device, &part.partuuid, device_bytes)?;
    guard.validate()?;
    if after != target_bytes {
        return Err(refused("grown data capacity readback differs"));
    }
    Ok(serde_json::json!({"status":"GROWN","beforeBytes":before,"bytes":after,"partitionBytes":device_bytes}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn crc_matches_the_uefi_crc32_polynomial() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }
    #[test]
    fn only_data_policy_can_accept_the_full_aligned_extent() {
        let part = Partition {
            partuuid: "unused".into(),
            start_sector: 2230272,
            sectors: 768 * 2048,
        };
        assert!(partition_size_matches(&part, Some(part.sectors), None));
        assert!(!partition_size_matches(
            &part,
            Some(part.sectors - 1),
            Some(8386560)
        ));
        assert!(!partition_size_matches(&part, Some(6156288), None));
        assert!(partition_size_matches(&part, Some(6156288), Some(8386560)));
        assert!(!partition_size_matches(&part, Some(6156287), Some(8386560)));
        assert!(!partition_size_matches(&part, None, Some(8386560)));
    }
    #[test]
    fn filesystem_geometry_binds_uuid_and_checks_large_block_count() {
        let uuid = "00112233-4455-6677-8899-aabbccddeeff";
        let mut block = [0; 1024];
        block[56..58].copy_from_slice(&[0x53, 0xef]);
        block[24..28].copy_from_slice(&2u32.to_le_bytes());
        block[4..8].copy_from_slice(&196608u32.to_le_bytes());
        block[104..120].copy_from_slice(&[
            0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff,
        ]);
        assert_eq!(
            filesystem_bytes(&block, uuid).unwrap(),
            (768 * 1024 * 1024, 4096)
        );
        block[96..100].copy_from_slice(&0x80u32.to_le_bytes());
        block[336..340].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            filesystem_bytes(&block, uuid).unwrap().0,
            ((1u64 << 32) + 196608) * 4096
        );
        block[104] ^= 1;
        assert!(filesystem_bytes(&block, uuid).is_err());
        block[104] ^= 1;
        block[24..28].copy_from_slice(&7u32.to_le_bytes());
        assert!(filesystem_bytes(&block, uuid).is_err());
    }
}
