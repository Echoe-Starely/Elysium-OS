//! Expand the mounted, identity-checked system filesystem inside its existing slot.
use super::*;

const MAX_SYSTEM_BYTES: u64 = bundle::MAX_SINGLE_ROOT_BYTES;

fn target_capacity(before: u64, device: u64, block: u64) -> io::Result<u64> {
    if block == 0 || !(ROOT_BYTES..=MAX_SYSTEM_BYTES).contains(&device) {
        return Err(refused("unsupported root slot capacity"));
    }
    let target = device / block * block;
    if before < ROOT_BYTES || before > target {
        return Err(refused("root filesystem capacity differs from its slot"));
    }
    Ok(target)
}

pub fn grow_root_volume() -> io::Result<serde_json::Value> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        match grow_root_once() {
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    && std::time::Instant::now() < deadline =>
            {
                // Candidate confirmation can briefly own the mutation lock at
                // boot. Drop all descriptors before waiting and revalidate the
                // complete mounted-device identity on the next attempt.
                std::thread::sleep(std::time::Duration::from_secs(5));
            }
            result => return result,
        }
    }
}

fn grow_root_once() -> io::Result<serde_json::Value> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(refused("root growth requires local root"));
    }
    let layout_path = Path::new("/etc/elysium/ab-layout.json");
    if !layout_path.try_exists()? {
        return Ok(serde_json::json!({"status":"UNAVAILABLE"}));
    }
    let layout: Layout = json_file(layout_path)?;
    if layout.partition_names().is_err()
    {
        return Err(refused("unsupported root growth layout"));
    }
    let active = slot_from_cmdline(&fs::read_to_string("/proc/cmdline")?, &layout)?;
    let mounts = mounted_devices(&fs::read_to_string("/proc/self/mountinfo")?)?;
    let (paths, _) = partition_paths(&layout, &active, &mounts)?;
    let path = &paths[active.as_str()];
    let mut device = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let root = File::open("/")?;
    if root.metadata()?.dev() != device.metadata()?.rdev()
        || unsafe { libc::flock(root.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
    {
        return Err(refused("root filesystem is not the selected system slot"));
    }
    let mut device_bytes = 0u64;
    if unsafe { libc::ioctl(device.as_raw_fd(), 0x8008_1272u32 as _, &mut device_bytes) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if (layout.layout != SINGLE_LAYOUT && device_bytes > MAX_ROOT_SLOT_BYTES)
        || layout.partitions[&active].sectors.checked_mul(512) != Some(device_bytes) {
        return Err(refused("root device size differs from its layout"));
    }
    let mut superblock = [0; 1024];
    device.seek(SeekFrom::Start(1024))?;
    device.read_exact(&mut superblock)?;
    let mut uuid = uuid_bytes(&layout.partitions[&active].partuuid)?;
    uuid[..4].reverse();
    uuid[4..6].reverse();
    uuid[6..8].reverse();
    if superblock[104..120] != uuid {
        return Err(refused("root filesystem UUID differs from its slot"));
    }
    let (before, block_bytes) = data_growth::ext_geometry(&superblock)?;
    let partition = target_capacity(before, device_bytes, block_bytes)?;
    let target = crate::ext4_resize::filesystem_target(&superblock, partition)?;
    if before == target {
        return Ok(serde_json::json!({"status":"UNCHANGED","bytes":before,"partitionBytes":device_bytes}));
    }
    if before > target { return Err(refused("root filesystem exceeds expected growth target")); }
    let guard = crate::system_mutation::Shared::acquire()?;
    guard.validate()?;
    let output = crate::package_command::capture(
        std::process::Command::new("/usr/sbin/resize2fs")
            .arg(path)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
        64 * 1024,
        std::time::Duration::from_secs(180),
        false,
    )
    .map_err(io::Error::other)?;
    if !output.status.success() {
        return Err(refused(
            "root filesystem growth can be retried after restart",
        ));
    }
    if unsafe { libc::syncfs(root.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    device.seek(SeekFrom::Start(1024))?;
    device.read_exact(&mut superblock)?;
    let (after, _) = data_growth::ext_geometry(&superblock)?;
    guard.validate()?;
    if after != target {
        return Err(refused("grown root capacity readback differs"));
    }
    Ok(serde_json::json!({"status":"GROWN","beforeBytes":before,"bytes":after,"partitionBytes":device_bytes}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn growth_accepts_legacy_and_large_slots_and_refuses_invalid_geometry() {
        assert_eq!(
            target_capacity(ROOT_BYTES, ROOT_BYTES, 4096).unwrap(),
            ROOT_BYTES
        );
        assert_eq!(
            target_capacity(ROOT_BYTES, 15 * 1024u64.pow(3), 4096).unwrap(),
            15 * 1024u64.pow(3)
        );
        assert!(target_capacity(ROOT_BYTES - 4096, ROOT_BYTES, 4096).is_err());
        assert!(target_capacity(ROOT_BYTES + 4096, ROOT_BYTES, 4096).is_err());
        assert!(target_capacity(ROOT_BYTES, MAX_SYSTEM_BYTES + 4096, 4096).is_err());
        assert!(target_capacity(ROOT_BYTES, MAX_SYSTEM_BYTES, 0).is_err());
    }
}
