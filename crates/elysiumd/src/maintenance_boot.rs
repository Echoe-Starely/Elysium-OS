//! Entry point for PID 1's child in the maintenance initramfs.
use flate2::Crc;
use serde_json::{Value, json};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const SECTOR: u64 = 512;
fn invalid(message: &str) -> io::Error {
    io::Error::other(message)
}
fn u32_at(bytes: &[u8], index: usize) -> u32 {
    u32::from_le_bytes(bytes[index..index + 4].try_into().unwrap())
}
fn u64_at(bytes: &[u8], index: usize) -> u64 {
    u64::from_le_bytes(bytes[index..index + 8].try_into().unwrap())
}
fn crc(bytes: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(bytes);
    crc.sum()
}
fn guid(bytes: &[u8]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32_at(bytes, 0),
        u16::from_le_bytes(bytes[4..6].try_into().unwrap()),
        u16::from_le_bytes(bytes[6..8].try_into().unwrap()),
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}
fn number(value: &Value) -> io::Result<u64> {
    value
        .as_u64()
        .ok_or_else(|| invalid("invalid maintenance job integer"))
}
fn sys_size(path: &Path) -> io::Result<u64> {
    fs::read_to_string(path)?
        .trim()
        .parse()
        .map_err(io::Error::other)
}
fn small_file(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid("expected maintenance metadata file"));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(invalid("maintenance metadata exceeds its limit"));
    }
    Ok(bytes)
}
fn opened_device(path: &Path, write: bool) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}
fn sys_node(sys: &Path, path: &Path, mode: libc::mode_t) -> io::Result<libc::dev_t> {
    let dev = fs::read_to_string(sys.join("dev"))?;
    let (major, minor) = dev
        .trim()
        .split_once(':')
        .ok_or_else(|| invalid("invalid sysfs device identity"))?;
    let number = libc::makedev(
        major.parse().map_err(io::Error::other)?,
        minor.parse().map_err(io::Error::other)?,
    );
    let cname = CString::new(path.as_os_str().as_encoded_bytes()).map_err(io::Error::other)?;
    if unsafe { libc::mknod(cname.as_ptr(), mode | 0o600, number) } < 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(error);
        }
    }
    let meta = fs::symlink_metadata(path)?;
    if meta.mode() & libc::S_IFMT != mode || meta.rdev() != number {
        return Err(invalid("device node identity differs from sysfs"));
    }
    Ok(number)
}
fn device_bytes(file: &File) -> io::Result<u64> {
    let mut size = 0u64;
    if unsafe { libc::ioctl(file.as_raw_fd(), 0x8008_1272u32 as _, &mut size) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(size)
}

// Linux UAPI linux/loop.h. Configure offset, size limit and AUTOCLEAR atomically.
#[repr(C)]
struct LoopInfo {
    device: u64,
    inode: u64,
    rdevice: u64,
    offset: u64,
    size_limit: u64,
    number: u32,
    encrypt_type: u32,
    encrypt_key_size: u32,
    flags: u32,
    file_name: [u8; 64],
    crypt_name: [u8; 64],
    encrypt_key: [u8; 32],
    init: [u64; 2],
}
#[repr(C)]
struct LoopConfig {
    fd: u32,
    block_size: u32,
    info: LoopInfo,
    reserved: [u64; 8],
}
pub struct LoopDevice {
    path: PathBuf,
    _handle: File,
}
impl LoopDevice {
    pub fn attach(disk: &Path, offset: u64, size: u64, readonly: bool) -> io::Result<Self> {
        let backing = opened_device(disk, !readonly)?;
        let meta = backing.metadata()?;
        let capacity = if meta.file_type().is_block_device() {
            device_bytes(&backing)?
        } else if meta.is_file() {
            meta.len()
        } else {
            return Err(invalid("unexpected loop backing"));
        };
        if size == 0
            || !offset.is_multiple_of(SECTOR)
            || !size.is_multiple_of(SECTOR)
            || offset.checked_add(size).is_none_or(|end| end > capacity)
        {
            return Err(invalid("loop extent exceeds verified backing"));
        }
        let control = Path::new("/dev/loop-control");
        sys_node(
            Path::new("/sys/class/misc/loop-control"),
            control,
            libc::S_IFCHR,
        )?;
        let control = opened_device(control, true)?;
        let index = unsafe { libc::ioctl(control.as_raw_fd(), 0x4c82) };
        if index < 0 {
            return Err(io::Error::last_os_error());
        }
        let name = format!("loop{index}");
        let path = Path::new("/dev").join(&name);
        let sys = Path::new("/sys/class/block").join(&name);
        sys_node(&sys, &path, libc::S_IFBLK)?;
        let handle = opened_device(&path, true)?;
        let mut config: LoopConfig = unsafe { std::mem::zeroed() };
        config.fd = backing.as_raw_fd() as u32;
        config.block_size = 512;
        config.info.offset = offset;
        config.info.size_limit = size;
        config.info.flags = 4 | u32::from(readonly);
        if unsafe { libc::ioctl(handle.as_raw_fd(), 0x4c0a, &config) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut observed: LoopInfo = unsafe { std::mem::zeroed() };
        if unsafe { libc::ioctl(handle.as_raw_fd(), 0x4c05, &mut observed) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if observed.offset != offset
            || observed.size_limit != size
            || observed.flags & 5 != config.info.flags
            || observed.device != meta.dev()
            || observed.inode != meta.ino()
            || device_bytes(&handle)? != size
        {
            return Err(invalid(
                "configured loop device did not match requested extent",
            ));
        }
        Ok(Self {
            path,
            _handle: handle,
        })
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
}

struct Gpt {
    disk_guid: String,
    efi_guid: String,
    efi_start: u64,
    efi_sectors: u64,
}
fn gpt(file: &File, sectors: u64, primary: bool) -> io::Result<Option<Gpt>> {
    let last = sectors - 1;
    let lba = if primary { 1 } else { last };
    let table_lba = if primary { 2 } else { last - 32 };
    let mut h = [0u8; 512];
    file.read_exact_at(&mut h, lba * SECTOR)?;
    let alternate = u64_at(&h, 32);
    let last_usable = u64_at(&h, 48);
    if &h[..8] != b"EFI PART"
        || u32_at(&h, 8) != 0x10000
        || u32_at(&h, 12) != 92
        || u64_at(&h, 24) != lba
        || u64_at(&h, 40) != 34
        || u64_at(&h, 72) != table_lba
        || u32_at(&h, 80) != 128
        || u32_at(&h, 84) != 128
        || last_usable < 34
        || last_usable > last - 33
        || (primary && (alternate > last || last_usable.checked_add(33) != Some(alternate)))
        || (!primary && (alternate != 1 || last_usable != last - 33))
    {
        return Ok(None);
    }
    let stored = u32_at(&h, 16);
    h[16..20].fill(0);
    if crc(&h[..92]) != stored {
        return Ok(None);
    }
    let mut entries = [0u8; 16 * 1024];
    file.read_exact_at(&mut entries, table_lba * SECTOR)?;
    if crc(&entries) != u32_at(&h, 88) {
        return Ok(None);
    }
    let start = u64_at(&entries, 32);
    let end = u64_at(&entries, 40);
    // A valid primary belonging to another installation is authoritative even
    // if its first partition is not an ESP. Never fall through to a stale backup.
    let esp_sectors = if guid(&entries[..16]) == "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
        && start >= 34
        && end >= start
        && end <= last_usable
    {
        end - start + 1
    } else {
        0
    };
    Ok(Some(Gpt {
        disk_guid: guid(&h[56..72]),
        efi_guid: guid(&entries[16..32]),
        efi_start: start,
        efi_sectors: esp_sectors,
    }))
}
fn boot_gpt(disk: &File, sectors: u64) -> io::Result<Option<Gpt>> {
    match gpt(disk, sectors, true)? {
        Some(primary) => Ok(Some(primary)),
        None => gpt(disk, sectors, false),
    }
}
pub(crate) struct IndependentRam(());
fn assert_ram() -> io::Result<IndependentRam> {
    if unsafe { libc::geteuid() } != 0
        || !fs::read_to_string("/proc/cmdline")?
            .split_whitespace()
            .any(|t| t == "elysium.maintenance=1")
    {
        return Err(invalid("independent maintenance boot is required"));
    }
    let info = fs::read_to_string("/proc/self/mountinfo")?;
    let mut ram = false;
    for line in info.lines() {
        let (pre, post) = line
            .split_once(" - ")
            .ok_or_else(|| invalid("invalid mount inventory"))?;
        let cols = pre.split_whitespace().collect::<Vec<_>>();
        if cols.len() < 6 {
            return Err(invalid("invalid mount inventory"));
        }
        if Path::new("/sys/dev/block").join(cols[2]).exists() {
            return Err(invalid("a block filesystem is already mounted"));
        }
        if cols[4] == "/" {
            ram = matches!(
                post.split_whitespace().next(),
                Some("ramfs" | "rootfs" | "tmpfs")
            )
        }
    }
    if !ram {
        return Err(invalid("maintenance root is not RAM backed"));
    }
    Ok(IndependentRam(()))
}
fn load_modules() -> io::Result<()> {
    for name in ["nls_cp437", "nls_iso8859-1", "fat", "vfat", "loop"] {
        let module = Path::new("/modules").join(format!("{name}.ko"));
        if !module.try_exists()? {
            continue;
        }
        let file = File::open(module)?;
        if unsafe { libc::syscall(libc::SYS_finit_module, file.as_raw_fd(), c"".as_ptr(), 0) } < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                return Err(io::Error::new(err.kind(), format!("load {name}: {err}")));
            }
        }
    }
    if !fs::read_to_string("/proc/filesystems")?
        .split_whitespace()
        .any(|s| s == "vfat")
        || !Path::new("/sys/class/misc/loop-control/dev").is_file()
    {
        return Err(invalid("the RAM kernel lacks vfat or loop support"));
    }
    Ok(())
}
fn find_disk(job: &Value) -> io::Result<(PathBuf, Gpt)> {
    let expected = number(&job["diskSectors"])?;
    if !(4096..=(1u64 << 35)).contains(&expected) {
        return Err(invalid("unsupported maintenance disk capacity"));
    }
    let efi = &job["layout"]["partitions"]["efi"];
    let start = number(&efi["startSector"])?;
    let count = number(&efi["sectors"])?;
    if start != 2048 || count != 64 * 2048 {
        return Err(invalid("unexpected Elysium EFI partition geometry"));
    }
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let mut found = None;
        for entry in fs::read_dir("/sys/class/block")? {
            let entry = entry?;
            let sys = entry.path();
            if sys.join("partition").exists()
                || sys_size(&sys.join("size"))? != expected
                || !sys.join("device").exists()
                || sys_size(&sys.join("queue/logical_block_size"))? != SECTOR
            {
                continue;
            }
            let path = Path::new("/dev").join(entry.file_name());
            sys_node(&sys, &path, libc::S_IFBLK)?;
            let disk = opened_device(&path, false)?;
            if device_bytes(&disk)? != expected * SECTOR {
                continue;
            }
            if let Some(copy) = boot_gpt(&disk, expected)?
                && job["diskGuid"] == copy.disk_guid
                && job["layout"]["diskGuid"] == copy.disk_guid
                && efi["partuuid"] == copy.efi_guid
                && copy.efi_start == start
                && copy.efi_sectors == count
            {
                if found.is_some() {
                    return Err(invalid(
                        "more than one disk matches the maintenance identity",
                    ));
                }
                found = Some((path, copy));
            }
        }
        if let Some(found) = found {
            return Ok(found);
        }
        if Instant::now() >= deadline {
            return Err(invalid("no matching GPT disk and EFI partition"));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}
fn durable_record(dir: &Path, name: &str, value: &Value) -> io::Result<()> {
    let temp = dir.join(format!("{name}.tmp"));
    let bytes = serde_json::to_vec(value)?;
    let mut out = File::create(&temp)?;
    out.write_all(&bytes)?;
    out.sync_all()?;
    fs::rename(temp, dir.join(name))?;
    File::open(dir)?.sync_all()
}
fn execute(ram:&IndependentRam,disk: &Path, efi:&LoopDevice, esp: &Path, job: &Value, bytes: &[u8], plan: &str) -> io::Result<()> {
    let update = job["kind"] == "singleUpdate";
    let dir = esp.join(if update {"elysium-upgrade"} else {"elysium-maint"});
    if small_file(&dir.join("job.json"), 64 * 1024)? != bytes
        || small_file(&dir.join("armed"), 80)? != format!("{plan}\n").as_bytes()
    {
        return Err(invalid(
            "ESP job or armed identifier differs from the RAM copy",
        ));
    }
    let mut result = json!({"schemaVersion":1,"planId":plan,"systemBytes":job["systemBytes"],"applicationsBytes":job["applicationsBytes"]});
    let barrier = || remount_update_esp(ram, disk, efi);
    let executed = if update { crate::system_update_install::single::offline(ram,disk,efi,esp,job) } else { crate::maintenance_engine::run_with_barrier(disk, esp, job, &barrier) };
    match executed {
        Ok(()) => {
            result["state"] = json!("succeeded");
        }
        Err(err) => {
            result["reason"] = json!(err.to_string());
            if dir.join("started").try_exists()? || (!update && crate::maintenance_engine::recovery_metadata_present(&dir)?) {
                result["state"] = json!("recoveryRequired");
                durable_record(&dir, "diagnostic.json", &result)?;
                return Err(err);
            }
            result["state"] = json!("refused");
        }
    }
    durable_record(&dir, "result.json", &result)?;
    barrier()?;
    if small_file(&dir.join("result.json"), 64 * 1024)? != serde_json::to_vec(&result)? {
        return Err(invalid("final maintenance result did not persist on EFI storage"));
    }
    fs::remove_file(dir.join("armed"))?;
    barrier()?;
    if dir.join("armed").try_exists()? {
        return Err(invalid("maintenance boot flag is still armed after disarming"));
    }
    // Only the durable terminal result and the removal of the GRUB flag permit
    // reclaiming the journal and boot payload. A power loss before this point
    // leaves the complete recovery environment available.
    for name in ["started", "recovery.gz", "vmlinuz"] {
        match fs::remove_file(dir.join(name)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    File::open(dir)?.sync_all()
}
pub fn boot() -> io::Result<()> {
    let ram=assert_ram()?;
    let bytes = small_file(Path::new("/job.json"), 64 * 1024)?;
    let job: Value = serde_json::from_slice(&bytes)?;
    let plan = job["planId"]
        .as_str()
        .filter(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        })
        .ok_or_else(|| invalid("invalid maintenance plan identifier"))?;
    if job["schemaVersion"] != 1 {
        return Err(invalid("unsupported maintenance job"));
    }
    load_modules()?;
    let (disk, gpt) = find_disk(&job)?;
    let volume = LoopDevice::attach(
        &disk,
        gpt.efi_start * SECTOR,
        gpt.efi_sectors * SECTOR,
        false,
    )?;
    let esp = Path::new("/mnt/esp");
    fs::create_dir_all(esp)?;
    mount_esp(&volume)?;
    let result = execute(&ram,&disk,&volume,esp,&job,&bytes,plan);
    let unmount = unsafe { libc::umount(c"/mnt/esp".as_ptr()) };
    result?;
    if unmount < 0 { return Err(io::Error::last_os_error()); }
    Ok(())
}

fn mount_esp(volume: &LoopDevice) -> io::Result<()> {
    let path = CString::new(volume.path().as_os_str().as_encoded_bytes()).map_err(io::Error::other)?;
    if unsafe {
        libc::mount(
            path.as_ptr(),
            c"/mnt/esp".as_ptr(),
            c"vfat".as_ptr(),
            libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC,
            c"umask=077".as_ptr().cast(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn remount_update_esp(_ram: &IndependentRam, disk: &Path, volume: &LoopDevice) -> io::Result<()> {
    let directory = File::open("/mnt/esp")?;
    if unsafe { libc::syncfs(directory.as_raw_fd()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    drop(directory);
    if unsafe { libc::umount(c"/mnt/esp".as_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    File::open(volume.path())?.sync_all()?;
    File::open(disk)?.sync_all()?;
    mount_esp(volume)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::FromRawFd;

    #[test]
    fn boot_disk_uses_valid_backup_only_when_primary_is_invalid() {
        const PREFIX: &[u8] = include_bytes!("../../../Documentation/Development/Capacity/20261118-native-data/native-data-capacity-20261118-024252/factory-prefix.bin");
        const BACKUP: &[u8] = include_bytes!("../../../Documentation/Development/Capacity/20261118-native-data/native-data-capacity-20261118-024252/factory-backup.bin");
        let fd = unsafe { libc::memfd_create(c"test-gpt-boot".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0);
        let disk = unsafe { File::from_raw_fd(fd) };
        let sectors = u64_at(PREFIX, 512 + 32) + 1;
        disk.set_len(sectors * SECTOR).unwrap();
        disk.write_all_at(PREFIX, 0).unwrap();
        disk.write_all_at(BACKUP, sectors * SECTOR - BACKUP.len() as u64).unwrap();
        let expected = boot_gpt(&disk, sectors).unwrap().unwrap();
        assert_eq!(expected.efi_start, 2048);
        assert_eq!(expected.efi_sectors, 64 * 2048);
        // Simulate a torn write to the primary header.
        disk.write_all_at(b"!", SECTOR).unwrap();
        let recovered = boot_gpt(&disk, sectors).unwrap().unwrap();
        assert_eq!(expected.disk_guid, recovered.disk_guid);
        assert_eq!(expected.efi_guid, recovered.efi_guid);
        // A coherent primary from another installation has authority over the backup.
        let mut header = PREFIX[512..1024].to_vec();
        header[56] ^= 0x80;
        header[16..20].fill(0);
        let checksum = crc(&header[..92]).to_le_bytes();
        header[16..20].copy_from_slice(&checksum);
        disk.write_all_at(&header, SECTOR).unwrap();
        assert_ne!(boot_gpt(&disk, sectors).unwrap().unwrap().disk_guid, expected.disk_guid);
        // Without either complete copy there is no disk on which to run the job.
        disk.write_all_at(b"!", SECTOR).unwrap();
        disk.write_all_at(b"!", (sectors - 1) * SECTOR).unwrap();
        assert!(boot_gpt(&disk, sectors).unwrap().is_none());
    }
}
