//! Arm an independent, disk-bound RAM boot only after validating the live layout.
use super::*;
use crate::storage_repartition::{CanonicalLayout, PartitionExtent};
use serde_json::{Value, json};
use std::{os::unix::fs::DirBuilderExt, process::Command};
#[path = "maintenance_archive.rs"]
mod archive;

pub(super) const ARMED_LOCK: &str = "/tmp/elysium-storage-maintenance-armed";
const HELPER: &str = "/usr/share/elysium/storage/maintenance-files";
const GRUB_HOOK: &str = r#"if [ -f /elysium-maint/armed ]; then
  linux /elysium-maint/vmlinuz rdinit=/init elysium.maintenance=1 console=tty1 console=ttyS0,115200n8
  initrd /elysium-maint/recovery.gz
  boot
  echo 'Elysium storage recovery could not boot. Restart to retry.'
  halt
fi
"#;
struct Geometry {
    layout: Layout,
    live: CanonicalLayout,
    disk_sysfs: PathBuf,
    slot: String,
    efi: PathBuf,
    token: String,
    used: [u64; 3],
    largest_root_free: u64,
}
fn mounted_usage(size: u64, block: u64, stat: &libc::statvfs) -> io::Result<(u64, u64)> {
    if stat.f_frsize != block
        || stat.f_blocks == 0
        || stat.f_blocks > size / block
        || stat.f_bfree > stat.f_blocks
        || stat.f_bavail > stat.f_bfree
    {
        return Err(refused("mounted ext4 counters differ from its geometry"));
    }
    // ext4 excludes filesystem overhead from f_blocks. Include it in the bytes
    // a recovery copy will need, but exclude reserved space from scratch space.
    Ok((size - stat.f_bfree * block, stat.f_bavail * block))
}

fn usage(device: &Path, partition_bytes: u64, mount: Option<&Path>) -> io::Result<(u64, u64)> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(device)?;
    file.seek(SeekFrom::Start(1024))?;
    let mut sb = [0u8; 1024];
    file.read_exact(&mut sb)?;
    let (size, block) = data_growth::ext_geometry(&sb)?;
    if size > partition_bytes {
        return Err(refused("ext4 exceeds its partition"));
    }
    if let Some(path) = mount {
        let root = crate::package_candidate_resources::open_directory(path)?;
        let dev = file.metadata()?;
        if !dev.file_type().is_block_device() || root.metadata()?.dev() != dev.rdev() {
            return Err(refused(
                "mounted filesystem differs from the expected partition",
            ));
        }
        let mut stat = std::mem::MaybeUninit::uninit();
        if unsafe { libc::fstatvfs(root.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        return mounted_usage(size, block, &unsafe { stat.assume_init() });
    }
    let word = |i| u32::from_le_bytes(sb[i..i + 4].try_into().unwrap());
    let high = if word(96) & 0x80 != 0 {
        u64::from(word(344)) << 32
    } else {
        0
    };
    let free = (u64::from(word(12)) | high)
        .checked_mul(block)
        .filter(|n| *n <= size)
        .ok_or_else(|| refused("invalid ext4 free block count"))?;
    Ok((size - free, free))
}
impl Geometry {
    fn minimum_system_bytes(&self) -> u64 {
        let roots = if self.live.root_b.is_some() { 2 } else { 1 };
        crate::storage_repartition::MIN_SYSTEM_BYTES.max(roots * self.used[0].max(self.used[1]).next_multiple_of(1024 * 1024))
    }

    fn job(&self, id: &str, sys: u64, app: u64) -> io::Result<Value> {
        Ok(json!({"schemaVersion":1,"planId":id,"diskGuid":self.layout.disk_guid,"diskSectors":self.live.disk_sectors,
            "layout":self.layout,"systemBytes":sys,"applicationsBytes":app,"originalDataBytes":self.live.data.bytes()?,"activeSlot":self.slot}))
    }
    fn proposal_id(&self, dir: &Path) -> io::Result<String> {
        let mut hash = Sha256::new();
        hash.update(self.token.as_bytes());
        let previous = dir.join("result.json");
        if previous.try_exists()? {
            hash.update(fs::read(previous)?);
        }
        Ok(format!("{:x}", hash.finalize()))
    }
    fn read() -> io::Result<Self> {
        let layout: Layout = json_file(Path::new("/etc/elysium/ab-layout.json"))?;
        let slot = slot_from_cmdline(&fs::read_to_string("/proc/cmdline")?, &layout)?;
        let mounts = mounted_devices(&fs::read_to_string("/proc/self/mountinfo")?)?;
        let (sys, _) = running_system_disk(&mounts)?;
        let (parts, _) = partition_paths(&layout, &slot, &mounts)?;
        let number = |path: &Path| -> io::Result<u64> {
            fs::read_to_string(path)?
                .trim()
                .parse()
                .map_err(io::Error::other)
        };
        let extent = |name: &str| -> io::Result<PartitionExtent> {
            let path = sys.join(
                parts[name]
                    .file_name()
                    .ok_or_else(|| refused("missing partition"))?,
            );
            Ok(PartitionExtent {
                start_sector: number(&path.join("start"))?,
                sectors: number(&path.join("size"))?,
            })
        };
        let single = layout.layout == SINGLE_LAYOUT;
        let first = if single { "system" } else { "A" };
        let live = CanonicalLayout {
            disk_sectors: number(&sys.join("size"))?,
            efi: extent("efi")?,
            root_a: extent(first)?,
            root_b: if single { None } else { Some(extent("B")?) },
            data: extent("data")?,
        };
        crate::storage_repartition::validate_layout(live)?;
        if !layout.data_growth
            || live.root_b.is_some_and(|b| live.root_a.sectors != b.sectors || !valid_root_slot_capacity(b.sectors))
            || live.root_a.bytes()? > MAX_ROOT_SLOT_BYTES * 2
        {
            return Err(refused("unsupported maintenance layout"));
        }
        let policy: InstalledPolicy = json_file(&Path::new(STATE).join("policy.json"))?;
        let binding = json!([
            layout,
            slot,
            policy.release_counter,
            live.disk_sectors,
            live.data.sectors
        ]);
        let token = format!("{:x}", Sha256::digest(serde_json::to_vec(&binding)?));
        let root = Path::new("/");
        let a = usage(
            &parts[first],
            live.root_a.bytes()?,
            (slot == first).then_some(root),
        )?;
        let b = match live.root_b {
            Some(part) => usage(&parts["B"], part.bytes()?, (slot == "B").then_some(root))?,
            None => (0, 0),
        };
        let data = usage(
            &parts["data"],
            live.data.bytes()?,
            Some(Path::new(data::DATA_ROOT)),
        )?;
        Ok(Self {
            layout,
            live,
            disk_sysfs: sys,
            slot,
            efi: parts["efi"].clone(),
            token,
            used: [a.0, b.0, data.0],
            largest_root_free: a.1.max(b.1),
        })
    }
    fn snapshot(&self, esp: &Path) -> io::Result<Value> {
        let dir = esp.join("elysium-maint");
        let armed = dir.join("armed").try_exists()?;
        let last = if armed {
            let job: Value = json_file(&dir.join("job.json"))?;
            json!({"state":"armed","operation":job["operation"],"planId":job["planId"],"systemBytes":job["systemBytes"],"applicationsBytes":job["applicationsBytes"]})
        } else if dir.join("result.json").try_exists()? {
            json_file(&dir.join("result.json"))?
        } else {
            Value::Null
        };
        let plan_id = if armed {
            last["planId"]
                .as_str()
                .ok_or_else(|| refused("invalid armed plan"))?
                .to_owned()
        } else {
            self.proposal_id(&dir)?
        };
        let regions = crate::storage_repartition::current_regions(self.live)?;
        let check = self.job(&plan_id,regions.system_bytes,regions.applications_bytes)
            .and_then(|job| check_disk(&self.disk_sysfs,&job));
        let can_convert = !armed && self.live.root_b.is_some() && (check.is_ok() || {
            let mut migration = self.job(&plan_id,regions.system_bytes,regions.applications_bytes)?;
            migration["operation"] = json!("convertToSingle");
            check_disk(&self.disk_sysfs,&migration).is_ok()
        });
        Ok(
            json!({"schemaVersion":1,"canMigrateToSingle":can_convert,"planId":plan_id,"diskGuid":self.layout.disk_guid,
            "gptCheck":crate::maintenance_engine::gpt_check_result(check),
            "layoutMode":if self.live.root_b.is_some() {"ab"} else {"single"},
            "systemBytes":regions.system_bytes,"applicationsBytes":regions.applications_bytes,
            "maximumCombinedBytes":((self.live.disk_sectors-33)/2048*2048-self.live.root_a.start_sector)*512,
            "minimumSystemBytes":self.minimum_system_bytes(),
            "maximumSystemBytes":MAX_ROOT_SLOT_BYTES*2,
            "minimumApplicationsBytes":crate::storage_repartition::MIN_APPLICATION_BYTES.max(self.used[2].next_multiple_of(1024*1024)),
            "rootUsedBytes":self.used[0]+self.used[1],"dataUsedBytes":self.used[2],
            "largestRootFreeBytes":self.largest_root_free,"task":last}),
        )
    }
}

fn check_disk(sys: &Path, job: &Value) -> io::Result<()> {
    let disk_name = sys.file_name().ok_or_else(|| refused("missing disk name"))?;
    let disk = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(Path::new("/dev").join(disk_name))?;
    let bytes=job["diskSectors"].as_u64().and_then(|n|n.checked_mul(512));
    if device_key(&disk)? != fs::read_to_string(sys.join("dev"))?.trim()
        || Some(data_partition_expand::device_bytes(&disk)?) != bytes {
        return Err(refused("running disk identity or capacity changed"));
    }
    crate::maintenance_engine::check_source_gpt(&disk,job)
}

// A damaged partition table can prevent the ordinary capacity snapshot from
// opening its partitions. Diagnose it using only the installed layout and
// kernel metadata for the parent of the mounted root. No partition is mounted.
pub fn diagnose_gpt() -> Value {
    let check = (|| -> io::Result<()> {
        let layout: Layout = json_file(Path::new("/etc/elysium/ab-layout.json"))?;
        let slot=slot_from_cmdline(&fs::read_to_string("/proc/cmdline")?,&layout)?;
        let mounts=mounted_devices(&fs::read_to_string("/proc/self/mountinfo")?)?;
        let (sys,_) = running_system_disk(&mounts)?;
        let number = |p: &Path| -> io::Result<u64> {fs::read_to_string(p)?.trim().parse().map_err(io::Error::other)};
        if number(&sys.join("queue/logical_block_size"))? != 512 {
            return Err(refused("unsupported logical sector size"));
        }
        let bytes=|n:u64| n.checked_mul(512).ok_or_else(||refused("extent overflow"));
        let roles = layout.partition_names()?;
        let mut live_data=None;
        for entry in fs::read_dir(&sys)? {
            let child=entry?.path();
            if child.join("partition").is_file() && number(&child.join("partition"))?==roles.len() as u64 {
                live_data=Some(number(&child.join("size"))?);
                break;
            }
        }
        let part=|name:&str|layout.partitions.get(name).ok_or_else(||refused("missing partition"));
        let app=bytes(live_data.unwrap_or(part("data")?.sectors))?;
        let system=bytes(roles[1..roles.len()-1].iter().try_fold(0u64,|sum,role|sum.checked_add(part(role)?.sectors).ok_or_else(||refused("extent overflow")))?)?;
        let job=json!({"schemaVersion":1,"planId":"inspection","diskGuid":layout.disk_guid,
            "diskSectors":number(&sys.join("size"))?,"layout":layout,
            "systemBytes":system,"applicationsBytes":app,"originalDataBytes":app,"activeSlot":slot});
        check_disk(&sys,&job)
    })();
    crate::maintenance_engine::gpt_check_result(check)
}

pub fn inspect() -> io::Result<Value> {
    let _lock = Lock::for_maintenance()?;
    let geo = Geometry::read()?;
    let esp = Mount::with_options(&geo.efi, "vfat", "layout-inspect", true)?;
    geo.snapshot(&esp.path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_usage_includes_ext4_overhead_and_excludes_unavailable_scratch() {
        let block = 4096;
        let size = 1024 * block;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        stat.f_frsize = block;
        stat.f_blocks = 960;
        stat.f_bfree = 240;
        stat.f_bavail = 192;
        assert_eq!(
            mounted_usage(size, block, &stat).unwrap(),
            (784 * block, 192 * block)
        );

        stat.f_bfree -= 32;
        stat.f_bavail -= 32;
        assert_eq!(
            mounted_usage(size, block, &stat).unwrap(),
            (816 * block, 160 * block)
        );

        stat.f_blocks = 1025;
        assert!(mounted_usage(size, block, &stat).is_err());
    }
}

pub(super) fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("preparing");
    let mut file = File::create(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(tmp, path)?;
    File::open(path.parent().unwrap())?.sync_all()
}

fn install_hook(esp: &Path, geo: &Geometry, hook:&str) -> io::Result<()> {
    let path = esp.join("boot/grub/grub.cfg");
    let text = fs::read_to_string(&path)?;
    if text.contains(hook) {
        return Ok(());
    }
    let anchor = "search --label kernel --set=root\n";
    if text.matches(anchor).count() != 1
        || !geo.layout.partition_names()?.iter().filter(|role| !matches!(**role, "efi"|"data")).all(|slot| {
            text.contains(&format!(
                "root=PARTUUID={}",
                geo.layout.partitions[*slot].partuuid
            ))
        })
    {
        return Err(refused("unrecognized Elysium GRUB configuration"));
    }
    let backup = esp.join(if hook == GRUB_HOOK {"elysium-maint/grub-original.cfg"} else {"elysium-upgrade/grub-original.cfg"});
    if !backup.exists() {
        write_atomic(&backup, text.as_bytes())?;
    }
    // The factory and migration templates may localize the boot failure message.
    let command=hook.split("  echo ").next().unwrap_or(hook);
    if text.contains(command) {return Ok(());}
    let next = text.replacen(anchor, &format!("{anchor}{hook}"), 1);
    write_atomic(&path, next.as_bytes())?;
    if fs::read(path)? != next.as_bytes() {
        return Err(refused("GRUB hook readback differs"));
    }
    Ok(())
}

// Leave the verified legacy GRUB file in place through the GPT switch. The
// new boot path is selected by one marker only after the root and both GPT
// copies have been read back. The new menu also honors the recovery marker.
fn install_conversion_hook(esp: &Path) -> io::Result<()> {
    const SWITCH: &str = "if [ -f /elysium-single/active ]; then\n  configfile /elysium-single/grub.cfg\n  halt\nfi\n";
    let path = esp.join("boot/grub/grub.cfg");
    let old = fs::read_to_string(&path)?;
    if old.contains(SWITCH) { return Ok(()); }
    if !old.contains(GRUB_HOOK) || esp.join("elysium-single/active").try_exists()? {
        return Err(refused("unrecognized legacy maintenance boot selection"));
    }
    let next = old.replacen(GRUB_HOOK,&format!("{GRUB_HOOK}{SWITCH}"),1);
    write_atomic(&path,next.as_bytes())?;
    if fs::read(&path)? != next.as_bytes() {return Err(refused("migration boot hook readback failed"));}
    Ok(())
}

fn prepare_files(dir: &Path, esp: &Path, job: &Value, slot: &str) -> io::Result<()> {
    let stage = PathBuf::from(format!("/tmp/elysium-maint-build-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&stage)?;
    let result = (|| {
        if !Command::new(HELPER).arg(&stage).status()?.success() {
            return Err(refused("maintenance tool collection failed"));
        }
        // During the one-time r1281 migration the running, pinned installer
        // lives in RAM. The installed helper still collects the old binary.
        if job["kind"] == "singleUpdate" {
            let worker = stage.join("usr/sbin/elysiumd");
            let mine = fs::metadata("/proc/self/exe")?;
            if mine.len() == 0 || mine.len() > 48 * 1024 * 1024 {
                return Err(refused("unexpected offline installer size"));
            }
            let bytes = fs::read("/proc/self/exe")?;
            if fs::read(&worker)? != bytes {
                fs::remove_file(&worker)?;
                let mut fresh = OpenOptions::new().write(true).create_new(true)
                    .custom_flags(libc::O_NOFOLLOW).mode(0o755).open(&worker)?;
                fresh.write_all(&bytes)?;
                fresh.sync_all()?;
            }
        }
        let encoded = serde_json::to_vec(job)?;
        fs::write(stage.join("job.json"), &encoded)?;
        let temp = dir.join("recovery.incoming");
        archive::write(&stage, File::create(&temp)?)?;
        let mut decoder = flate2::read::GzDecoder::new(File::open(&temp)?);
        io::copy(&mut decoder, &mut io::sink())?;
        fs::rename(temp, dir.join("recovery.gz"))?;
        let kernel_path = if slot == "system" { "boot/vmlinuz".to_owned() } else { format!("boot/vmlinuz-{slot}") };
        let kernel = fs::read(esp.join(kernel_path))?;
        if kernel.len() < 512 * 1024 || kernel.len() > 32 * 1024 * 1024 {
            return Err(refused("unexpected installed kernel size"));
        }
        write_atomic(&dir.join("vmlinuz"), &kernel)?;
        if kernel != fs::read(dir.join("vmlinuz"))? {
            return Err(refused("recovery kernel readback differs"));
        }
        write_atomic(&dir.join("job.json"), &encoded)
    })();
    let cleanup = fs::remove_dir_all(stage);
    result.and(cleanup)
}

pub(super) fn arm_single_update(lock:&Lock, id:&str, update:Value) -> io::Result<()> {
    let geo = Geometry::read()?;
    if geo.slot != "system" {return Err(refused("single root required"));}
    let esp = Mount::new(&geo.efi,"vfat","update-boot")?;
    let dir = esp.path.join("elysium-upgrade");
    fs::create_dir_all(&dir)?;
    if esp.path.join("elysium-maint/armed").try_exists()? || dir.join("armed").try_exists()? || dir.join("started").try_exists()? {
        return Err(refused("an offline job is already armed"));
    }
    let mut job = geo.job(id,geo.live.root_a.bytes()?,geo.live.data.bytes()?)?;
    check_disk(&geo.disk_sysfs,&job)?;
    job["kind"] = json!("singleUpdate");
    job["update"] = update;
    prepare_files(&dir,&esp.path,&job,"system")?;
    write_atomic(&dir.join("start-token"),id.as_bytes())?;
    install_hook(&esp.path,&geo,&GRUB_HOOK.replace("/elysium-maint/","/elysium-upgrade/"))?;
    lock.validate()?;
    write_atomic(&dir.join("armed"),format!("{id}\n").as_bytes())?;
    esp.close()
}

pub enum Change {
    Resize(u64, u64),
    ConvertToSingle,
    Cancel,
}

// Older maintenance workers kept their transaction files after disarming.
// Retain the terminal result for the UI and for the next proposal ID.
use crate::maintenance_engine::RECOVERY_RECORDS;

fn retire_finished_job(dir: &Path) -> io::Result<()> {
    let mut records = Vec::new();
    for name in RECOVERY_RECORDS.into_iter().chain(["diagnostic.json"]) {
        let path = dir.join(name);
        if path.try_exists()? {
            records.push(path);
        }
    }
    if records.is_empty() {
        return Ok(());
    }
    let previous: Value = json_file(&dir.join("job.json"))?;
    let result: Value = json_file(&dir.join("result.json"))?;
    let id = previous["planId"].as_str();
    let terminal = matches!(result["state"].as_str(), Some("succeeded" | "refused" | "cancelled"));
    if id.is_none() || id != result["planId"].as_str() || !terminal || dir.join("armed").try_exists()? {
        return Err(io::Error::new(io::ErrorKind::WouldBlock, "previous recovery incomplete"));
    }
    let marker = dir.join("started");
    if marker.try_exists()? {
        let hash = format!("{:x}", Sha256::digest(serde_json::to_vec(&previous)?));
        if result["state"] != "succeeded" || fs::read(marker)? != hash.as_bytes() {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "previous recovery incomplete"));
        }
    }
    for path in records {
        fs::remove_file(path)?;
    }
    File::open(dir)?.sync_all()
}

#[cfg(test)]
#[test]
#[ignore = "requires a root-owned private directory on Linux"]
fn retires_only_a_finished_disarmed_partition_job() {
    let dir = PathBuf::from(format!("/run/elysium-prior-job-test-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let job = json!({"planId":"previous"});
    let bytes = serde_json::to_vec(&job).unwrap();
    let marker = format!("{:x}", Sha256::digest(&bytes));
    fs::write(dir.join("job.json"), &bytes).unwrap();
    fs::write(dir.join("txn-1"), b"old journal").unwrap();
    fs::write(dir.join("started"), b"").unwrap();
    fs::write(dir.join("result.json"), br#"{"state":"succeeded","planId":"different"}"#).unwrap();
    assert!(retire_finished_job(&dir).is_err());
    let result = br#"{"state":"succeeded","planId":"previous"}"#;
    fs::write(dir.join("result.json"), result).unwrap();
    assert!(retire_finished_job(&dir).is_err());
    fs::write(dir.join("started"), marker).unwrap();
    fs::write(dir.join("armed"), b"previous\n").unwrap();
    assert!(retire_finished_job(&dir).is_err());
    assert_eq!(fs::read(dir.join("txn-1")).unwrap(), b"old journal");
    fs::remove_file(dir.join("armed")).unwrap();
    retire_finished_job(&dir).unwrap();
    retire_finished_job(&dir).unwrap();
    assert!(!dir.join("txn-1").exists() && !dir.join("started").exists());
    assert_eq!(fs::read(dir.join("result.json")).unwrap(), result);
    fs::remove_file(dir.join("result.json")).unwrap();
    fs::remove_file(dir.join("job.json")).unwrap();
    fs::remove_dir(dir).unwrap();
}

pub fn change(id: &str, action: Change) -> io::Result<Value> {
    let lock = Lock::for_maintenance()?;
    let geo = Geometry::read()?;
    let esp = Mount::new(&geo.efi, "vfat", "layout")?;
    let dir = esp.path.join("elysium-maint");
    let armed = dir.join("armed");
    let current = crate::storage_repartition::current_regions(geo.live)?;
    let converting = matches!(action, Change::ConvertToSingle);
    let target = match action {
        Change::Resize(sys, app) => Some((sys, app)),
        Change::ConvertToSingle if geo.live.root_b.is_some() => Some((current.system_bytes, current.applications_bytes)),
        Change::ConvertToSingle => return Err(io::Error::new(io::ErrorKind::InvalidInput,"system already migrated")),
        Change::Cancel => None,
    };
    if let Some((sys, app)) = target {
        if id != geo.proposal_id(&dir)? {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "layout changed"));
        }
        if armed.try_exists()? {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "layout already armed",
            ));
        }
        let roots_change = sys != current.system_bytes;
        if sys > MAX_ROOT_SLOT_BYTES * 2
            || sys < geo.minimum_system_bytes()
            || app < geo.used[2]
            || (!converting && !roots_change && app >= current.applications_bytes)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "target lies outside the offline sizing bounds",
            ));
        }
        let plan = crate::storage_repartition::plan(geo.live, sys, app)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let shared_tail_sectors = (geo.live.disk_sectors - 33) / 2048 * 2048
            - geo
                .live
                .data
                .end_sector()?
                .max(plan.layout.data.end_sector()?);
        if roots_change && shared_tail_sectors < 32 * 2048 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "system moves require unallocated workspace at the end of the disk",
            ));
        }
        assert_network_quiescent()?;
        for name in ["prepared.json", "pending.json"] {
            let record = Path::new(STATE).join(name);
            if record.try_exists()? && json_file::<PreparedUpdate>(&record)?.phase != "confirmed" {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "system update still pending",
                ));
            }
        }
        // Validate active/trial selection on this already mounted ESP.
        if geo.live.root_b.is_some() && (boot::read_env(&esp, "active", "active_slot")? != geo.slot
            || !boot::read_env(&esp, "trial", "trial_slot")?.is_empty())
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "system trial has not finished",
            ));
        }
        let mut job = geo.job(id,sys,app)?;
        if converting {
            job["operation"] = json!("convertToSingle");
        }
        check_disk(&geo.disk_sysfs,&job)?;
        fs::create_dir_all(&dir)?;
        retire_finished_job(&dir)?;
        esp.sync()?;
        prepare_files(&dir, &esp.path, &job, &geo.slot)?;
        install_hook(&esp.path, &geo, GRUB_HOOK)?;
        if converting { install_conversion_hook(&esp.path)?; }
        lock.validate()?;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(ARMED_LOCK)?;
        if let Err(e) = write_atomic(&armed, format!("{id}\n").as_bytes()) {
            if !armed.try_exists()? {
                fs::remove_file(ARMED_LOCK)?;
            }
            return Err(e);
        }
    } else {
        if !armed.try_exists()? || fs::read_to_string(&armed)?.trim_end() != id {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "no matching armed plan",
            ));
        }
        for name in RECOVERY_RECORDS {
            if dir.join(name).try_exists()? {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "recovery already started"));
            }
        }
        write_atomic(
            &dir.join("result.json"),
            &serde_json::to_vec(&json!({"state":"cancelled","planId":id}))?,
        )?;
        fs::remove_file(armed)?;
        esp.sync()?;
        if Path::new(ARMED_LOCK).try_exists()? {
            fs::remove_file(ARMED_LOCK)?;
        }
        for name in ["recovery.gz", "vmlinuz"] {
            let path = dir.join(name);
            if path.try_exists()? {
                fs::remove_file(path)?;
            }
        }
    }
    esp.sync()?;
    geo.snapshot(&esp.path)
}
