//! Single-root installation stages a configured filesystem on Data. The only
//! writer of the installed root runs from the independently booted RAM image.
use super::*;
use crate::maintenance_boot::LoopDevice;
use serde_json::{Value, json};

#[path = "system_update_capacity.rs"]
mod capacity;
pub(super) use capacity::ensure_carry_room;

const CANDIDATE: &str = "single-root.ext4";
const UPLOAD: &str = "candidate.elyupd";
const CLI_SOURCE: &str = "single-source.elyupd";
const PROOF: &str = "single-proof.json";

fn directory() -> PathBuf {
    Path::new(data::DATA_ROOT).join("system-update")
}
fn paths(layout: &Layout) -> io::Result<BTreeMap<&'static str, PathBuf>> {
    if layout.layout != SINGLE_LAYOUT {
        return Err(refused("single system layout required"));
    }
    let mounts = mounted_devices(&fs::read_to_string("/proc/self/mountinfo")?)?;
    Ok(partition_paths(layout, "system", &mounts)?.0)
}
fn writable_file(path: &Path) -> io::Result<File> {
    check_parents(path)?;
    if path.try_exists()? {
        fs::remove_file(path)?;
    }
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}
fn private_file(path: &Path) -> io::Result<File> {
    checked_file(path, false)
}
fn checked_file(path: &Path, write: bool) -> io::Result<File> {
    check_parents(path)?;
    let f = OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let stat = f.metadata()?;
    if !stat.is_file() || stat.uid() != 0 || stat.nlink() != 1 || stat.mode() & 0o7777 != 0o600 {
        return Err(refused("private update payload required"));
    }
    Ok(f)
}
fn file_digest(mut file: File, size: u64) -> io::Result<String> {
    file.seek(SeekFrom::Start(0))?;
    let mut sha = Sha256::new();
    if io::copy(&mut file.take(size), &mut sha)? != size {
        return Err(refused("incomplete update payload"));
    }
    Ok(format!("{:x}", sha.finalize()))
}
fn unarmed(efi: &Path) -> io::Result<()> {
    if efi.join("elysium-upgrade/armed").try_exists()?
        || efi.join("elysium-maint/armed").try_exists()?
    {
        return Err(refused("another offline boot is scheduled"));
    }
    Ok(())
}
fn reclaim_boot_payload(efi: &Path) -> io::Result<()> {
    let dir = efi.join("elysium-upgrade");
    if !dir.try_exists()? {
        return Ok(());
    }
    let started = dir.join("started");
    if started.try_exists()? {
        let previous: Value = json_file(&dir.join("job.json"))?;
        let result: Value = json_file(&dir.join("result.json"))?;
        let id = previous["planId"].as_str().unwrap_or_default();
        if id.is_empty()
            || result["state"] != "succeeded"
            || result["planId"] != id
            || fs::read(&started)? != id.as_bytes()
        {
            return Err(refused("previous single system update is incomplete"));
        }
        fs::remove_file(started)?;
    }
    for name in ["recovery.gz", "vmlinuz", "start-token"] {
        match fs::remove_file(dir.join(name)) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    File::open(dir)?.sync_all()
}
pub(super) fn prepare_device(
    layout: &Layout,
    source: &Path,
    manifest: &str,
    payload: u64,
) -> io::Result<(Devices, Option<LoopDevice>)> {
    if !bundle::valid_single_payload(payload) || payload > layout.system_capacity()? {
        return Err(refused("signed system payload exceeds the installed partition"));
    }
    data::open_root()?;
    let parts = paths(layout)?;
    let efi = Mount::new(&parts["efi"], "vfat", "update-check")?;
    unarmed(&efi.path)?;
    reclaim_boot_payload(&efi.path)?;
    efi.close()?;
    let dir = directory();
    let source_name = if source == dir.join(UPLOAD) {
        UPLOAD
    } else {
        let mut source = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(source)?;
        let mut target = writable_file(&dir.join(CLI_SOURCE))?;
        if !source.metadata()?.is_file() || source.metadata()?.len() > bundle::MAX_IMAGE_BYTES {
            return Err(refused("invalid local update source"));
        }
        io::copy(&mut source, &mut target)?;
        target.sync_all()?;
        CLI_SOURCE
    };
    let file = writable_file(&dir.join(CANDIDATE))?;
    // Reserve all candidate blocks before preparing the private file.
    capacity::allocate(&file, payload)?;
    if !Path::new("/sys/class/misc/loop-control").exists()
        && !std::process::Command::new("/sbin/modprobe")
            .arg("loop")
            .status()?
            .success()
    {
        return Err(refused("kernel loop support unavailable"));
    }
    let staging = LoopDevice::attach(&dir.join(CANDIDATE), 0, payload, false)?;
    replace_file(
        &dir.join(PROOF),
        &serde_json::to_vec(&json!({"source":source_name,"manifest":manifest}))?,
        0o600,
    )?;
    Ok((
        Devices {
            inactive: file,
            inactive_path: staging.path().to_owned(),
            efi_path: parts["efi"].clone(),
            active_path: parts["system"].clone(),
        },
        Some(staging),
    ))
}
pub(super) fn record_candidate(
    receipt: &PreparedUpdate, applications: Value, bytes: u64,
) -> io::Result<()> {
    let dir = directory();
    let mut proof: Value = json_file(&dir.join(PROOF))?;
    if proof["manifest"] != receipt.manifest_sha256 {
        return Err(refused("single root preparation changed"));
    }
    proof["applications"] = applications;
    let image = private_file(&dir.join(CANDIDATE))?;
    if image.metadata()?.len() != bytes {
        return Err(refused("configured filesystem length changed"));
    }
    proof["candidateBytes"] = json!(bytes);
    proof["candidateSha256"] = json!(file_digest(image, bytes)?);
    replace_file(&dir.join(PROOF), &serde_json::to_vec(&proof)?, 0o600)
}
fn source_name(proof: &Value) -> io::Result<&str> {
    match proof["source"].as_str() {
        Some(UPLOAD) => Ok(UPLOAD),
        Some(CLI_SOURCE) => Ok(CLI_SOURCE),
        _ => Err(refused("unexpected update source")),
    }
}
pub(super) fn schedule(
    lock: &Lock,
    record: &mut PreparedUpdate,
    policy: &InstalledPolicy,
) -> io::Result<()> {
    data::open_root()?;
    let dir = directory();
    let proof: Value = json_file(&dir.join(PROOF))?;
    if proof["manifest"] != record.manifest_sha256
        || proof["applications"] != app_install::store::proof(
            Path::new("/"), Path::new(data::DATA_ROOT), policy.release_counter)?
    {
        return Err(refused("prepared filesystem differs from its receipt"));
    }
    let key = trusted_file(&Path::new(STATE).join("public-key.bin"), 32)?;
    let public_key: [u8; 32] = key
        .try_into()
        .map_err(|_| refused("invalid signing key length"))?;
    let (manifest, id) = bundle::inspect_header(
        private_file(&dir.join(source_name(&proof)?))?,
        &public_key,
        &UpdatePolicy {
            installed_counter: policy.release_counter,
            allow_development: true,
        },
    )
    .map_err(io::Error::other)?;
    if id != record.manifest_sha256 || manifest.layout != SINGLE_LAYOUT {
        return Err(refused("signed source no longer matches"));
    }
    let layout: Layout = json_file(Path::new("/etc/elysium/ab-layout.json"))?;
    let image = private_file(&dir.join(CANDIDATE))?;
    let bytes = capacity::checked_extent(
        &proof, manifest.rootfs.bytes, layout.system_capacity()?, image.metadata()?.len(),
    )?;
    if proof["candidateSha256"] != file_digest(image, bytes)? {
        return Err(refused("prepared filesystem digest differs"));
    }
    let update = json!({"proof":proof,"publicKey":public_key,"installedCounter":policy.release_counter,"receipt":record});
    storage_maintenance::arm_single_update(lock, &id, update)?;
    record.phase = "armed".into();
    record.boot_selection_changed = true;
    replace_file(
        &Path::new(STATE).join("prepared.json"),
        &serde_json::to_vec(record)?,
        0o600,
    )
}
pub(super) fn boot_state(layout: &Layout, record: &PreparedUpdate, cancel: bool) -> io::Result<()> {
    let efi = Mount::new(&paths(layout)?["efi"], "vfat", "update-flag")?;
    let dir = efi.path.join("elysium-upgrade");
    let flag = dir.join("armed");
    if flag.try_exists()? {
        if fs::read(&flag)? != format!("{}\n", record.manifest_sha256).as_bytes()
            || dir.join("started").try_exists()?
        {
            return Err(refused(
                "offline update already started or selection differs",
            ));
        }
        if cancel {
            fs::remove_file(flag)?;
            efi.sync()?;
            reclaim_boot_payload(&efi.path)?;
        }
    } else if !cancel {
        return Err(refused("selected update is not scheduled"));
    }
    efi.close()
}
pub(super) fn clear_candidate() -> io::Result<()> {
    data::open_root()?;
    for name in [CANDIDATE, PROOF, CLI_SOURCE] {
        match fs::remove_file(directory().join(name)) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    File::open(directory())?.sync_all()
}
pub(super) fn verify_kernel(layout: &Layout, record: &PreparedUpdate) -> io::Result<()> {
    let efi = Mount::new(&paths(layout)?["efi"], "vfat", "single-health")?;
    unarmed(&efi.path)?;
    boot::check_kernel(
        &efi.path.join("boot/vmlinuz"),
        record.kernel_bytes,
        &record.kernel_sha256,
    )?;
    efi.close()
}

pub(crate) fn offline(
    ram: &crate::maintenance_boot::IndependentRam,
    disk: &Path,
    efi: &LoopDevice,
    esp: &Path,
    job: &Value,
) -> io::Result<()> {
    let layout: Layout = serde_json::from_value(job["layout"].clone())?;
    if layout.layout != SINGLE_LAYOUT || job["activeSlot"] != "system" {
        return Err(refused("single-root upgrade layout required"));
    }
    layout.partition_names()?;
    crate::maintenance_engine::check_source_gpt(&File::open(disk)?, job)?;
    let update = &job["update"];
    let proof = &update["proof"];
    let receipt: PreparedUpdate = serde_json::from_value(update["receipt"].clone())?;
    let key: [u8; 32] = serde_json::from_value(update["publicKey"].clone())?;
    let part = &layout.partitions["system"];
    let system_bytes = layout.system_capacity()?;
    if system_bytes < ROOT_BYTES
        || job["planId"] != receipt.manifest_sha256
        || job["planId"] != proof["manifest"]
        || receipt.active_slot != "system"
        || receipt.candidate_slot != "system"
        || receipt.filesystem_uuid != part.partuuid
    {
        return Err(refused("single-root job identity differs"));
    }
    let data_bytes = job["originalDataBytes"]
        .as_u64()
        .ok_or_else(|| refused("missing Data size"))?;
    let data = LoopDevice::attach(
        disk,
        layout.partitions["data"].start_sector * 512,
        data_bytes,
        true,
    )?;
    let mounted = Mount::read_only(data.path(), "ext4", "single-source")?;
    let dir = mounted.path.join("system-update");
    let policy = UpdatePolicy {
        installed_counter: update["installedCounter"]
            .as_u64()
            .ok_or_else(|| refused("missing policy counter"))?,
        allow_development: true,
    };
    let mut bundle = bundle::verify(private_file(&dir.join(source_name(proof)?))?, &key, &policy)
        .map_err(io::Error::other)?;
    if bundle.manifest_sha256() != receipt.manifest_sha256
        || bundle.manifest().layout != SINGLE_LAYOUT
        || bundle.manifest().release_counter != receipt.release_counter
        || bundle.manifest().rootfs.sha256 != receipt.root_payload_sha256
        || bundle.manifest().kernel.bytes != receipt.kernel_bytes
        || bundle.manifest().kernel.sha256 != receipt.kernel_sha256
    {
        return Err(refused("signed offline source differs"));
    }
    let mut image = private_file(&dir.join(CANDIDATE))?;
    let bytes = capacity::checked_extent(
        proof, bundle.manifest().rootfs.bytes, system_bytes, image.metadata()?.len(),
    )?;
    if file_digest(image.try_clone()?, bytes)? != proof["candidateSha256"] {
        return Err(refused("configured filesystem digest differs"));
    }
    let mut source_sb = [0; 1024];
    image.seek(SeekFrom::Start(1024))?;
    image.read_exact(&mut source_sb)?;
    if data_growth::ext_geometry(&source_sb)?.0 != bytes {
        return Err(refused("configured filesystem size differs from its extent"));
    }
    let filesystem_bytes = crate::ext4_resize::filesystem_target(&source_sb, system_bytes)?;
    let temp = esp.join("boot/vmlinuz-upgrade.tmp");
    let mut out = writable_file(&temp)?;
    bundle
        .copy_payload(PayloadKind::Kernel, &mut out)
        .map_err(io::Error::other)?;
    drop(bundle);
    out.sync_all()?;
    drop(out);
    boot::check_kernel(&temp, receipt.kernel_bytes, &receipt.kernel_sha256)?;
    let journal = esp.join("elysium-upgrade/started");
    let id = receipt.manifest_sha256.as_bytes();
    if journal.try_exists()? {
        if fs::read(&journal)? != id {
            return Err(refused("another single system update is in progress"));
        }
    } else {
        let device = LoopDevice::attach(disk, part.start_sector * 512, system_bytes, true)?;
        let original = Mount::read_only(device.path(), "ext4", "single-previous")?;
        let state = original.path.join("etc/elysium/update");
        let installed: InstalledPolicy = json_file(&state.join("policy.json"))?;
        let expected = receipt
            .configuration_restore
            .as_ref()
            .map(|restore| &restore.source_configuration_sha256)
            .unwrap_or(&receipt.configuration_sha256);
        if installed.release_counter != policy.installed_counter
            || trusted_file(&state.join("public-key.bin"), 32)? != key
            || proof["applications"] != app_install::store::proof(
                &original.path, &mounted.path, policy.installed_counter)?
            || configuration_hashes(&capture_configuration_at(&original.path)?) != *expected
        {
            return Err(refused(
                "installed policy or configuration changed after scheduling",
            ));
        }
        original.close()?;
        drop(device);
        // The token's contents were persisted on the normal boot. Commit only
        // its name here, then re-open the FAT volume before writing the root.
        let token = esp.join("elysium-upgrade/start-token");
        if fs::read(&token)? != id {
            return Err(refused("offline update start token differs"));
        }
        fs::rename(token, &journal)?;
        crate::maintenance_boot::remount_update_esp(ram, disk, efi)?;
        if fs::read(&journal)? != id {
            return Err(refused("offline update journal did not persist"));
        }
    }
    let root = LoopDevice::attach(disk, part.start_sector * 512, system_bytes, false)?;
    let mut installed = open_device(root.path(), true)?;
    eprintln!("Elysium single system update: signed image verified, writing offline system filesystem");
    image.seek(SeekFrom::Start(0))?;
    const FIRST_WRITE: u64 = 128 * 1024 * 1024;
    if io::copy(&mut Read::by_ref(&mut image).take(FIRST_WRITE), &mut installed)? != FIRST_WRITE {
        return Err(refused("incomplete root write"));
    }
    installed.sync_all()?;
    eprintln!("Elysium single system update: first 128 MiB committed");
    let tail = bytes - FIRST_WRITE;
    if io::copy(&mut image.take(tail), &mut installed)? != tail {
        return Err(refused("incomplete root write"));
    }
    installed.sync_all()?;
    if file_digest(installed, bytes)? != proof["candidateSha256"] {
        return Err(refused("installed root digest differs"));
    }
    if system_bytes > bytes {
        let fsck = std::process::Command::new("/usr/sbin/e2fsck")
            .arg("-pf")
            .arg(root.path())
            .status()?;
        if !matches!(fsck.code(), Some(0 | 1))
            || !std::process::Command::new("/usr/sbin/resize2fs")
                .arg(root.path())
                .status()?
                .success()
        {
            return Err(refused("installed filesystem expansion failed"));
        }
    }
    let mut checked = open_device(root.path(), false)?;
    let mut sb = [0; 1024];
    checked.seek(SeekFrom::Start(1024))?;
    checked.read_exact(&mut sb)?;
    let mut uuid = uuid_bytes(&receipt.filesystem_uuid)?;
    uuid[..4].reverse();
    uuid[4..6].reverse();
    uuid[6..8].reverse();
    if sb[104..120] != uuid || data_growth::ext_geometry(&sb)?.0 != filesystem_bytes {
        return Err(refused("updated filesystem capacity or UUID differs"));
    }
    drop(checked);
    fs::rename(&temp, esp.join("boot/vmlinuz"))?;
    File::open(esp.join("boot"))?.sync_all()?;
    boot::check_kernel(
        &esp.join("boot/vmlinuz"),
        receipt.kernel_bytes,
        &receipt.kernel_sha256,
    )?;
    eprintln!("Elysium single system update: installed filesystem and kernel verified");
    mounted.close()
}
