//! One-time conversion of a confirmed A/B installation in RAM.
//! The destination starts at A and ends at the existing Data start. When B
//! is active it remains a disjoint, immutable copy until the new boot.
use super::*;
use serde_json::json;

#[derive(Deserialize, Serialize)]
struct Receipt {
    job: String,
    names: Vec<Vec<u8>>,
    source_hash: String,
    kernel_hash: String,
}

/// On a larger drive the authoritative compact GPT may have both original,
/// intact copies. When the physical end lies wholly beyond that image and
/// has no GPT signature, preserve the exact 33 sectors before publishing.
/// Other discrepancies still refuse conversion.
pub(super) fn inspect_source(raw: &File, source: &mut Geometry, sectors: u64) -> io::Result<bool> {
    match source.check_source(raw) {
        Ok(()) => Ok(false),
        Err(error) if gpt_inspection::is_unused_tail(&error)
            && source.factory_sectors().and_then(|end| end.checked_add(33)).is_some_and(|end|end <= sectors) => Ok(true),
        Err(error) => Err(error),
    }
}

fn target_job(job: &Value, source: &Geometry, index: usize) -> io::Result<Value> {
    if source.roles != ["A", "B", "data"]
        || source.old != source.new
        || source.old[0].bytes != source.old[1].bytes
    {
        return Err(refused("conversion requires the two existing adjacent system partitions"));
    }
    let parts = &source.layout["partitions"];
    let mut layout = source.layout.clone();
    layout["layout"] = json!("elysium-single-v1-development");
    layout["bootMetadata"] = json!("single-root-v1");
    let mut data = parts["data"].clone();
    data["sectors"] = json!(source.old[2].bytes / 512);
    layout["partitions"] = json!({
        "efi":parts["efi"],
        "system":{"partuuid":parts[source.roles[index]]["partuuid"],
            "startSector":source.old[0].offset/512,
            "sectors":(source.old[0].bytes+source.old[1].bytes)/512},
        "data":data
    });
    let mut next = job.clone();
    next["layout"] = layout;
    next["activeSlot"] = json!("system");
    Ok(next)
}

fn verified_copy(path: &Path, bytes: &[u8]) -> io::Result<()> {
    match fs::read(path) {
        Ok(existing) if existing == bytes => return Ok(()),
        Ok(_) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    persist(path, bytes)?;
    if fs::read(path)? != bytes {
        return Err(refused("migration file readback failed"));
    }
    Ok(())
}

fn set_root_layout(disk: &Path, old: &Geometry, new: &Geometry, id: &str) -> io::Result<()> {
    let mounted = Mounted::open(disk, new.old[0], false)?;
    let path = volumes::layout_file(&mounted.path)?;
    let layout: Value = serde_json::from_slice(&fs::read(&path)?)?;
    if layout != new.layout {
        if old.layout_for(layout.clone(), false)? != layout {
            return Err(refused("source filesystem layout no longer matches the disk"));
        }
        persist(&path, &serde_json::to_vec(&new.layout)?)?;
    }
    // A/B receipts refer to a partition that is being retired. Keep their
    // contents for diagnosis without presenting them as a single-root update.
    let update = mounted.path.join("etc/elysium/update");
    if !fs::symlink_metadata(&update)?.is_dir() {
        return Err(refused("missing trusted system update directory"));
    }
    for name in ["prepared", "pending"] {
        let source = update.join(format!("{name}.json"));
        if source.try_exists()? {
            let record: Value = serde_json::from_slice(&fs::read(&source)?)?;
            if record["phase"] != "confirmed" {
                return Err(refused("unconfirmed update on the active system"));
            }
            fs::rename(source, update.join(format!("legacy-{name}-{id}.json")))?;
        }
    }
    File::open(update)?.sync_all()?;
    mounted.finish()?;
    volumes::check_target(disk, new.old[0], "system", new)
}

pub(super) fn run(disk: &Path, esp: &Path, raw: &File, job: &Value, mut source: Geometry, barrier: &impl Fn() -> io::Result<()>) -> io::Result<()> {
    let index = match job["activeSlot"].as_str() {
        Some("A") => 0,
        Some("B") => 1,
        _ => return Err(refused("conversion requires a confirmed A or B system")),
    };
    let mut target = Geometry::parse(&target_job(job, &source, index)?)?;
    let dir = esp.join("elysium-maint");
    let id = digest(&serde_json::to_vec(job)?);
    let marker = dir.join("started");
    let receipt = dir.join("convert.json");
    let kernel = fs::read(esp.join(format!("boot/vmlinuz-{}",source.roles[index])))?;
    if !(512 * 1024..=32 * 1024 * 1024).contains(&kernel.len()) || fs::read(dir.join("vmlinuz"))? != kernel {
        return Err(refused("source kernel differs from the verified recovery boot"));
    }
    let source_region = source.old[index];
    let record: Receipt = if recovery_metadata_present(&dir)? {
        if marker.try_exists()? && fs::read(&marker)? != id.as_bytes() { return Err(refused("different conversion job is in progress")); }
        let (sum, payload): (String,String) = serde_json::from_slice(&fs::read(&receipt)?)?;
        if sum != digest(payload.as_bytes()) { return Err(refused("conversion receipt checksum differs")); }
        serde_json::from_str(&payload)?
    } else {
        let sectors = job["diskSectors"].as_u64().ok_or_else(||refused("missing disk capacity"))?;
        if inspect_source(raw, &mut source, sectors)? {
            let mut tail = vec![0u8; 33 * 512];
            raw.read_exact_at(&mut tail, (sectors - 33) * 512)?;
            verified_copy(&dir.join(format!("previous-tail-{id}.bin")), &tail)?;
        }
        for &i in &[index,2] {
            Filesystem::inspect(raw,source.old[i],&source.ids[i])?;
            volumes::check_source(disk,source.old[i],source.roles[i],&source)?;
        }
        let record = Receipt {job:id.clone(), names:source.names.clone(), source_hash:volumes::hash_extent(raw,source_region.offset,source_region.bytes)?, kernel_hash:digest(&kernel)};
        let payload = serde_json::to_string(&record)?;
        persist(&receipt,&serde_json::to_vec(&(digest(payload.as_bytes()),payload))?)?;
        verified_copy(&marker,id.as_bytes())?;
        record
    };
    if record.job != id || record.names.len()!=4 || record.kernel_hash!=digest(&kernel) {
        return Err(refused("conversion receipt differs from this system"));
    }
    if !marker.try_exists()? {
        verified_copy(&marker, id.as_bytes())?;
    }
    let expected = fs::read(&receipt)?;
    barrier()?;
    if fs::read(&receipt)? != expected || fs::read(&marker)? != id.as_bytes() {
        return Err(refused("conversion proof did not persist on EFI storage"));
    }
    source.names = record.names;
    target.names[0].clone_from(&source.names[0]);
    target.names[2].clone_from(&source.names[3]);
    let sectors=job["diskSectors"].as_u64().ok_or_else(||refused("missing disk capacity"))?;
    let original=source.entries(&source.old)?;
    let next=target.entries(&target.old)?;
    let compact = source.factory_sectors();
    let compact_primary = match compact {
        Some(count) => source.matches_at(raw,&original,false,count)? && source.matches_at(raw,&original,true,count)?,
        None => false,
    };
    if !(compact_primary || source.matches_at(raw,&original,false,sectors)? || source.matches_at(raw,&original,true,sectors)?
        || target.matches_at(raw,&next,false,sectors)? || target.matches_at(raw,&next,true,sectors)?) {
        return Err(refused("no intact partition table belongs to this conversion"));
    }
    // A complete new copy is recorded before altering its filesystem. All
    // subsequent steps can resume without recopying an already edited root.
    let copied=dir.join("convert-root-ready");
    if fs::read(&copied).ok().as_deref()!=Some(id.as_bytes()) {
        if volumes::hash_extent(raw,source_region.offset,source_region.bytes)? != record.source_hash {
            return Err(refused("source system changed before conversion"));
        }
        if index==1 {
            let device=crate::maintenance_boot::LoopDevice::attach(disk,source_region.offset,source_region.bytes,true)?;
            volumes::install(&File::open(device.path())?,raw,source.old[0],&record.source_hash,volumes::ImageHash::FullSha256,"system")?;
        }
        verified_copy(&copied,id.as_bytes())?;
        barrier()?;
        if fs::read(&copied)? != id.as_bytes() {
            return Err(refused("converted root checkpoint did not persist"));
        }
    }
    set_root_layout(disk,&source,&target,&id)?;
    let boot=esp.join("elysium-single");
    fs::create_dir_all(&boot)?;
    let system_id=target.layout["partitions"]["system"]["partuuid"].as_str().ok_or_else(||refused("missing new root UUID"))?;
    let grub=include_str!("../../../../platform/openwrt/package/elysiumd/files/elysium-single-grub.cfg").replace("@SYSTEM_PARTUUID@",system_id);
    verified_copy(&esp.join("boot/vmlinuz"),&kernel)?;
    verified_copy(&boot.join("grub.cfg"),grub.as_bytes())?;
    barrier()?;
    if fs::read(esp.join("boot/vmlinuz"))? != kernel || fs::read(boot.join("grub.cfg"))? != grub.as_bytes() {
        return Err(refused("single-system boot files did not persist"));
    }
    target.publish_table(raw,&target.old)?;
    target.check_source(raw)?;
    verified_copy(&boot.join("active"),id.as_bytes())?;
    barrier()?;
    if fs::read(boot.join("active"))? != id.as_bytes() {
        return Err(refused("single-system boot selection did not persist"));
    }
    Ok(())
}
