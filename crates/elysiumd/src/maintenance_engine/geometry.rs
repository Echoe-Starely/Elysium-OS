use super::*;
use crate::storage_repartition::{self, CanonicalLayout, PartitionExtent};
use std::os::unix::fs::MetadataExt;

const TABLE: usize = 128 * 128;
const SECTOR: u64 = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Region {
    pub offset: u64,
    pub bytes: u64,
}
impl Region {
    fn from(p: PartitionExtent) -> io::Result<Self> {
        let offset = p
            .start_sector
            .checked_mul(SECTOR)
            .ok_or_else(|| refused("extent overflow"))?;
        let bytes = p.bytes()?;
        offset
            .checked_add(bytes)
            .ok_or_else(|| refused("extent overflow"))?;
        Ok(Self { offset, bytes })
    }
}
fn number(v: &Value, key: &str) -> io::Result<u64> {
    v[key]
        .as_u64()
        .ok_or_else(|| refused("missing unsigned geometry field"))
}
fn string<'a>(v: &'a Value, key: &str) -> io::Result<&'a str> {
    v[key]
        .as_str()
        .ok_or_else(|| refused("missing identity field"))
}

fn guid(text: &str) -> io::Result<[u8; 16]> {
    if text.len() != 36
        || !text.is_ascii()
        || ![8, 13, 18, 23]
            .into_iter()
            .all(|i| text.as_bytes()[i] == b'-')
    {
        return Err(refused("invalid UUID"));
    }
    let compact = text.replace('-', "");
    if compact.len() != 32 || !compact.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(refused("invalid UUID"));
    }
    let mut id = [0; 16];
    for (i, b) in id.iter_mut().enumerate() {
        *b = u8::from_str_radix(&compact[i * 2..i * 2 + 2], 16).map_err(io::Error::other)?;
    }
    if id == [0; 16] {
        return Err(refused("zero UUID"));
    }
    Ok(id)
}
fn gpt_guid(mut id: [u8; 16]) -> [u8; 16] {
    id[..4].reverse();
    id[4..6].reverse();
    id[6..8].reverse();
    id
}
fn crc(bytes: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    crc.sum()
}

pub(super) struct Geometry {
    sectors: u64,
    disk_guid: [u8; 16],
    efi_guid: [u8; 16],
    efi: Region,
    pub roles: &'static [&'static str],
    pub names: Vec<Vec<u8>>,
    pub ids: Vec<[u8; 16]>,
    pub old: Vec<Region>,
    pub new: Vec<Region>,
    pub layout: Value,
}
impl Geometry {
    pub fn parse(job: &Value) -> io::Result<Self> {
        let layout = &job["layout"];
        let roles: &'static [&'static str] = match (
            layout["layout"].as_str(),
            layout["bootMetadata"].as_str(),
            job["activeSlot"].as_str(),
        ) {
            (Some("elysium-ab-v1-development"), Some("split-env-v1"), Some("A" | "B")) => {
                &["A", "B", "data"]
            }
            (Some("elysium-single-v1-development"), Some("single-root-v1"), Some("system")) => {
                &["system", "data"]
            }
            _ => return Err(refused("unrecognized maintenance layout or running system")),
        };
        if job["schemaVersion"] != 1
            || string(job, "planId")?.is_empty()
            || layout["schemaVersion"] != 1
            || layout["development"] != true
            || layout["dataGrowth"] != true
            || layout["partitions"].as_object().map(|x| x.len()) != Some(roles.len() + 1)
        {
            return Err(refused("unrecognized maintenance job or layout"));
        }
        let disk_guid = guid(string(job, "diskGuid")?)?;
        if guid(string(layout, "diskGuid")?)? != disk_guid {
            return Err(refused("disk identity mismatch"));
        }
        let parts = &layout["partitions"];
        let mut unique = vec![disk_guid];
        for name in std::iter::once("efi").chain(roles.iter().copied()) {
            let id = guid(string(&parts[name], "partuuid")?)?;
            if unique.contains(&id) {
                return Err(refused("duplicate partition UUID"));
            }
            unique.push(id);
        }
        let part = |name: &str| -> io::Result<PartitionExtent> {
            let p = &parts[name];
            Ok(PartitionExtent {
                start_sector: number(p, "startSector")?,
                sectors: number(p, "sectors")?,
            })
        };
        let mut data = part("data")?;
        let original = number(job, "originalDataBytes")?;
        if !original.is_multiple_of(SECTOR) || original / SECTOR < data.sectors {
            return Err(refused("invalid old Data extent"));
        }
        data.sectors = original / SECTOR;
        let live = CanonicalLayout {
            disk_sectors: number(job, "diskSectors")?,
            efi: part("efi")?,
            root_a: part(roles[0])?,
            root_b: if roles.len() == 3 {
                Some(part("B")?)
            } else {
                None
            },
            data,
        };
        if live.efi.sectors != 64 * 2048
            || live.root_a.sectors > (32 * 1024 * 2048) / (roles.len() - 1) as u64
            || live.disk_sectors.checked_mul(SECTOR).is_none()
            || number(job, "systemBytes")? > 32 * 1024 * 1024 * 1024
        {
            return Err(refused("unsupported system partition capacity"));
        }
        let planned = storage_repartition::plan(
            live,
            number(job, "systemBytes")?,
            number(job, "applicationsBytes")?,
        )?
        .layout;
        let regions = |layout: CanonicalLayout| -> io::Result<Vec<Region>> {
            [Some(layout.root_a), layout.root_b, Some(layout.data)]
                .into_iter()
                .flatten()
                .map(Region::from)
                .collect()
        };
        Ok(Self {
            sectors: live.disk_sectors,
            disk_guid,
            efi_guid: unique[1],
            efi: Region::from(live.efi)?,
            roles,
            names: std::iter::once("efi")
                .chain(roles.iter().copied())
                .map(|name| {
                    let mut field = vec![0; 72];
                    for (dest, unit) in field
                        .chunks_exact_mut(2)
                        .zip(format!("Elysium-{name}").encode_utf16())
                    {
                        dest.copy_from_slice(&unit.to_le_bytes());
                    }
                    field
                })
                .collect(),
            ids: unique[2..].to_vec(),
            layout: layout.clone(),
            old: regions(live)?,
            new: regions(planned)?,
        })
    }
    pub fn root_count(&self) -> usize {
        self.roles.len() - 1
    }
    pub fn roots_unchanged(&self) -> bool {
        self.old[..self.root_count()] == self.new[..self.root_count()]
    }
    pub fn tail(&self) -> Option<Region> {
        let old = self.old[self.root_count()];
        let new = self.new[self.root_count()];
        let offset = (old.offset + old.bytes)
            .max(new.offset + new.bytes)
            .max(self.factory_sectors().unwrap_or_default() * 512);
        // Limit temporary formatting and final erasure to a transaction-sized
        // working area even on a multi-terabyte disk.
        let upper = self
            .old
            .iter()
            .map(|r| r.bytes)
            .sum::<u64>()
            .saturating_add(self.new.iter().map(|r| r.bytes / 20).sum::<u64>())
            .saturating_add(256 * 1024 * 1024);
        let bytes = (((self.sectors - 33) * 512).checked_sub(offset)? / 1_048_576 * 1_048_576)
            .min(upper / 1_048_576 * 1_048_576);
        (bytes >= 32 * 1024 * 1024).then_some(Region { offset, bytes })
    }
    pub fn check_device(&self, file: &File, path: &Path, esp: &Path) -> io::Result<()> {
        let meta = file.metadata()?;
        if cfg!(test) && meta.is_file() {
            if meta.len() == self.sectors * SECTOR {
                return Ok(());
            }
            return Err(refused("test disk capacity differs"));
        }
        if !meta.file_type().is_block_device() {
            return Err(refused("expected whole block disk"));
        }
        let sys = fs::canonicalize(format!(
            "/sys/dev/block/{}:{}",
            libc::major(meta.rdev()),
            libc::minor(meta.rdev())
        ))?;
        if sys.join("partition").exists()
            || fs::read_to_string(sys.join("queue/logical_block_size"))?.trim() != "512"
            || fs::read_to_string(sys.join("size"))?
                .trim()
                .parse::<u64>()
                .ok()
                != Some(self.sectors)
        {
            return Err(refused("disk capacity or logical sector size changed"));
        }
        // The caller may have mounted the ESP from a bounded loop when the primary GPT was torn.
        let esp_device = fs::metadata(esp)?.dev();
        let mounts = fs::read_to_string("/proc/self/mountinfo")?;
        for entry in fs::read_dir(&sys)? {
            let child = entry?.path();
            if !child.join("partition").is_file() {
                continue;
            }
            if fs::read_dir(child.join("holders"))?.next().is_some() {
                return Err(refused("partition has active holders"));
            }
            let dev = fs::read_to_string(child.join("dev"))?;
            let dev = dev.trim();
            let mounted = mounts
                .lines()
                .any(|line| line.split_ascii_whitespace().nth(2) == Some(dev));
            if mounted
                && !(fs::read_to_string(child.join("partition"))?.trim() == "1"
                    && dev == format!("{}:{}", libc::major(esp_device), libc::minor(esp_device)))
            {
                return Err(refused("a system or Data partition is mounted"));
            }
        }
        if !path.is_absolute() {
            return Err(refused("expected absolute disk path"));
        }
        Ok(())
    }
    pub(super) fn entries(&self, regions: &[Region]) -> io::Result<Vec<u8>> {
        if regions.len() != self.roles.len() || self.names.len() != self.roles.len() + 1 {
            return Err(refused("invalid number of partition records"));
        }
        let mut table = vec![0; TABLE];
        for (i, (id, region)) in std::iter::once((self.efi_guid, self.efi))
            .chain(self.ids.iter().copied().zip(regions.iter().copied()))
            .enumerate()
        {
            let e = &mut table[i * 128..(i + 1) * 128];
            let typ = if i == 0 {
                "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
            } else {
                "0fc63daf-8483-4772-8e79-3d69d8477de4"
            };
            e[..16].copy_from_slice(&gpt_guid(guid(typ)?));
            e[16..32].copy_from_slice(&gpt_guid(id));
            e[32..40].copy_from_slice(&(region.offset / SECTOR).to_le_bytes());
            e[40..48].copy_from_slice(&((region.offset + region.bytes) / SECTOR - 1).to_le_bytes());
            if self.names[i].len() != 72 {
                return Err(refused("invalid journaled GPT name length"));
            }
            e[56..].copy_from_slice(&self.names[i]);
        }
        Ok(table)
    }
    pub(super) fn factory_sectors(&self) -> Option<u64> {
        let data = self.old[self.root_count()];
        let sectors =
            data.offset / 512 + self.layout["partitions"]["data"]["sectors"].as_u64()? + 2048;
        (sectors < self.sectors
            && data.bytes / 512 == self.layout["partitions"]["data"]["sectors"].as_u64()?)
        .then_some(sectors)
    }
    pub(super) fn header(&self, table: &[u8], backup: bool, sectors: u64) -> [u8; 512] {
        let mut h = [0; 512];
        h[..8].copy_from_slice(b"EFI PART");
        let last = sectors - 1;
        for (p, n) in [
            (8, 65536u32),
            (12, 92),
            (80, 128),
            (84, 128),
            (88, crc(table)),
        ] {
            h[p..p + 4].copy_from_slice(&n.to_le_bytes());
        }
        for (p, n) in [
            (24, if backup { last } else { 1 }),
            (32, if backup { 1 } else { last }),
            (40, 34),
            (48, last - 33),
            (72, if backup { last - 32 } else { 2 }),
        ] {
            h[p..p + 8].copy_from_slice(&n.to_le_bytes());
        }
        h[56..72].copy_from_slice(&gpt_guid(self.disk_guid));
        let c = crc(&h[..92]);
        h[16..20].copy_from_slice(&c.to_le_bytes());
        h
    }
    fn offsets(sectors: u64, backup: bool) -> (u64, u64) {
        if backup {
            ((sectors - 1) * 512, (sectors - 33) * 512)
        } else {
            (512, 1024)
        }
    }
    fn matches(&self, raw: &File, table: &[u8], backup: bool) -> io::Result<bool> {
        self.matches_at(raw, table, backup, self.sectors)
    }
    pub(super) fn matches_at(
        &self,
        raw: &File,
        table: &[u8],
        backup: bool,
        sectors: u64,
    ) -> io::Result<bool> {
        let (h, t) = Self::offsets(sectors, backup);
        let mut header = [0; 512];
        let mut entries = vec![0; TABLE];
        raw.read_exact_at(&mut header, h)?;
        raw.read_exact_at(&mut entries, t)?;
        Ok(entries == table && header == self.header(table, backup, sectors))
    }
    /// Only the names are imported from disk. Both original headers, CRCs and
    /// complete entry arrays must independently match before these names are used.
    pub fn check_source(&mut self, raw: &File) -> io::Result<()> {
        let mut mbr = [0; 512];
        raw.read_exact_at(&mut mbr, 0)?;
        let factory = self.factory_sectors();
        gpt_inspection::protective_span(&mbr, self.sectors - 1, factory.map(|s| s - 1))?;
        let mut header = [0; 512];
        raw.read_exact_at(&mut header, SECTOR)?;
        let mut entries = vec![0; TABLE];
        raw.read_exact_at(&mut entries, 2 * SECTOR)?;
        for (name, entry) in self.names.iter_mut().zip(entries.chunks_exact(128)) {
            name.copy_from_slice(&entry[56..]);
        }
        let table = self.entries(&self.old)?;
        // The on-disk alternate pointer only selects between two known geometries;
        // neither a read offset nor a buffer size is taken from an unchecked header.
        let alternate = u64::from_le_bytes(header[32..40].try_into().unwrap());
        let compact = factory.filter(|sectors| sectors - 1 == alternate);
        let sectors = compact.unwrap_or(self.sectors);
        gpt_inspection::compare_copy(
            self.roles,
            "primary",
            &header,
            &entries,
            &self.header(&table, false, sectors),
            &table,
        )?;
        let (h, t) = Self::offsets(sectors, true);
        raw.read_exact_at(&mut header, h)?;
        raw.read_exact_at(&mut entries, t)?;
        let location = if compact.is_some() {
            "factoryBackup"
        } else {
            "backup"
        };
        gpt_inspection::compare_copy(
            self.roles,
            location,
            &header,
            &entries,
            &self.header(&table, true, sectors),
            &table,
        )?;
        if compact.is_some() {
            self.check_tail(raw, &table)?;
        }
        Ok(())
    }
    pub fn check_gpt(&self, raw: &File, stage: Stage) -> io::Result<()> {
        let mut mbr = [0; 512];
        raw.read_exact_at(&mut mbr, 0)?;
        let factory = self.factory_sectors();
        let compact = factory.filter(|_| matches!(stage, Stage::Prepare | Stage::Relocate));
        gpt_inspection::protective_span(&mbr, self.sectors - 1, compact.map(|s| s - 1))?;
        let old = self.entries(&self.old)?;
        let new = self.entries(&self.new)?;
        let factory_valid = if matches!(stage, Stage::Prepare | Stage::Relocate)
            && let Some(f) = factory
        {
            self.matches_at(raw, &old, false, f)? && self.matches_at(raw, &old, true, f)?
        } else {
            false
        };
        let valid = match stage {
            Stage::Prepare => {
                // Relocation syncs both physical GPT copies before the PMBR. The
                // span check above also recognizes the exact original image size
                // while Data still has its factory extent.
                (self.matches(raw, &old, false)? && self.matches(raw, &old, true)?)
                    || (factory_valid && {
                        self.check_tail(raw, &old)?;
                        true
                    })
            }
            Stage::Relocate => factory_valid || self.matches(raw, &old, true)?,
            Stage::Gpt => {
                self.matches(raw, &old, false)?
                    || self.matches(raw, &new, false)?
                    || self.matches(raw, &new, true)?
            }
            Stage::Cleanup | Stage::Done => {
                self.matches(raw, &new, false)? && self.matches(raw, &new, true)?
            }
            _ => self.matches(raw, &old, false)? && self.matches(raw, &old, true)?,
        };
        if !valid {
            return Err(refused("disk GPT does not match the journaled geometry"));
        }
        Ok(())
    }
    fn check_tail(&self, raw: &File, installed: &[u8]) -> io::Result<()> {
        let (h, t) = Self::offsets(self.sectors, true);
        let mut header = [0; 512];
        let mut entries = [0; TABLE];
        raw.read_exact_at(&mut header, h)?;
        raw.read_exact_at(&mut entries, t)?;
        let valid = (header == [0; 512] && entries == [0; TABLE])
            || crate::system_update_install::maintenance_known_backup_valid(
                &header,
                &entries,
                self.sectors - 1,
                &gpt_guid(self.disk_guid),
                installed,
            )
            || crate::system_update_install::maintenance_stale_backup_valid(
                &header,
                &entries,
                self.sectors - 1,
            )
            || crate::system_update_install::maintenance_foreign_backup_valid(
                &header,
                &entries,
                self.sectors - 1,
                &gpt_guid(self.disk_guid),
            );
        if valid {
            Ok(())
        } else {
            Err(gpt_inspection::tail_error(
                &header,
                &entries,
                self.sectors - 1,
            ))
        }
    }
    pub fn publish_table(&self, raw: &File, regions: &[Region]) -> io::Result<()> {
        let table = self.entries(regions)?;
        for backup in [true, false] {
            if self.matches(raw, &table, backup)? {
                continue;
            }
            let (h, t) = Self::offsets(self.sectors, backup);
            raw.write_all_at(&table, t)?;
            raw.sync_all()?;
            raw.write_all_at(&self.header(&table, backup, self.sectors), h)?;
            raw.sync_all()?;
            if !self.matches(raw, &table, backup)? {
                return Err(refused("GPT mirror readback failed"));
            }
        }
        let span = (self.sectors - 1).min(u32::MAX as u64) as u32;
        let mut current = [0; 4];
        raw.read_exact_at(&mut current, 458)?;
        if current != span.to_le_bytes() {
            raw.write_all_at(&span.to_le_bytes(), 458)?;
            raw.sync_all()?;
            raw.read_exact_at(&mut current, 458)?;
            if current != span.to_le_bytes() {
                return Err(refused("protective MBR span readback differs"));
            }
        }
        Ok(())
    }
    pub fn layout_for(&self, mut existing: Value, target: bool) -> io::Result<Value> {
        if existing["diskGuid"] != self.layout["diskGuid"]
            || existing["layout"] != self.layout["layout"]
            || existing["bootMetadata"] != self.layout["bootMetadata"]
            || existing["schemaVersion"] != 1
            || existing["partitions"]["efi"] != self.layout["partitions"]["efi"]
            || existing["partitions"].as_object().map(|p| p.len()) != Some(self.roles.len() + 1)
        {
            return Err(refused("slot layout identity differs"));
        }
        for (i, name) in self.roles.iter().enumerate() {
            let p = &mut existing["partitions"][name];
            if p["partuuid"] != self.layout["partitions"][name]["partuuid"] {
                return Err(refused("slot partition identity differs"));
            }
            let old = self.old[i];
            let new = self.new[i];
            let old_size = number(p, "sectors")?;
            let old_start = number(p, "startSector")?;
            let allowed_old = old_start == old.offset / 512
                && (old_size == old.bytes / 512
                    || (*name == "data" && old_size > 0 && old_size <= old.bytes / 512));
            let allowed_new = old_start == new.offset / 512 && old_size == new.bytes / 512;
            if !allowed_old && !(target && allowed_new) {
                return Err(refused("slot layout extent differs"));
            }
            if target {
                p["startSector"] = (new.offset / 512).into();
                p["sectors"] = (new.bytes / 512).into();
            }
        }
        Ok(existing)
    }
    #[cfg(test)]
    pub fn seed_gpt(&self, disk: &File, factory: bool) -> io::Result<()> {
        let count = if factory {
            self.factory_sectors().unwrap()
        } else {
            self.sectors
        };
        let mut mbr = [0; 512];
        mbr[450] = 0xee;
        mbr[454..458].copy_from_slice(&1u32.to_le_bytes());
        mbr[458..462].copy_from_slice(&((count - 1) as u32).to_le_bytes());
        mbr[510..].copy_from_slice(&[0x55, 0xaa]);
        disk.write_all_at(&mbr, 0)?;
        let table = self.entries(&self.old)?;
        for backup in [false, true] {
            let (h, t) = Self::offsets(count, backup);
            disk.write_all_at(&self.header(&table, backup, count), h)?;
            disk.write_all_at(&table, t)?;
        }
        disk.sync_all()
    }
}
