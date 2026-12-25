//! Disk-bound transaction used only by the independent maintenance initramfs.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, FileTypeExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    time::Instant,
};

mod convert;
mod geometry;
mod gpt_inspection;
#[cfg(test)]
mod tests;
mod volumes;
use geometry::{Geometry, Region};
use volumes::{Filesystem, Mounted};

/// Use the RAM executor's acceptance criteria before arming the next boot.
pub(crate) fn check_source_gpt(disk: &File, job: &Value) -> io::Result<()> {
    let mut geometry = Geometry::parse(job)?;
    let check = if job["operation"] == "convertToSingle" {
        convert::inspect_source(disk, &mut geometry, job["diskSectors"].as_u64().ok_or_else(|| refused("missing disk capacity"))?).map(|_| ())
    } else {
        geometry.check_source(disk)
    };
    check.map_err(|error| {
        if error.kind() == io::ErrorKind::Other {
            io::Error::new(io::ErrorKind::Unsupported, error)
        } else {
            error
        }
    })
}

pub(crate) fn gpt_check_result(check: io::Result<()>) -> Value {
    match check {
        Ok(()) => serde_json::json!({"status":"ready"}),
        Err(error) => {
            if let Some(issue) = error
                .get_ref()
                .and_then(|e| e.downcast_ref::<gpt_inspection::Mismatch>())
            {
                serde_json::to_value(issue).expect("fixed GPT diagnostic keys")
            } else {
                serde_json::json!({"status":"unavailable","location":"disk","field":"read"})
            }
        }
    }
}

fn refused(message: &str) -> io::Error {
    io::Error::other(message)
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn persist(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let next = path.with_extension("incoming");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(&next)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(next, path)?;
    File::open(
        path.parent()
            .ok_or_else(|| refused("missing journal directory"))?,
    )?
    .sync_all()
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
enum Scratch {
    Tail,
    Root(usize),
}
#[derive(Serialize, Deserialize, Clone, Debug)]
struct CopyReceipt {
    volume: usize,
    bytes: u64,
    hash: String,
    #[serde(default)]
    hash_mode: volumes::ImageHash,
}
#[derive(Serialize, Deserialize, Debug)]
struct Journal {
    job: String,
    generation: u64,
    index: usize,
    stage: Stage,
    scratch: Scratch,
    copies: Vec<CopyReceipt>,
    // Absent on older transactions, which only accepted the factory labels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    partition_names: Option<Vec<Vec<u8>>>,
}
#[derive(Clone, Copy, Serialize, Deserialize, Debug, Eq, PartialEq)]
enum Stage {
    Prepare,
    Relocate,
    Install,
    Layouts,
    Gpt,
    Cleanup,
    Done,
}

impl Journal {
    fn save(&mut self, dir: &Path) -> io::Result<()> {
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| refused("journal overflow"))?;
        let record = serde_json::to_string(self)?;
        let bytes = serde_json::to_vec(&(digest(record.as_bytes()), record))?;
        persist(&dir.join(format!("txn-{}", self.generation % 2)), &bytes)
    }
    fn load(dir: &Path, job: &str) -> io::Result<Self> {
        let mut records = Vec::new();
        for slot in 0..2 {
            let path = dir.join(format!("txn-{slot}"));
            if !path.try_exists()? {
                continue;
            }
            if fs::metadata(&path)?.len() > 32 * 1024 {
                continue;
            }
            let bytes = fs::read(path)?;
            if let Ok((hash, payload)) = serde_json::from_slice::<(String, String)>(&bytes)
                && hash == digest(payload.as_bytes())
                && let Ok(state) = serde_json::from_str::<Journal>(&payload)
                && state.job == job
                && state.generation % 2 == slot
            {
                records.push(state);
            }
        }
        records
            .into_iter()
            .max_by_key(|s| s.generation)
            .ok_or_else(|| refused("recovery requires a valid disk-bound transaction journal"))
    }
    fn verify_checkpoint(&self, dir: &Path, barrier: &impl Fn() -> io::Result<()>) -> io::Result<()> {
        barrier()?;
        if fs::read(dir.join("started"))? != self.job.as_bytes()
            || serde_json::to_vec(&Self::load(dir, &self.job)?)? != serde_json::to_vec(self)?
        {
            return Err(refused("maintenance checkpoint did not persist on EFI storage"));
        }
        Ok(())
    }

    fn checkpoint(&mut self, dir: &Path, barrier: &impl Fn() -> io::Result<()>) -> io::Result<()> {
        self.save(dir)?;
        self.verify_checkpoint(dir, barrier)
    }
}

fn scratch_name(job: &str, volume: &str) -> String {
    format!(".elysium-maint-{job}-{volume}.img")
}
fn volumes_to_copy(g: &Geometry) -> Vec<usize> {
    if g.roots_unchanged() {
        vec![g.root_count()]
    } else {
        (0..g.roles.len()).collect()
    }
}

fn scratch_region(g: &Geometry, location: Scratch) -> io::Result<Region> {
    match location {
        Scratch::Tail => g
            .tail()
            .ok_or_else(|| refused("no common unallocated tail")),
        Scratch::Root(i) if i < g.root_count() && g.roots_unchanged() => Ok(g.old[i]),
        _ => Err(refused("invalid scratch location for this job")),
    }
}

fn remove_images(mount: &Path, job: &str, indices: &[usize], g: &Geometry) -> io::Result<()> {
    for i in indices {
        let path = mount.join(scratch_name(job, g.roles[*i]));
        if path.try_exists()? {
            drop(volumes::open_image(&path)?);
            fs::remove_file(path)?;
        }
    }
    File::open(mount)?.sync_all()
}

struct VerifiedImages {
    files: Vec<File>,
    mount: Mounted,
}

impl VerifiedImages {
    fn open(
        disk: &Path,
        region: Region,
        id: &str,
        g: &Geometry,
        copies: &[CopyReceipt],
    ) -> io::Result<Self> {
        let mount = Mounted::open(disk, region, true)?;
        let mut files = Vec::new();
        for c in copies {
            let role = g.roles[c.volume];
            eprintln!("Elysium maintenance verifying persistent {role} recovery image.");
            let source = volumes::open_image(&mount.path.join(scratch_name(id, role)))?;
            if source.metadata()?.len() != c.bytes
                || c.hash_mode.recovery(&source, c.bytes)? != c.hash
            {
                return Err(refused("persistent recovery image readback differs"));
            }
            files.push(source);
        }
        Ok(Self { files, mount })
    }
}

fn prepare_all(
    disk: &Path,
    g: &Geometry,
    id: &str,
    inputs: &[Filesystem],
    location: Scratch,
) -> io::Result<(Vec<CopyReceipt>, VerifiedImages)> {
    let region = scratch_region(g, location)?;
    if let Scratch::Tail = location {
        volumes::format_scratch(disk, region)?;
    }
    let mount = Mounted::open(disk, region, false)?;
    let indices = volumes_to_copy(g);
    let result: io::Result<Vec<CopyReceipt>> = (|| {
        remove_images(&mount.path, id, &indices, g)?;
        let mut copies = Vec::new();
        for &i in &indices {
            let (bytes, hash) = volumes::prepare(
                disk,
                g,
                i,
                &mount.path,
                &inputs[i],
                &scratch_name(id, g.roles[i]),
            )?;
            copies.push(CopyReceipt {
                volume: i,
                bytes,
                hash,
                hash_mode: volumes::ImageHash::IndexedChunksV1,
            });
        }
        Ok(copies)
    })();
    if result.is_err() {
        remove_images(&mount.path, id, &indices, g)?;
    }
    mount.finish()?;
    let copies: Vec<CopyReceipt> = result?;
    // Reopen read-only after unmounting the host: these files must already be
    // recoverable before touching the first sector of any original volume.
    let verified = VerifiedImages::open(disk, region, id, g, &copies)?;
    Ok((copies, verified))
}

/// Run only inside the independent initramfs. Every required target image
/// is durable on storage disjoint from its targets before the first overwrite.
#[cfg(test)]
fn run(disk: &Path, esp: &Path, job: &Value) -> io::Result<()> {
    run_with_barrier(disk, esp, job, &|| Ok(()))
}

pub(crate) const RECOVERY_RECORDS: [&str; 5] = ["started", "txn-0", "txn-1", "convert.json", "convert-root-ready"];

pub(crate) fn recovery_metadata_present(dir: &Path) -> io::Result<bool> {
    for name in RECOVERY_RECORDS {
        if dir.join(name).try_exists()? {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn run_with_barrier(disk: &Path, esp: &Path, job: &Value, barrier: &impl Fn() -> io::Result<()>) -> io::Result<()> {
    let mut g = Geometry::parse(job)?;
    let dir = esp.join("elysium-maint");
    let raw = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(disk)?;
    // Keep the transaction exclusive without pinning a directory on the ESP.
    // A FAT superblock remount is required for independent checkpoint readback.
    if unsafe { libc::flock(raw.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    g.check_device(&raw, disk, esp)?;
    if job["operation"] == "convertToSingle" {
        return convert::run(disk, esp, &raw, job, g, barrier);
    }
    let id = digest(&serde_json::to_vec(job)?);
    let marker = dir.join("started");
    let (mut s, mut verified) = if recovery_metadata_present(&dir)? {
        let marker_exists = marker.try_exists()?;
        if marker_exists && fs::read(&marker)? != id.as_bytes() {
            return Err(refused("recovery job identity changed"));
        }
        let journal = Journal::load(&dir, &id)?;
        if let Some(names) = &journal.partition_names {
            g.names.clone_from(names);
        }
        if !marker_exists {
            // A prepared receipt can precede the marker when power is lost.
            // Its checksum, complete job hash and disk geometry bind the resume.
            g.check_gpt(&raw, journal.stage)?;
            persist(&marker, id.as_bytes())?;
        }
        journal.verify_checkpoint(&dir, barrier)?;
        (journal, None)
    } else {
        g.check_source(&raw)?;
        let mut inputs = Vec::new();
        for (i, name) in g.roles.iter().enumerate() {
            eprintln!("Elysium maintenance checking original {name} filesystem.");
            inputs.push(Filesystem::inspect(&raw, g.old[i], &g.ids[i])?);
            volumes::check_source(disk, g.old[i], name, &g)?;
        }
        let indices = volumes_to_copy(&g);
        let mut choices = Vec::new();
        if g.tail().is_some() {
            choices.push(Scratch::Tail);
        }
        if g.roots_unchanged() {
            if inputs[..g.root_count()].iter().any(|root| !root.journal) {
                return Err(refused(
                    "in-place slot layout updates require internal ext4 journals",
                ));
            }
            choices.extend((0..g.root_count()).rev().map(Scratch::Root));
        }
        let estimate = indices.iter().fold(0u64, |sum, i| {
            sum.saturating_add(inputs[*i].used)
                .saturating_add(g.new[*i].bytes / 50)
                .saturating_add(32 * 1024 * 1024)
        });
        let mut reasons = Vec::new();
        let mut selected = None;
        if g.roots_unchanged() {
            for i in 0..g.root_count() {
                if let Err(error) =
                    volumes::slot_layout(disk, g.old[i], &g, &id, volumes::LayoutStep::Prepare)
                {
                    for j in 0..=i {
                        volumes::slot_layout(disk, g.old[j], &g, &id, volumes::LayoutStep::Cancel)?;
                    }
                    return Err(error);
                }
            }
        }
        for choice in choices {
            match prepare_all(disk, &g, &id, &inputs, choice) {
                Ok((copies, verified)) => {
                    selected = Some((choice, copies, verified));
                    break;
                }
                Err(err) => {
                    if let Scratch::Tail = choice {
                        volumes::erase_scratch(disk, scratch_region(&g, choice)?)?;
                    }
                    reasons.push(format!("{choice:?}: {err}"));
                }
            }
        }
        if selected.is_none() && g.roots_unchanged() {
            for i in 0..g.root_count() {
                volumes::slot_layout(disk, g.old[i], &g, &id, volumes::LayoutStep::Cancel)?;
            }
        }
        let (scratch,copies,verified)=selected.ok_or_else(||io::Error::other(format!(
            "could not prepare all recovery images before changing partitions; estimated scratch {} MiB; common tail {} MiB ({})",
            estimate.div_ceil(1024*1024),g.tail().map_or(0,|t|t.bytes/1024/1024),reasons.join(", "))))?;
        let mut fresh = Journal {
            job: id.clone(),
            generation: 0,
            index: 0,
            stage: Stage::Relocate,
            scratch,
            copies,
            partition_names: Some(g.names.clone()),
        };
        for slot in 0..2 {
            let p = dir.join(format!("txn-{slot}"));
            if p.try_exists()? {
                fs::remove_file(p)?;
            }
        }
        fresh.save(&dir)?;
        let first = fs::read(dir.join("txn-1"))?;
        if Journal::load(&dir, &id)?.generation != fresh.generation {
            return Err(refused("first EFI journal checkpoint could not be read"));
        }
        fresh.save(&dir)?;
        persist(&marker, id.as_bytes())?;
        fresh.verify_checkpoint(&dir, barrier)?;
        if fs::read(dir.join("txn-1"))? != first {
            return Err(refused("first redundant EFI checkpoint differs on readback"));
        }
        (fresh, Some(verified))
    };
    g.check_gpt(&raw, s.stage)?;
    eprintln!(
        "Elysium maintenance journal active: stage={:?}, index={}",
        s.stage, s.index
    );
    let indices = volumes_to_copy(&g);
    if s.index > s.copies.len()
        || s.copies.len() != indices.len()
        || s.copies
            .iter()
            .zip(&indices)
            .any(|(c, &i)| c.volume != i || c.bytes != g.new[i].bytes || c.hash.len() != 64)
    {
        return Err(refused("recovery image inventory differs from the job"));
    }
    let scratch = scratch_region(&g, s.scratch)?;
    if matches!(s.stage, Stage::Relocate | Stage::Install) && verified.is_none() {
        verified = Some(VerifiedImages::open(disk, scratch, &id, &g, &s.copies[s.index..])?);
    }
    if s.stage == Stage::Relocate {
        g.publish_table(&raw, &g.old)?;
        g.check_gpt(&raw, Stage::Install)?;
        s.stage = Stage::Install;
        s.checkpoint(&dir, barrier)?;
    }
    if s.stage == Stage::Install {
        // A fresh run still holds the exact files and read-only mount checked
        // before committing. Recovery verifies every remaining file again.
        let VerifiedImages { files, mount } = verified.ok_or_else(|| refused("missing verified recovery images"))?;
        for source in files {
            let c = &s.copies[s.index];
            volumes::install(&source, &raw, g.new[c.volume], &c.hash, c.hash_mode, g.roles[c.volume])?;
            volumes::check_target(disk, g.new[c.volume], g.roles[c.volume], &g)?;
            s.index += 1;
            s.checkpoint(&dir, barrier)?;
        }
        mount.finish()?;
        s.stage = Stage::Layouts;
        s.checkpoint(&dir, barrier)?;
    }
    if s.stage == Stage::Layouts {
        if g.roots_unchanged() {
            for i in 0..g.root_count() {
                volumes::slot_layout(disk, g.new[i], &g, &id, volumes::LayoutStep::Publish)?;
            }
        }
        for (i, name) in g.roles.iter().enumerate() {
            volumes::check_target(disk, g.new[i], name, &g)?;
        }
        s.stage = Stage::Gpt;
        s.save(&dir)?;
        s.checkpoint(&dir, barrier)?;
    }
    if s.stage == Stage::Gpt {
        eprintln!("Elysium maintenance publishing and reading back the partition table.");
        g.publish_table(&raw, &g.new)?;
        s.stage = Stage::Cleanup;
        s.save(&dir)?;
        s.checkpoint(&dir, barrier)?;
    }
    if s.stage == Stage::Cleanup {
        let started = Instant::now();
        eprintln!("Elysium maintenance cleaning temporary storage.");
        match s.scratch {
            Scratch::Root(_) => {
                let mount = Mounted::open(disk, scratch, false)?;
                remove_images(&mount.path, &id, &indices, &g)?;
                mount.finish()?;
            }
            Scratch::Tail => volumes::erase_scratch(disk, scratch)?,
        }
        eprintln!(
            "Elysium maintenance temporary storage cleared in {} s.",
            started.elapsed().as_secs()
        );
        s.stage = Stage::Done;
        s.checkpoint(&dir, barrier)?;
    }
    if s.stage != Stage::Done {
        return Err(refused("invalid recovery phase"));
    }
    eprintln!("Elysium maintenance checking the final partition layout and filesystems.");
    g.check_gpt(&raw, Stage::Done)?;
    for (i, name) in g.roles.iter().enumerate() {
        volumes::check_target(disk, g.new[i], name, &g)?;
    }
    Ok(())
}
