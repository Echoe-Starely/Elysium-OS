use super::*;
use crate::maintenance_boot::LoopDevice;
use std::{
    ffi::CString,
    io::Read,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt},
    },
    process::{Command, ExitStatus, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
const CHUNK: usize = 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Filesystem {
    bytes: u64,
    block: u64,
    pub used: u64,
    pub journal: bool,
}
impl Filesystem {
    pub fn inspect(raw: &File, r: Region, id: &[u8; 16]) -> io::Result<Self> {
        let mut sb = [0; 1024];
        raw.read_exact_at(&mut sb, r.offset + 1024)?;
        let word = |i: usize| u32::from_le_bytes(sb[i..i + 4].try_into().unwrap());
        let wide = word(96) & 0x80 != 0;
        let count = |i: usize, j: usize| {
            u64::from(word(i)) | if wide { u64::from(word(j)) << 32 } else { 0 }
        };
        let log = word(24);
        if log > 6
            || sb[56..58] != [0x53, 0xef]
            || &sb[104..120] != id
            || word(96) & 0x08 != 0
            || sb[208..224].iter().any(|b| *b != 0)
        {
            return Err(refused("ext4 magic, UUID, or journal identity differs"));
        }
        let block = 1024u64 << log;
        let size = count(4, 336);
        let free = count(12, 344);
        let bytes = size
            .checked_mul(block)
            .ok_or_else(|| refused("ext4 block count overflow"))?;
        if size == 0 || bytes > r.bytes || free > size {
            return Err(refused("ext4 size exceeds its bounded region"));
        }
        Ok(Self {
            bytes,
            block,
            used: (size - free) * block,
            journal: word(92) & 4 != 0,
        })
    }
}
fn name(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes()).map_err(io::Error::other)
}
pub(super) struct Mounted {
    pub path: PathBuf,
    _device: LoopDevice,
    active: bool,
}
impl Mounted {
    pub fn open(disk: &Path, r: Region, readonly: bool) -> io::Result<Self> {
        let device = LoopDevice::attach(disk, r.offset, r.bytes, readonly)?;
        let base = Path::new("/run/elysium-maint-volumes");
        fs::create_dir_all(base)?;
        let path = base.join(format!(
            "m-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let flags = libc::MS_NOSUID
            | libc::MS_NODEV
            | libc::MS_NOEXEC
            | if readonly { libc::MS_RDONLY } else { 0 };
        let opts = if readonly {
            c"noload".as_ptr()
        } else {
            std::ptr::null()
        };
        if unsafe {
            libc::mount(
                name(device.path())?.as_ptr(),
                name(&path)?.as_ptr(),
                c"ext4".as_ptr(),
                flags,
                opts.cast(),
            )
        } != 0
        {
            let err = io::Error::last_os_error();
            fs::remove_dir(&path)?;
            return Err(err);
        }
        Ok(Self {
            path,
            _device: device,
            active: true,
        })
    }
    pub fn finish(mut self) -> io::Result<()> {
        self.unmount()
    }
    fn unmount(&mut self) -> io::Result<()> {
        if self.active {
            if unsafe { libc::umount(name(&self.path)?.as_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            self.active = false;
            fs::remove_dir(&self.path)?;
        }
        Ok(())
    }
}
impl Drop for Mounted {
    fn drop(&mut self) {
        let _ = self.unmount();
    }
}

fn fsck(path: &Path, writable: bool) -> io::Result<()> {
    let status = Command::new("/usr/sbin/e2fsck")
        .arg(if writable { "-pf" } else { "-fn" })
        .arg(path)
        .status()?;
    if !(status.success() || writable && status.code() == Some(1)) {
        return Err(io::Error::other(format!("e2fsck returned {status}")));
    }
    Ok(())
}
pub(super) fn layout_file(mount: &Path) -> io::Result<PathBuf> {
    let mut path = mount.to_path_buf();
    for dir in ["etc", "elysium"] {
        path.push(dir);
        if !fs::symlink_metadata(&path)?.is_dir() {
            return Err(refused("slot layout directory is not a directory"));
        }
    }
    path.push("ab-layout.json");
    let meta = fs::symlink_metadata(&path)?;
    if !meta.is_file() || meta.nlink() != 1 || meta.len() > 32768 {
        return Err(refused("unexpected slot layout file"));
    }
    Ok(path)
}
fn read_layout(mount: &Path) -> io::Result<Value> {
    Ok(serde_json::from_slice(&fs::read(layout_file(mount)?)?)?)
}
fn check(disk: &Path, r: Region, volume: &str, g: &Geometry, target: bool) -> io::Result<()> {
    let device = LoopDevice::attach(disk, r.offset, r.bytes, true)?;
    fsck(device.path(), false)?;
    drop(device);
    if volume != "data" {
        let mount = Mounted::open(disk, r, true)?;
        let stored = read_layout(&mount.path)?;
        if g.layout_for(stored.clone(), target)? != stored {
            return Err(refused("slot layout readback differs"));
        }
        mount.finish()?;
    }
    Ok(())
}
pub fn check_source(disk: &Path, r: Region, volume: &str, g: &Geometry) -> io::Result<()> {
    check(disk, r, volume, g, false)
}
pub fn check_target(disk: &Path, r: Region, volume: &str, g: &Geometry) -> io::Result<()> {
    let i = g
        .roles
        .iter()
        .position(|name| *name == volume)
        .ok_or_else(|| refused("unknown volume"))?;
    let raw = File::open(disk)?;
    let fs = Filesystem::inspect(&raw, r, &g.ids[i])?;
    if !(g.roots_unchanged() && i < g.root_count())
        && fs.bytes != filesystem_target(&raw, r.offset, r.bytes)?
    {
        return Err(refused("resized filesystem capacity differs"));
    }
    check(disk, r, volume, g, true)
}

fn filesystem_target(raw: &File, offset: u64, partition_bytes: u64) -> io::Result<u64> {
    let mut superblock = [0; 1024];
    raw.read_exact_at(&mut superblock, offset + 1024)?;
    crate::ext4_resize::filesystem_target(&superblock, partition_bytes)
}

pub fn open_image(path: &Path) -> io::Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.nlink() != 1 || m.uid() != 0 || m.mode() & 0o077 != 0 {
        return Err(refused("invalid recovery image"));
    }
    Ok(f)
}
fn visit(
    phase: &str,
    size: u64,
    mut work: impl FnMut(u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut block = vec![0; CHUNK];
    let mut at = 0;
    let mut last_report = Instant::now();
    while at < size {
        let n = (size - at).min(CHUNK as u64) as usize;
        work(at, &mut block[..n])?;
        at += n as u64;
        if last_report.elapsed() >= Duration::from_secs(10) {
            eprintln!(
                "Elysium maintenance {phase}: {} / {} MiB ({}%)",
                at >> 20,
                size >> 20,
                at * 100 / size
            );
            last_report = Instant::now();
        }
    }
    Ok(())
}
pub fn hash_extent(f: &File, start: u64, size: u64) -> io::Result<String> {
    let mut h = Sha256::new();
    visit("checking SHA-256", size, |at, buf| {
        f.read_exact_at(buf, start + at)?;
        h.update(buf);
        Ok(())
    })?;
    Ok(format!("{:x}", h.finalize()))
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
pub(super) enum ImageHash {
    #[default]
    FullSha256,
    IndexedChunksV1,
}

impl ImageHash {
    pub(super) fn recovery(self, image: &File, size: u64) -> io::Result<String> {
        if image.metadata()?.len() != size {
            return Err(refused("recovery image length differs"));
        }
        match self {
            Self::FullSha256 => hash_extent(image, 0, size),
            Self::IndexedChunksV1 => indexed_hash(image, 0, size, true),
        }
    }

    pub(super) fn target(self, raw: &File, region: Region) -> io::Result<String> {
        match self {
            Self::FullSha256 => hash_extent(raw, region.offset, region.bytes),
            Self::IndexedChunksV1 => indexed_hash(raw, region.offset, region.bytes, false),
        }
    }
}

fn next_data(file: &File, position: u64, size: u64) -> io::Result<u64> {
    let offset = unsafe { libc::lseek(file.as_raw_fd(), position as libc::off_t, libc::SEEK_DATA) };
    if offset >= 0 {
        return Ok(offset as u64);
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ENXIO) => Ok(size),
        Some(libc::EINVAL | libc::EOPNOTSUPP) => Ok(position),
        _ => Err(err),
    }
}

// Only skip whole chunks of the immutable recovery file. A chunk straddling
// data and a hole, or a filesystem without SEEK_DATA, takes the normal path.
fn whole_hole(file: &File, next: &mut u64, at: u64, len: usize, size: u64) -> io::Result<bool> {
    if *next <= at {
        *next = next_data(file, at, size)?;
    }
    Ok(*next >= at + len as u64)
}

fn has_nonzero_bytes(chunk: &[u8]) -> bool {
    // The word-wise reduction vectorizes on x86, including CPUs without SHA instructions.
    let mut words = chunk.chunks_exact(8);
    let remainder = words.remainder();
    words.any(|word| word != [0; 8]) || remainder.iter().any(|&byte| byte != 0)
}

fn indexed_hash(file: &File, start: u64, size: u64, sparse: bool) -> io::Result<String> {
    let mut next = 0;
    indexed_digest(size, |at, buffer| {
        if sparse && whole_hole(file, &mut next, at, buffer.len(), size)? {
            return Ok(false);
        }
        file.read_exact_at(buffer, start + at)?;
        Ok(has_nonzero_bytes(buffer))
    })
}

fn indexed_digest(
    size: u64,
    mut read_nonzero: impl FnMut(u64, &mut [u8]) -> io::Result<bool>,
) -> io::Result<String> {
    // The length and every nonzero 1 MiB chunk at its unique logical offset
    // completely specify the image, independent of the host's hole boundaries.
    // For a raw disk, always read every destination byte (including zero regions).
    let mut hash = Sha256::new();
    hash.update(b"Elysium indexed 1 MiB chunks v1\0");
    hash.update(size.to_le_bytes());
    visit("checking image contents", size, |at, buffer| {
        if read_nonzero(at, buffer)? {
            hash.update(at.to_le_bytes());
            hash.update(buffer);
        }
        Ok(())
    })?;
    Ok(format!("{:x}", hash.finalize()))
}

// Dirty holes can span most of a reused disk. Bound the list of writes to
// recheck, not the volume size. Never assume discard returns zeroes.
fn check_cleared(raw: &File, pending: &mut Vec<(u64, usize)>, buf: &mut [u8]) -> io::Result<()> {
    if pending.is_empty() {
        return Ok(());
    }
    raw.sync_all()?;
    for (offset, len) in pending.drain(..) {
        raw.read_exact_at(&mut buf[..len], offset)?;
        if has_nonzero_bytes(&buf[..len]) {
            return Err(refused("cleared destination readback differs"));
        }
    }
    Ok(())
}

fn clone_allocated_blocks(disk: &Path, region: Region, destination: &Path) -> io::Result<()> {
    let source = LoopDevice::attach(disk, region.offset, region.bytes, true)?;
    let mut child = Command::new("/usr/sbin/e2image")
        .env("LC_ALL", "C")
        .arg("-ra")
        .arg(source.path())
        .arg(destination)
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    // e2image 1.47 reports some block read errors to stderr but continues and
    // can exit zero. In raw mode without -p only its version banner is expected.
    let mut diagnostic = String::new();
    let read = child
        .stderr
        .take()
        .unwrap()
        .take(4096)
        .read_to_string(&mut diagnostic);
    if read.is_err() || diagnostic.len() == 4096 {
        let _ = child.kill();
    }
    let status = child.wait()?;
    read?;
    verify_clone_output(status, &diagnostic)
}

fn verify_clone_output(status: ExitStatus, diagnostic: &str) -> io::Result<()> {
    let mut lines = diagnostic.lines();
    if status.success()
        && lines.next().is_some_and(|s| s.starts_with("e2image "))
        && lines.next().is_none()
    {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "ext4 recovery copy stopped ({status}): {}",
        diagnostic.trim()
    )))
}

#[cfg(test)]
#[test]
fn rejects_source_read_errors_even_when_e2image_returns_success() {
    use std::os::unix::process::ExitStatusExt;
    let banner = "e2image 1.47.3 (8-Jul-2025)\n";
    assert!(verify_clone_output(ExitStatus::from_raw(0), banner).is_ok());
    let diagnostic =
        format!("{banner}/usr/sbin/e2image: Input/output error error reading block 123\n");
    assert!(verify_clone_output(ExitStatus::from_raw(0), &diagnostic).is_err());
    assert!(verify_clone_output(ExitStatus::from_raw(256), banner).is_err());
}
pub fn install(
    source: &File,
    raw: &File,
    r: Region,
    expected: &str,
    hash_mode: ImageHash,
    volume: &str,
) -> io::Result<()> {
    // Source is independent and immutable. A torn target chunk can be replayed
    // regardless of how far the previous boot reached, including an overlapping move.
    let mut existing = vec![0; CHUNK];
    let mut first_write = true;
    let sparse = matches!(hash_mode, ImageHash::IndexedChunksV1);
    if sparse && source.metadata()?.len() != r.bytes {
        return Err(refused("recovery image length differs"));
    }
    let mut write_chunk = |at: u64, bytes: &[u8]| -> io::Result<()> {
        raw.write_all_at(bytes, r.offset + at)?;
        if first_write {
            raw.sync_data()?;
            first_write = false;
            eprintln!(
                "Elysium maintenance destination write durable: volume={volume}, offset={at}"
            );
        }
        #[cfg(test)]
        super::tests::interrupt_chunk(raw)?;
        Ok(())
    };
    eprintln!(
        "Elysium maintenance installing {volume} ({} MiB).",
        r.bytes >> 20
    );
    let started = Instant::now();
    let mut next = 0;
    let mut deferred = 0u64;
    visit("installing", r.bytes, |at, buf| {
        if sparse && whole_hole(source, &mut next, at, buf.len(), r.bytes)? {
            deferred += buf.len() as u64;
            return Ok(());
        }
        source.read_exact_at(buf, at)?;
        raw.read_exact_at(&mut existing[..buf.len()], r.offset + at)?;
        if existing[..buf.len()] != *buf {
            write_chunk(at, buf)?;
        }
        Ok(())
    })?;
    raw.sync_all()?;
    eprintln!(
        "Elysium maintenance verifying installed {volume}. Checking all {} MiB, including {} MiB of sparse space. Keep power on.",
        r.bytes >> 20,
        deferred >> 20
    );
    let copied = started.elapsed();
    let verifying = Instant::now();
    let actual = if deferred == 0 {
        hash_mode.target(raw, r)?
    } else {
        // Read every target byte after syncing the payload. Most holes are
        // already zero. Clear stale contents only in proven source holes and
        // independently re-read every such write before accepting the digest.
        let mut pending = Vec::new();
        let mut next = 0;
        let digest = indexed_digest(r.bytes, |at, buf| {
            raw.read_exact_at(buf, r.offset + at)?;
            if !has_nonzero_bytes(buf) {
                return Ok(false);
            }
            if !whole_hole(source, &mut next, at, buf.len(), r.bytes)? {
                return Ok(true);
            }
            buf.fill(0);
            write_chunk(at, buf)?;
            pending.push((r.offset + at, buf.len()));
            if pending.len() == 256 {
                check_cleared(raw, &mut pending, &mut existing)?;
            }
            Ok(false)
        })?;
        check_cleared(raw, &mut pending, &mut existing)?;
        digest
    };
    if actual != expected {
        return Err(refused("installed filesystem hash differs"));
    }
    eprintln!(
        "Elysium maintenance {volume} copied in {} s and verified in {} s.",
        copied.as_secs(),
        verifying.elapsed().as_secs()
    );
    Ok(())
}
fn available(path: &Path) -> io::Result<u64> {
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(name(path)?.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let stat = unsafe { stat.assume_init() };
    Ok((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
}
pub fn prepare(
    disk: &Path,
    g: &Geometry,
    i: usize,
    base: &Path,
    fs_meta: &Filesystem,
    scratch_name: &str,
) -> io::Result<(u64, String)> {
    let path = base.join(scratch_name);
    let result = (|| {
        if available(base)? < fs_meta.used.min(8 * 1024 * 1024) {
            return Err(refused("insufficient persistent scratch space"));
        }
        let clone = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        eprintln!(
            "Elysium maintenance copying allocated ext4 blocks for {}.",
            g.roles[i]
        );
        clone_allocated_blocks(disk, g.old[i], &path)?;
        if clone.metadata()?.len() != fs_meta.bytes {
            return Err(refused("copied ext4 image length differs from source"));
        }
        eprintln!(
            "Elysium maintenance checking and sizing the {} recovery image.",
            g.roles[i]
        );
        let target = g.new[i].bytes;
        let expected = filesystem_target(&clone, 0, target)?;
        if target > fs_meta.bytes {
            clone.set_len(target)?;
        }
        fsck(&path, true)?;
        if expected != fs_meta.bytes {
            let status = Command::new("/usr/sbin/resize2fs")
                .arg(&path)
                .arg((target / fs_meta.block).to_string())
                .status()?;
            if !status.success() {
                return Err(io::Error::other(format!("resize2fs returned {status}")));
            }
        }
        clone.set_len(target)?;
        clone.sync_all()?;
        let bounded = Region {
            offset: 0,
            bytes: target,
        };
        if Filesystem::inspect(&clone, bounded, &g.ids[i])?.bytes != expected {
            return Err(refused("prepared ext4 capacity differs"));
        }
        if i < g.root_count() {
            rewrite_slot(&path, bounded, g)?;
        }
        fsck(&path, false)?;
        clone.sync_all()?;
        File::open(base)?.sync_all()?;
        eprintln!("Elysium maintenance hashing prepared {}.", g.roles[i]);
        Ok((target, ImageHash::IndexedChunksV1.recovery(&clone, target)?))
    })();
    if result.is_err() && path.try_exists()? {
        fs::remove_file(&path)?;
        File::open(base)?.sync_all()?;
    }
    result
}

pub fn rewrite_slot(path: &Path, r: Region, g: &Geometry) -> io::Result<()> {
    slot_layout(path, r, g, "clone", LayoutStep::Prepare)?;
    slot_layout(path, r, g, "clone", LayoutStep::Publish)
}

#[derive(Clone, Copy)]
pub enum LayoutStep {
    Prepare,
    Publish,
    Cancel,
}
pub fn slot_layout(
    path: &Path,
    r: Region,
    g: &Geometry,
    id: &str,
    step: LayoutStep,
) -> io::Result<()> {
    // The temporary inode lives in the same directory as the final file and
    // is reserved before any Data sector can be overwritten.
    let root = Mounted::open(path, r, false)?;
    let layout = read_layout(&root.path)?;
    let rewritten = g.layout_for(layout.clone(), true)?;
    let file = layout_file(&root.path)?;
    let dir = file
        .parent()
        .ok_or_else(|| refused("missing slot layout directory"))?;
    let next = dir.join(format!(".ab-layout-{id}.json"));
    if next.try_exists()? {
        let m = fs::symlink_metadata(&next)?;
        if !m.is_file() || m.nlink() != 1 || m.uid() != 0 {
            return Err(refused("invalid prepared layout inode"));
        }
    }
    match step {
        LayoutStep::Prepare if rewritten != layout => {
            let mut bytes = serde_json::to_vec(&rewritten)?;
            let old = fs::metadata(&file)?;
            if old.len() == 4096 && bytes.len() < 4096 {
                bytes.resize(4095, b' ');
                bytes.push(b'\n');
            }
            let mut staged = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&next)?;
            staged.write_all(&bytes)?;
            staged.set_permissions(old.permissions())?;
            staged.sync_all()?;
            File::open(dir)?.sync_all()?;
            if fs::read(&next)? != bytes {
                return Err(refused("reserved layout readback differs"));
            }
        }
        LayoutStep::Publish if rewritten != layout => {
            if serde_json::from_slice::<Value>(&fs::read(&next)?)? != rewritten {
                return Err(refused("reserved layout changed"));
            }
            fs::rename(&next, &file)?;
            File::open(dir)?.sync_all()?;
        }
        LayoutStep::Cancel if next.try_exists()? => {
            fs::remove_file(&next)?;
            File::open(dir)?.sync_all()?;
        }
        _ => {}
    }
    if matches!(step, LayoutStep::Publish) && read_layout(&root.path)? != rewritten {
        return Err(refused("prepared slot layout readback differs"));
    }
    root.finish()
}
pub fn format_scratch(disk: &Path, r: Region) -> io::Result<()> {
    let bounded = LoopDevice::attach(disk, r.offset, r.bytes, false)?;
    // Disable discard outside the copy and avoid a host-specific mke2fs.conf.
    let status = Command::new("/usr/sbin/mke2fs")
        .args([
            "-q",
            "-F",
            "-t",
            "ext4",
            "-m",
            "0",
            "-b",
            "4096",
            "-O",
            "has_journal,extent,64bit,flex_bg",
            "-E",
            "nodiscard,lazy_itable_init=0,lazy_journal_init=0",
            "-L",
            "Elysium-scratch",
        ])
        .arg(bounded.path())
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "temporary ext4 creation returned {status}"
        )));
    }
    Ok(())
}
pub fn erase_scratch(disk: &Path, r: Region) -> io::Result<()> {
    let device = LoopDevice::attach(disk, r.offset, r.bytes, false)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(device.path())?;
    let mut range = [0u64, r.bytes];
    eprintln!(
        "Elysium maintenance clearing {} MiB of temporary disk space. Keep power on.",
        r.bytes >> 20
    );
    if unsafe { libc::ioctl(file.as_raw_fd(), 0x127fu32 as _, range.as_mut_ptr()) } < 0 {
        let zero = vec![0; CHUNK];
        visit("clearing temporary storage", r.bytes, |offset, buf| {
            file.read_exact_at(buf, offset)?;
            if buf.iter().any(|v| *v != 0) {
                file.write_all_at(&zero[..buf.len()], offset)?;
            }
            Ok(())
        })?;
    }
    file.sync_all()
}
