//! Publish only authenticated application code. No uploader-supplied paths, commands,
//! permissions or service operations. Activation and rollback are local to this app.
use super::{app_release::Release, app_services, app_update, boot_mode, check_directory_chain};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    ffi::CString,
    fs::{self, DirBuilder, File, OpenOptions, Permissions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, &'static str>;
const FAILED: &str = "install_failed";
const INVALID: &str = "invalid_payload";
const SPACE: &str = "insufficient_space";
const MIB: usize = 1024 * 1024;
const WORLD: &str = "usr/lib/elysium/world/world-core";
const CHAT: &str = "usr/lib/elysium-chat";
const ATTRIBUTE: &std::ffi::CStr = c"user.elysium.app";
const SLOT: &str = "slot";

// Legacy patch packages and their persisted generations use this exact list.
pub(crate) const CHAT_MODULES: &[&str] = &[
    "chat_archive.py",
    "chat_behavior.py",
    "chat_bili.py",
    "chat_bili_discovery.py",
    "chat_bili_feedback.py",
    "chat_bili_fish.py",
    "chat_bili_fish_actions.py",
    "chat_bili_fish_diary.py",
    "chat_bili_fish_model.py",
    "chat_bili_fish_publish.py",
    "chat_bili_frames.py",
    "chat_bili_material.py",
    "chat_bili_media_range.py",
    "chat_bili_publish_client.py",
    "chat_context.py",
    "chat_fish.py",
    "chat_fish_persona.py",
    "chat_fish_relay.py",
    "chat_library.py",
    "chat_media.py",
    "chat_owner.py",
    "chat_social.py",
    "chat_turn_tools.py",
    "chat_web.py",
    "chat_x_feed.py",
    "chat_x_fish_diary.py",
    "chat_x_fish_gateway.py",
    "chat_x_fish_schedule.py",
    "chat_x_overview.py",
];

// Inspect the file without launching it. A static musl PIE may have PT_DYNAMIC
// for relocations but must not need an interpreter or shared libraries.
pub(super) fn world_elf(data: &[u8]) -> bool {
    fn u16_at(bytes: &[u8], i: usize) -> u16 {
        u16::from_le_bytes(bytes[i..i + 2].try_into().unwrap())
    }
    fn u32_at(bytes: &[u8], i: usize) -> u32 {
        u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap())
    }
    fn u64_at(bytes: &[u8], i: usize) -> u64 {
        u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap())
    }
    if !(64..=64 * MIB).contains(&data.len())
        || !data.starts_with(b"\x7fELF\x02\x01\x01")
        || !matches!(u16_at(data, 16), 2 | 3)
        || u16_at(data, 18) != 62
        || u32_at(data, 20) != 1
        || u16_at(data, 52) != 64
        || u16_at(data, 54) != 56
    {
        return false;
    }
    let entry = u64_at(data, 24);
    let offset = u64_at(data, 32);
    let count = u16_at(data, 56);
    if !(1..=128).contains(&count)
        || offset < 64
        || offset.saturating_add(56 * u64::from(count)) > data.len() as u64
    {
        return false;
    }
    let mut executable = false;
    for ph in data[offset as usize..]
        .chunks_exact(56)
        .take(count as usize)
    {
        let start = u64_at(ph, 8);
        let size = u64_at(ph, 32);
        if start.saturating_add(size) > data.len() as u64 {
            return false;
        }
        match u32_at(ph, 0) {
            1 => {
                if size > u64_at(ph, 40) {
                    return false;
                }
                executable |= u32_at(ph, 4) & 1 != 0
                    && entry.checked_sub(u64_at(ph, 16)).is_some_and(|v| v < size);
            }
            2 => {
                if !size.is_multiple_of(16) {
                    return false;
                }
                let mut terminated = false;
                for tag in data[start as usize..(start + size) as usize].chunks_exact(16) {
                    match u64_at(tag, 0) {
                        0 => {
                            terminated = true;
                            break;
                        }
                        1 => return false,
                        _ => {}
                    }
                }
                if !terminated {
                    return false;
                }
            }
            3 => return false,
            _ => {}
        }
    }
    executable
}

// Keep byte ranges into the owned payload so moving a job to the installation
// queue requires neither copying the module bodies nor reparsing the archive.
type ModuleIndex = BTreeMap<String, std::ops::Range<usize>>;

// Full Chat generations own flat Python modules only. Never allow archive
// paths, interpreter hooks, privileged launchers, the vault or native tools.
const CHAT_RUNTIME: &str = "chat_app_runtime.py";
const CHAT_ENTRYPOINTS: [&str; 3] = [CHAT_RUNTIME, "worker.py", "chat_bili_daemon.py"];

fn chat_source(name: &str) -> bool {
    name == "worker.py"
        || (name != "chat_credential_vault.py"
            && name
                .strip_prefix("chat_")
                .and_then(|s| s.strip_suffix(".py"))
                .is_some_and(|s| {
                    (1..=80).contains(&s.len())
                        && s.bytes()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
                }))
}

fn complete_chat<T>(files: &BTreeMap<String, T>) -> bool {
    CHAT_ENTRYPOINTS
        .iter()
        .all(|name| files.contains_key(*name))
}

fn chat_sources(path: &Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(path).map_err(failure)? {
        let entry = entry.map_err(failure)?;
        let name = entry.file_name().into_string().map_err(|_| FAILED)?;
        if chat_source(&name) {
            open_code(&entry.path(), false)?;
            names.push(name);
        }
    }
    names.sort_unstable();
    Ok(names)
}

// Examine physical USTAR records, not a high-level unpacker's normalized names.
// This also refuses PAX extensions, GNU long paths, links and a second archive.
fn modules(mut tar: &[u8]) -> Result<ModuleIndex> {
    let total = tar.len();
    if tar.len() > 16 * MIB || !tar.len().is_multiple_of(512) {
        return Err(INVALID);
    }
    let mut files = BTreeMap::new();
    while tar.len() >= 1024 {
        let block = &tar[..512];
        if block == [0; 512] {
            return if !files.is_empty()
                && tar.iter().all(|&v| v == 0)
                && (complete_chat(&files)
                    || files.keys().all(|n| CHAT_MODULES.contains(&n.as_str())))
            {
                Ok(files)
            } else {
                Err(INVALID)
            };
        }
        let header = tar::Header::from_byte_slice(block);
        let raw = header.as_ustar().ok_or(INVALID)?;
        let checksum = block[..148]
            .iter()
            .chain(&block[156..])
            .fold(8 * 32u32, |sum, &v| sum + u32::from(v));
        if header.cksum().ok() != Some(checksum)
            || !matches!(raw.typeflag[0], 0 | b'0')
            || raw.linkname != [0; 100]
            || raw.prefix != [0; 155]
            || raw.size[0] & 0x80 != 0
        {
            return Err(INVALID);
        }
        let end = raw.name.iter().position(|&c| c == 0).ok_or(INVALID)?;
        let name = std::str::from_utf8(&raw.name[..end]).map_err(|_| INVALID)?;
        let size = header.entry_size().map_err(|_| INVALID)?;
        if raw.name[end..].iter().any(|&c| c != 0)
            || !chat_source(name)
            || files.len() >= 512
            || !(1..=MIB as u64).contains(&size)
        {
            return Err(INVALID);
        }
        let size = size as usize;
        let next = 512 + size.next_multiple_of(512);
        if next > tar.len() || tar[512 + size..next].iter().any(|&c| c != 0) {
            return Err(INVALID);
        }
        let start = total - tar.len() + 512;
        let body = &tar[512..512 + size];
        if body.contains(&0)
            || std::str::from_utf8(body).is_err()
            || files.insert(name.to_owned(), start..start + size).is_some()
        {
            return Err(INVALID);
        }
        tar = &tar[next..];
    }
    Err(INVALID)
}

fn failure(error: io::Error) -> &'static str {
    match error.raw_os_error() {
        Some(libc::ENOSPC | libc::EDQUOT) => SPACE,
        Some(libc::EBUSY | libc::ETXTBSY) => "app_busy",
        _ => FAILED,
    }
}

fn target(root: &Path, app: &str) -> Result<PathBuf> {
    let relative = Path::new(match app {
        "chat" => CHAT,
        "world" => WORLD,
        _ => return Err(INVALID),
    });
    check_directory_chain(root, relative.parent().unwrap()).map_err(failure)?;
    Ok(root.join(relative))
}

fn open_code(path: &Path, directory: bool) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(failure)?;
    let meta = file.metadata().map_err(failure)?;
    if meta.uid() != unsafe { libc::geteuid() }
        || meta.gid() != unsafe { libc::getegid() }
        || meta.mode() & 0o7022 != 0
        || !(if directory {
            meta.is_dir()
        } else {
            meta.is_file()
        })
    {
        return Err(FAILED);
    }
    Ok(file)
}

#[path = "app_store.rs"]
pub(super) mod store;

// The inode commits the generation together with its runtime files. The OS
// counter describes the activation environment, never the application version.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Receipt {
    app: String,
    os: u64,
    counter: u64,
    version: String,
    boot: String,
    // A legacy or interrupted install is pending until activation or a later boot.
    #[serde(default)]
    activated: bool,
    #[serde(default)]
    generation: Option<String>,
    #[serde(default)]
    builtin: bool,
}

fn read_receipt(file: &File) -> Result<Option<Receipt>> {
    let mut buf = [0u8; 1024];
    let n = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            ATTRIBUTE.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if n < 0 {
        return if io::Error::last_os_error().raw_os_error() == Some(libc::ENODATA) {
            Ok(None)
        } else {
            Err(FAILED)
        };
    }
    let receipt: Receipt = serde_json::from_slice(&buf[..n as usize]).map_err(|_| FAILED)?;
    if !boot_mode::valid_boot_id(&receipt.boot)
        || receipt.counter == 0
        || receipt.version.is_empty()
    {
        return Err(FAILED);
    }
    Ok(Some(receipt))
}

fn seal(file: &File, receipt: &Receipt, flags: libc::c_int) -> Result<()> {
    let bytes = serde_json::to_vec(receipt).map_err(|_| FAILED)?;
    if unsafe {
        libc::fsetxattr(
            file.as_raw_fd(),
            ATTRIBUTE.as_ptr(),
            bytes.as_ptr().cast(),
            bytes.len(),
            flags,
        )
    } != 0
    {
        return Err(failure(io::Error::last_os_error()));
    }
    file.sync_all().map_err(failure)
}

fn current(path: &Path, app: &str, os: u64, boot: &str) -> Result<Option<(u64, String, bool)>> {
    let Some(receipt) = read_receipt(&open_code(path, app == "chat")?)? else {
        return Ok(None);
    };
    if receipt.app != app {
        return Err(FAILED);
    }
    if receipt.builtin {
        return Ok(None);
    }
    if receipt.os != os && receipt.generation.is_none() {
        return Err("app_state_unavailable");
    }
    let version =
        if receipt.os == 1276 && receipt.counter == 1 && receipt.version == "1.0.0-r1276.1" {
            "1.0.0".to_string()
        } else {
            receipt.version
        };
    Ok(Some((
        receipt.counter,
        version,
        !receipt.activated && receipt.boot == boot,
    )))
}

pub(crate) fn installed(app: &str, os: u64) -> Result<Option<(u64, String, bool)>> {
    let path = target(Path::new("/"), app)?;
    current(&path, app, os, &boot_mode::boot_id().map_err(failure)?)
}

// A new boot can clear the compatibility restart flag, but it cannot
// attest that the previous process completed its activation checks.
pub(crate) fn completion(app: &str, os: u64) -> Result<Option<(u64, String, bool)>> {
    let path = target(Path::new("/"), app)?;
    let Some(receipt) = read_receipt(&open_code(&path, app == "chat")?)? else {
        return Ok(None);
    };
    if receipt.app != app || receipt.os != os {
        return Err("install_interrupted");
    }
    if !receipt.activated && receipt.boot != boot_mode::boot_id().map_err(failure)? {
        return Err("install_interrupted");
    }
    Ok(Some((receipt.counter, receipt.version, !receipt.activated)))
}

fn write_code(path: &Path, body: &[u8], mode: u32) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(failure)?;
    file.write_all(body).map_err(failure)?;
    file.set_permissions(Permissions::from_mode(mode & 0o777))
        .map_err(failure)?;
    file.sync_all().map_err(failure)
}

// A release may advance the signed version without changing any code. Compare
// every selected byte, including the final length, before skipping a restart.
fn matches_code(mut file: &File, body: &[u8]) -> Result<bool> {
    if file.metadata().map_err(failure)?.len() != body.len() as u64 {
        return Ok(false);
    }
    let mut buf = [0; 32 * 1024];
    for part in body.chunks(buf.len()) {
        file.read_exact(&mut buf[..part.len()]).map_err(failure)?;
        if &buf[..part.len()] != part {
            return Ok(false);
        }
    }
    Ok(file.read(&mut buf[..1]).map_err(failure)? == 0)
}

fn unchanged(path: &Path, active: &File, payload: &[u8], files: &ModuleIndex) -> Result<bool> {
    if files.is_empty() {
        if active.metadata().map_err(failure)?.mode() & 0o111 == 0 {
            return Err(FAILED);
        }
        return matches_code(active, payload);
    }
    if complete_chat(files) && !chat_sources(path)?.iter().eq(files.keys()) {
        return Ok(false);
    }
    for (name, range) in files {
        let file = open_code(&path.join(name), false)?;
        if !matches_code(&file, &payload[range.clone()])? {
            return Ok(false);
        }
    }
    Ok(true)
}

// One atomic xattr write, with no provisional activation and no code exchange.
// On a failed sync/readback restore the prior receipt, including a factory inode.
fn confirm_unchanged(file: &File, mut receipt: Receipt) -> Result<()> {
    let previous = read_receipt(file)?;
    let flags = if previous.is_some() {
        libc::XATTR_REPLACE
    } else {
        libc::XATTR_CREATE
    };
    receipt.activated = true;
    let result = seal(file, &receipt, flags).and_then(|_| {
        (read_receipt(file)?.as_ref() == Some(&receipt))
            .then_some(())
            .ok_or(FAILED)
    });
    if let Err(reason) = result {
        let current = read_receipt(file).map_err(|_| "rollback_failed")?;
        if current == previous {
            return Err(reason);
        }
        if current.as_ref() != Some(&receipt) {
            return Err("rollback_failed");
        }
        if let Some(ref old) = previous {
            seal(file, old, libc::XATTR_REPLACE).map_err(|_| "rollback_failed")?;
        } else if unsafe { libc::fremovexattr(file.as_raw_fd(), ATTRIBUTE.as_ptr()) } != 0
            || file.sync_all().is_err()
        {
            return Err("rollback_failed");
        }
        if read_receipt(file).ok() != Some(previous) {
            return Err("rollback_failed");
        }
        return Err(reason);
    }
    Ok(())
}

fn stage_chat(old: &Path, new: &Path, payload: &[u8], mut files: ModuleIndex) -> Result<()> {
    let old_dir = open_code(old, true)?;
    let full = complete_chat(&files);
    DirBuilder::new().mode(0o700).create(new).map_err(failure)?;
    for entry in fs::read_dir(old).map_err(failure)? {
        let entry = entry.map_err(failure)?;
        let name = entry.file_name();
        let name = name.to_str().ok_or(FAILED)?;
        let src = entry.path();
        let dest = new.join(name);
        let meta = fs::symlink_metadata(&src).map_err(failure)?;
        if meta.uid() != unsafe { libc::geteuid() } {
            return Err(FAILED);
        }
        if let Some(range) = files.remove(name) {
            if !meta.is_file()
                || meta.mode() & 0o7022 != 0
                || meta.gid() != unsafe { libc::getegid() }
            {
                return Err(FAILED);
            }
            write_code(&dest, &payload[range], meta.mode())?;
        } else if full && chat_source(name) {
            // Omitted modules are retired in this generation only.
            open_code(&src, false)?;
        } else if meta.is_symlink() {
            // Preserve the link text. Never open its target or apply metadata to it.
            std::os::unix::fs::symlink(fs::read_link(&src).map_err(failure)?, &dest)
                .map_err(failure)?;
        } else if meta.is_file() && meta.mode() & 0o022 == 0 {
            // Reuse the 117 MiB browser and other unchanged assets without chmod.
            fs::hard_link(&src, &dest).map_err(failure)?;
        } else {
            return Err(FAILED);
        }
    }
    if !full && !files.is_empty() {
        return Err(INVALID);
    }
    for (name, range) in files {
        write_code(&new.join(name), &payload[range], 0o644)?;
    }
    fs::set_permissions(new, old_dir.metadata().map_err(failure)?.permissions()).map_err(failure)
}

// Only the private slot, never a pathname supplied in a release. Do not recurse
// or follow links, even during recovery after interruption.
fn discard_slot(path: &Path, chat: bool) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(failure(error)),
    };
    if chat && meta.is_dir() {
        open_code(path, true)?;
        for item in fs::read_dir(path).map_err(failure)? {
            let item = item.map_err(failure)?;
            let ty = item.file_type().map_err(failure)?;
            if !ty.is_file() && !ty.is_symlink() {
                return Err(FAILED);
            }
            fs::remove_file(item.path()).map_err(failure)?;
        }
        fs::remove_dir(path).map_err(failure)
    } else if !chat && meta.is_file() {
        fs::remove_file(path).map_err(failure)
    } else {
        Err(FAILED)
    }
}

fn publish(
    parent: &File,
    name: &str,
    stage: &File,
    check: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let name = CString::new(name).map_err(|_| FAILED)?;
    let exchange = || {
        if unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                parent.as_raw_fd(),
                name.as_ptr(),
                stage.as_raw_fd(),
                c"slot".as_ptr(),
                libc::RENAME_EXCHANGE,
            )
        } != 0
        {
            return Err(failure(io::Error::last_os_error()));
        }
        Ok(())
    };
    let sync = || {
        parent
            .sync_all()
            .and_then(|_| stage.sync_all())
            .map_err(failure)
    };
    exchange()?;
    if let Err(reason) = sync().and_then(|_| check()) {
        exchange()
            .and_then(|_| sync())
            .map_err(|_| "rollback_failed")?;
        return Err(reason);
    }
    Ok(())
}

// Keep the signed descriptor bound to the exact bytes checked by the worker.
// A queued job cannot swap the descriptor, mutate the payload or supply paths.
pub(crate) struct Verified {
    release: Release,
    payload: Vec<u8>,
    files: ModuleIndex,
}

pub(crate) fn verify(release: &Release, payload: Vec<u8>) -> Result<Verified> {
    let payload = super::app_release::checked_payload(release, payload)?;
    let files = match release.app.as_str() {
        "chat" => modules(&payload)?,
        "world" if world_elf(&payload) => BTreeMap::new(),
        _ => return Err(INVALID),
    };
    if complete_chat(&files) && release.min_os < 1295 {
        return Err(INVALID);
    }
    Ok(Verified {
        release: release.clone(),
        payload,
        files,
    })
}

fn install_at(
    root: &Path,
    verified: Verified,
    os: u64,
    boot: String,
    services: &app_services::Services,
) -> Result<()> {
    let Verified {
        release,
        payload,
        files,
    } = verified;
    let chat = release.app == "chat";
    let path = target(root, &release.app)?;
    if chat && !complete_chat(&files) && path.join(CHAT_RUNTIME).try_exists().map_err(failure)? {
        return Err(INVALID);
    }
    let installed = current(&path, &release.app, os, &boot)?;
    if !app_update::selectable(&installed, &release, None)? {
        return Err("release_changed");
    }
    let mut receipt = Receipt {
        app: release.app.clone(),
        os,
        counter: release.counter,
        version: release.version.clone(),
        boot,
        activated: false,
        generation: None,
        builtin: false,
    };
    if root == Path::new("/") {
        // Persist first. A failed activation leaves the previous inode, receipt
        // and generation paired. No mutable "latest" pointer can race rollback.
        receipt.generation = Some(store::stage_install(&path, &receipt, &payload, &files)?);
    }
    let active = open_code(&path, chat)?;
    if unchanged(&path, &active, &payload, &files)? {
        return confirm_unchanged(&active, receipt);
    }
    let parent_path = path.parent().ok_or(FAILED)?;
    let parent = File::open(parent_path).map_err(failure)?;
    let stage_path = parent_path.join(if chat {
        ".elysium-chat-update"
    } else {
        ".world-core-update"
    });
    match DirBuilder::new().mode(0o700).create(&stage_path) {
        Ok(()) => parent.sync_all().map_err(failure)?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(failure(error)),
    }
    let stage = open_code(&stage_path, true)?;
    let slot = stage_path.join(SLOT);
    let info = stage.metadata().map_err(failure)?;
    if info.mode() & 0o777 != 0o700 || info.dev() != parent.metadata().map_err(failure)?.dev() {
        return Err(FAILED);
    }
    discard_slot(&slot, chat)?;
    let volume = crate::package_transaction_budget::observe(&stage).map_err(|_| FAILED)?;
    let inodes = files.len() as u64 + 4;
    if volume.available_bytes < release.bytes + inodes * volume.allocation_unit + (2 * MIB) as u64
        || volume.available_inodes < inodes
    {
        return Err(SPACE);
    }
    let result = (|| {
        if chat {
            stage_chat(&path, &slot, &payload, files)?;
        } else {
            let original = open_code(&path, false)?.metadata().map_err(failure)?;
            if original.mode() & 0o111 == 0 {
                return Err(FAILED);
            }
            write_code(&slot, &payload, original.mode())?;
        }
        let candidate = open_code(&slot, chat)?;
        seal(&candidate, &receipt, libc::XATTR_CREATE)?;
        stage.sync_all().map_err(failure)?;
        let name = path.file_name().and_then(|v| v.to_str()).ok_or(FAILED)?;
        let mut activating = false;
        let published = publish(&parent, name, &stage, || {
            let active = open_code(&path, chat)?;
            if active.metadata().map_err(failure)?.ino()
                != candidate.metadata().map_err(failure)?.ino()
                || read_receipt(&active)?.as_ref() != Some(&receipt)
            {
                return Err(FAILED);
            }
            activating = true;
            services.activate()?;
            receipt.activated = true;
            seal(&active, &receipt, libc::XATTR_REPLACE)?;
            if read_receipt(&active)?.as_ref() != Some(&receipt) {
                return Err(FAILED);
            }
            Ok(())
        });
        // publish has already put the old inode and its receipt back. Never
        // start services on an unknown tree if the exchange itself failed.
        if activating && published.is_err() && published != Err("rollback_failed") {
            services.restore().map_err(|_| "service_restore_failed")?;
        }
        published
    })();
    // Keep the previous Chat directory intact for old bind mounts until the
    // next update. A failed rollback keeps both slots for diagnosis.
    if !matches!(result, Err("rollback_failed" | "service_restore_failed"))
        && (result.is_err() || !chat)
    {
        let _ = discard_slot(&slot, chat);
        let _ = stage.sync_all();
    }
    result
}

pub(crate) fn install(verified: Verified, os: u64) -> Result<()> {
    let services = app_services::prepare(&verified.release.app)?;
    install_at(
        Path::new("/"),
        verified,
        os,
        boot_mode::boot_id().map_err(failure)?,
        &services,
    )
}

#[cfg(test)]
#[path = "app_install_tests.rs"]
mod tests;
