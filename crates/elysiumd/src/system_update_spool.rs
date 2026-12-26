//! One authenticated, verified upload at a time on the installed Data volume.
use super::*;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};

const READY: &str = "candidate.elyupd";
const PARTIAL: &str = ".incoming.elyupd";
const RESERVED_BYTES: u64 = 16 * 1024 * 1024;
static DOWNLOAD_TOTAL: AtomicU64 = AtomicU64::new(0);

pub(super) struct DownloadProgress;

impl Drop for DownloadProgress {
    fn drop(&mut self) {
        DOWNLOAD_TOTAL.store(0, Ordering::Release);
    }
}

pub(super) fn track_download(total: u64) -> DownloadProgress {
    DOWNLOAD_TOTAL.store(total, Ordering::Release);
    DownloadProgress
}

pub(crate) fn download_progress() -> Option<(u64, u64)> {
    let total = DOWNLOAD_TOTAL.load(Ordering::Acquire);
    if total == 0 {
        return None;
    }
    let directory = Path::new(data::DATA_ROOT).join("system-update");
    let received = match fs::metadata(directory.join(PARTIAL)) {
        Ok(meta) => meta.len().min(total),
        Err(_) if fs::metadata(directory.join(READY)).is_ok() => total,
        Err(_) => 0,
    };
    Some((received, total))
}

#[derive(Debug)]
pub(crate) enum UploadError {
    Busy,
    Exists,
    InsufficientSpace,
    InvalidBundle,
    Interrupted,
    StorageUnavailable,
    Authorization(crate::auth::AuthHttpResponse),
}

struct Storage {
    path: PathBuf,
    directory: File,
    layout: String,
}

impl Storage {
    fn lock() -> Result<Self, UploadError> {
        let open = || -> io::Result<Self> {
            let layout: Layout = json_file(Path::new("/etc/elysium/ab-layout.json"))?;
            if layout.partition_names().is_err() {
                return Err(refused("unexpected update storage layout"));
            }
            let active = slot_from_cmdline(&fs::read_to_string("/proc/cmdline")?, &layout)?;
            let mounts = mounted_devices(&fs::read_to_string("/proc/self/mountinfo")?)?;
            let (paths, _) = partition_paths(&layout, &active, &mounts)?;
            let device = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&paths["data"])?;
            let root = Path::new(data::DATA_ROOT);
            data::validate_mount(root, &device, &device_key(&device)?)?;
            let path = root.join("system-update");
            let directory = crate::package_candidate_resources::open_directory(&path)?;
            let meta = directory.metadata()?;
            if meta.dev() != device.metadata()?.rdev() || meta.mode() & 0o7777 != 0o700 {
                return Err(refused(
                    "update storage is not private on the installed Data volume",
                ));
            }
            if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { path, directory, layout:layout.layout })
        };
        open().map_err(|error| {
            if error.kind() == io::ErrorKind::WouldBlock {
                UploadError::Busy
            } else {
                UploadError::StorageUnavailable
            }
        })
    }

    fn free_bytes(&self) -> io::Result<u64> {
        let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::fstatvfs(self.directory.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let stat = unsafe { stat.assume_init() };
        Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
    }

    fn file_exists(&self, name: &str) -> Result<bool, UploadError> {
        match fs::symlink_metadata(self.path.join(name)) {
            Ok(meta)
                if meta.is_file()
                    && meta.uid() == 0
                    && meta.nlink() == 1
                    && meta.mode() & 0o7777 == 0o600
                    && meta.dev() == self.directory.metadata().map_err(storage_error)?.dev() =>
            {
                Ok(true)
            }
            Ok(_) => Err(UploadError::StorageUnavailable),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(UploadError::StorageUnavailable),
        }
    }

    fn clear_partial(&self) -> Result<(), UploadError> {
        if self.file_exists(PARTIAL)? {
            fs::remove_file(self.path.join(PARTIAL)).map_err(storage_error)?;
            self.directory.sync_all().map_err(storage_error)?;
        }
        Ok(())
    }
    fn ensure_mutable(&self) -> Result<(), UploadError> {
        if self.layout == SINGLE_LAYOUT && Path::new(STATE).join("prepared.json").try_exists().map_err(storage_error)? {
            let record: PreparedUpdate = json_file(&Path::new(STATE).join("prepared.json")).map_err(storage_error)?;
            if record.phase != "confirmed" {return Err(UploadError::Busy);}
        }
        Ok(())
    }
}

fn storage_error(error: io::Error) -> UploadError {
    if error.raw_os_error() == Some(libc::ENOSPC) {
        UploadError::InsufficientSpace
    } else {
        UploadError::StorageUnavailable
    }
}

fn ensure_staged_bundle_can_be_replaced(
    file: File,
    key: &[u8; 32],
    installed_counter: u64,
    layout: &str,
) -> Result<(), UploadError> {
    let (manifest, _) = bundle::inspect_header(
        file,
        key,
        &UpdatePolicy {
            installed_counter: 0,
            allow_development: true,
        },
    )
    .map_err(|_| UploadError::InvalidBundle)?;
    if manifest.layout == layout && manifest.release_counter > installed_counter {
        return Err(UploadError::Exists);
    }
    Ok(())
}

pub(crate) fn stage_upload(
    length: u64,
    read_body: impl FnOnce(&mut File) -> Result<(), UploadError>,
    reauthorize: impl FnOnce() -> Result<(), crate::auth::AuthHttpResponse>,
) -> Result<serde_json::Value, UploadError> {
    stage_selected(length, None, read_body, reauthorize)
}

pub(super) fn stage_selected(
    length: u64,
    selected_manifest: Option<&str>,
    read_body: impl FnOnce(&mut File) -> Result<(), UploadError>,
    reauthorize: impl FnOnce() -> Result<(), crate::auth::AuthHttpResponse>,
) -> Result<serde_json::Value, UploadError> {
    if length == 0 || length > bundle::MAX_IMAGE_BYTES {
        return Err(UploadError::InvalidBundle);
    }
    let storage = Storage::lock()?;
    storage.ensure_mutable()?;
    storage.clear_partial()?;
    let policy: InstalledPolicy =
        json_file(&Path::new(STATE).join("policy.json")).map_err(storage_error)?;
    if policy.schema_version != 1 || !policy.development || policy.release_counter == 0 {
        return Err(UploadError::StorageUnavailable);
    }
    let key: [u8; 32] = trusted_file(&Path::new(STATE).join("public-key.bin"), 32)
        .map_err(storage_error)?
        .try_into()
        .map_err(|_| UploadError::StorageUnavailable)?;
    let is_image_upload = length >= bundle::MIN_IMAGE_BYTES && selected_manifest.is_none();
    if storage.file_exists(READY)? && !is_image_upload && selected_manifest.is_none() {
        // A layout conversion or CLI install can leave behind an obsolete
        // browser upload. Keep it until the new upload is fully verified.
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(storage.path.join(READY))
            .map_err(storage_error)?;
        ensure_staged_bundle_can_be_replaced(
            file,
            &key,
            policy.release_counter,
            &storage.layout,
        )?;
    }
    // HTTP uploads store zero blocks as holes and enforce the reserve while
    // writing. The remote downloader writes a dense file and needs its full size.
    let required_bytes = if selected_manifest.is_some() {
        length
    } else {
        length.min(64 * 1024 * 1024)
    };
    // The single-slot installer stages a complete candidate on Data before
    // reboot. Keep that space available even for sparse browser uploads.
    let reserve = if storage.layout == SINGLE_LAYOUT { ROOT_BYTES } else { 0 };
    if storage.free_bytes().map_err(storage_error)? < required_bytes.saturating_add(RESERVED_BYTES).saturating_add(reserve)
    {
        return Err(UploadError::InsufficientSpace);
    }
    let partial = storage.path.join(PARTIAL);
    let mut output = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&partial)
        .map_err(storage_error)?;
    let result = (|| {
        read_body(&mut output)?;
        if output.metadata().map_err(storage_error)?.len() != length {
            return Err(UploadError::Interrupted);
        }
        let held = output.metadata().map_err(storage_error)?;
        let named = fs::symlink_metadata(&partial).map_err(storage_error)?;
        if !named.is_file()
            || named.uid() != 0
            || named.nlink() != 1
            || named.mode() & 0o7777 != 0o600
            || (held.dev(), held.ino()) != (named.dev(), named.ino())
        {
            return Err(UploadError::StorageUnavailable);
        }
        output.sync_all().map_err(storage_error)?;
        let verified = bundle::verify(
            output,
            &key,
            &UpdatePolicy {
                installed_counter: policy.release_counter,
                allow_development: true,
            },
        )
        .map_err(|_| UploadError::InvalidBundle)?;
        if storage.layout != verified.manifest().layout || is_image_upload != verified.is_system_image()
            || selected_manifest.is_some_and(|digest| digest != verified.manifest_sha256())
        {
            return Err(UploadError::InvalidBundle);
        }
        if storage.free_bytes().map_err(storage_error)? < reserve + RESERVED_BYTES {
            return Err(UploadError::InsufficientSpace);
        }
        reauthorize().map_err(UploadError::Authorization)?;
        fs::rename(&partial, storage.path.join(READY)).map_err(storage_error)?;
        storage.directory.sync_all().map_err(storage_error)?;
        Ok(serde_json::json!({
            "schemaVersion": 1,
            "status": "staged",
            "version": verified.manifest().version,
            "releaseCounter": verified.manifest().release_counter.to_string(),
            "manifestSha256": verified.manifest_sha256(),
            "bytes": length
        }))
    })();
    if result.is_err() {
        let _ = storage.clear_partial();
    }
    result
}

pub(crate) fn discard_upload() -> Result<(), UploadError> {
    let storage = Storage::lock()?;
    storage.ensure_mutable()?;
    storage.clear_partial()?;
    if storage.file_exists(READY)? {
        fs::remove_file(storage.path.join(READY)).map_err(storage_error)?;
        storage.directory.sync_all().map_err(storage_error)?;
    }
    Ok(())
}

pub(crate) fn prepare_staged(
    expected_manifest: &str,
    recovery_point: Option<&str>,
) -> io::Result<PreparedUpdate> {
    let storage =
        Storage::lock().map_err(|_| refused("staged update storage is busy or unavailable"))?;
    if !storage
        .file_exists(READY)
        .map_err(|_| refused("staged update is unreadable"))?
    {
        return Err(refused("no verified update is staged"));
    }
    prepare_with_settings(
        &storage.path.join(READY),
        Some(expected_manifest),
        recovery_point,
    )
}

pub(crate) fn staged_status() -> Result<Option<serde_json::Value>, UploadError> {
    let storage = Storage::lock()?;
    if !storage.file_exists(READY)? {
        return Ok(None);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(storage.path.join(READY))
        .map_err(storage_error)?;
    let length = file.metadata().map_err(storage_error)?.len();
    let policy: InstalledPolicy =
        json_file(&Path::new(STATE).join("policy.json")).map_err(storage_error)?;
    let key: [u8; 32] = trusted_file(&Path::new(STATE).join("public-key.bin"), 32)
        .map_err(storage_error)?
        .try_into()
        .map_err(|_| UploadError::StorageUnavailable)?;
    let (manifest, digest) = bundle::inspect_header(
        file,
        &key,
        &UpdatePolicy {
            installed_counter: 0,
            allow_development: true,
        },
    )
    .map_err(|_| UploadError::InvalidBundle)?;
    if manifest.layout != storage.layout { return Ok(None); }
    Ok(Some(serde_json::json!({
        "schemaVersion": 1,
        "status": "staged",
        "version": manifest.version,
        "releaseCounter": manifest.release_counter.to_string(),
        "manifestSha256": digest,
        "bytes": length,
        "canPrepare": manifest.release_counter > policy.release_counter
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn a_signed_browser_upload_older_than_the_running_system_does_not_block_a_new_upload() {
        let signer = SigningKey::from_bytes(&[65; 32]);
        let key = signer.verifying_key().to_bytes();
        let manifest = bundle::UpdateManifest {
            schema_version: 1,
            application_api: None,
            product: "Elysium OS".into(),
            architecture: "x86_64".into(),
            layout: SINGLE_LAYOUT.into(),
            version: "0.1.0-r1199".into(),
            release_counter: 1199,
            configuration_schema: bundle::CONFIGURATION_SCHEMA,
            development: true,
            key_id: bundle::hex_sha256(&key),
            kernel: bundle::Payload {
                bytes: 1,
                sha256: "a".repeat(64),
            },
            rootfs: bundle::Payload {
                bytes: bundle::ROOT_BYTES,
                sha256: "b".repeat(64),
            },
        };
        let encoded = serde_json::to_vec(&manifest).unwrap();
        let mut message = bundle::SIGNING_DOMAIN.to_vec();
        message.extend_from_slice(&encoded);
        let mut header = bundle::MAGIC.to_vec();
        header.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        header.extend_from_slice(&signer.sign(&message).to_bytes());
        header.extend_from_slice(&encoded);

        let path = std::env::temp_dir().join(format!("elysium-old-upload-{}", std::process::id()));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        let size = header.len() as u64 + manifest.kernel.bytes + manifest.rootfs.bytes;
        file.write_all(&header).unwrap();
        file.set_len(size).unwrap();
        let open = || File::open(&path).unwrap();

        assert!(ensure_staged_bundle_can_be_replaced(open(), &key, 1200, SINGLE_LAYOUT).is_ok());
        assert!(ensure_staged_bundle_can_be_replaced(open(), &key, 1199, SINGLE_LAYOUT).is_ok());
        assert!(matches!(
            ensure_staged_bundle_can_be_replaced(open(), &key, 1198, SINGLE_LAYOUT),
            Err(UploadError::Exists)
        ));
        assert!(
            ensure_staged_bundle_can_be_replaced(open(), &key, 1198, "elysium-ab-v1-development")
                .is_ok()
        );
        assert!(matches!(
            ensure_staged_bundle_can_be_replaced(open(), &[0; 32], 1200, SINGLE_LAYOUT),
            Err(UploadError::InvalidBundle)
        ));
        let mut original = vec![0; header.len()];
        open().read_exact(&mut original).unwrap();
        assert_eq!(header, original);
        assert_eq!(open().metadata().unwrap().len(), size);
        fs::remove_file(path).unwrap();
    }
}
