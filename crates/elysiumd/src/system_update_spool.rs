//! One authenticated, verified upload at a time on the installed Data volume.
use super::*;
use std::os::fd::AsRawFd;

const READY: &str = "candidate.elyupd";
const PARTIAL: &str = ".incoming.elyupd";
pub(super) const RESERVED_BYTES: u64 = 16 * 1024 * 1024;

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
    system_bytes: u64,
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
            Ok(Self { path, directory, system_bytes: layout.system_capacity()?, layout: layout.layout })
        };
        open().map_err(|error| {
            if error.kind() == io::ErrorKind::WouldBlock {
                UploadError::Busy
            } else {
                UploadError::StorageUnavailable
            }
        })
    }

    // Status polls hold the same lock briefly. Retry admission only.
    fn lock_with_retry() -> Result<Self, UploadError> {
        for _ in 0..10 {
            match Self::lock() {
                Err(UploadError::Busy) => std::thread::sleep(std::time::Duration::from_millis(25)),
                result => return result,
            }
        }
        Self::lock()
    }

    fn free_bytes(&self) -> io::Result<u64> {
        sparse::free_bytes(&self.directory)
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

pub(super) struct Selection<'a> {
    pub manifest: &'a str,
    pub payload: u64,
    pub sparse: bool,
}

pub(crate) fn stage_upload(
    length: u64,
    read_body: impl FnOnce(&mut File, u64) -> Result<(), UploadError>,
    reauthorize: impl FnOnce() -> Result<(), crate::auth::AuthHttpResponse>,
) -> Result<serde_json::Value, UploadError> {
    stage_selected(length, None, read_body, reauthorize)
}

pub(super) fn stage_selected(
    length: u64,
    selected_manifest: Option<Selection<'_>>,
    read_body: impl FnOnce(&mut File, u64) -> Result<(), UploadError>,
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
    // Only a verified disk image has explicit replacement semantics.
    let may_be_image = length >= bundle::MIN_IMAGE_BYTES && selected_manifest.is_none();
    let check_replacement = || -> Result<(), UploadError> {
        if !storage.file_exists(READY)? {
            return Ok(());
        }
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
        )
    };
    if !may_be_image {
        check_replacement()?;
    }
    // Browser uploads and the GitHub receiver check space chunk by chunk.
    // A fixed-channel helper writing directly to disk still needs the full length.
    let required_bytes = if selected_manifest.as_ref().is_some_and(|s| !s.sparse) {
        length
    } else {
        length.min(64 * 1024 * 1024)
    };
    // The single-slot installer stages a complete candidate on Data before
    // reboot. Keep that space available even for sparse browser uploads.
    let required_root = |payload: u64| -> Result<u64, UploadError> {
        if storage.layout != SINGLE_LAYOUT {
            return Ok(0);
        }
        if payload > storage.system_bytes {
            return Err(UploadError::InsufficientSpace);
        }
        Ok(payload)
    };
    let root = required_root(selected_manifest.as_ref().map_or(ROOT_BYTES, |s| s.payload))?;
    let reserve = RESERVED_BYTES + root;
    if storage.free_bytes().map_err(storage_error)? < required_bytes.saturating_add(reserve)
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
        read_body(&mut output, reserve)?;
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
        let payload = verified.manifest().rootfs.bytes;
        if storage.layout != verified.manifest().layout
            || (verified.is_system_image() && !may_be_image)
            || selected_manifest.is_some_and(|selected| {
                selected.manifest != verified.manifest_sha256() || selected.payload != payload
            })
        {
            return Err(UploadError::InvalidBundle);
        }
        if may_be_image && !verified.is_system_image() {
            check_replacement()?;
        }
        if storage.free_bytes().map_err(storage_error)? < required_root(payload)? + RESERVED_BYTES {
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
        storage.clear_partial()?;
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
    let storage = Storage::lock_with_retry().map_err(|err| match err {
        UploadError::Busy => refused("staged update storage is busy"),
        _ => refused("staged update storage is unavailable"),
    })?;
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

struct Staged {
    manifest: bundle::UpdateManifest,
    digest: String,
    length: u64,
    policy: InstalledPolicy,
}

fn inspect_staged(storage: &Storage) -> Result<Option<Staged>, UploadError> {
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
    if manifest.layout != storage.layout {
        return Ok(None);
    }
    Ok(Some(Staged {
        manifest,
        digest,
        length,
        policy,
    }))
}

impl Staged {
    fn matches_confirmation(&self, pending: &PreparedUpdate) -> bool {
        pending.schema_version == 1
            && pending.phase == "confirmed"
            && pending.boot_selection_changed
            && self.policy.schema_version == 1
            && self.policy.release_counter == pending.release_counter
            && self.manifest.release_counter == pending.release_counter
            && self.manifest.version == pending.version
            && self.digest == pending.manifest_sha256
    }
}

pub(super) fn remove_confirmed(pending: &PreparedUpdate) -> Result<(), UploadError> {
    // Keep the lock across both signature inspection and unlink. Never discard
    // an incoming download or a different upload on a later boot.
    let storage = Storage::lock_with_retry()?;
    storage.ensure_mutable()?;
    if inspect_staged(&storage)?.is_some_and(|staged| staged.matches_confirmation(pending)) {
        fs::remove_file(storage.path.join(READY)).map_err(storage_error)?;
        storage.directory.sync_all().map_err(storage_error)?;
    }
    Ok(())
}

pub(crate) fn staged_status() -> Result<Option<serde_json::Value>, UploadError> {
    let storage = Storage::lock()?;
    let Some(Staged {
        manifest,
        digest,
        length,
        policy,
    }) = inspect_staged(&storage)?
    else {
        return Ok(None);
    };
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

    fn signed_upload() -> (bundle::UpdateManifest, [u8; 32], Vec<u8>) {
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
        (manifest, key, header)
    }

    #[test]
    fn cleanup_requires_a_confirmed_boot_and_the_exact_installed_manifest() {
        let (manifest, _, _) = signed_upload();
        let digest = bundle::hex_sha256(&serde_json::to_vec(&manifest).unwrap());
        let mut pending = PreparedUpdate {
            schema_version: 1,
            phase: "confirmed".into(),
            active_slot: "system".into(),
            candidate_slot: "system".into(),
            release_counter: manifest.release_counter,
            version: manifest.version.clone(),
            manifest_sha256: digest.clone(),
            kernel_sha256: manifest.kernel.sha256.clone(),
            kernel_bytes: manifest.kernel.bytes,
            root_payload_sha256: manifest.rootfs.sha256.clone(),
            filesystem_uuid: String::new(),
            configuration_sha256: Default::default(),
            configuration_restore: None,
            boot_selection_changed: true,
            wan_required: false,
        };
        let mut staged = Staged {
            policy: InstalledPolicy {
                schema_version: 1,
                development: true,
                release_counter: manifest.release_counter,
            },
            length: manifest.kernel.bytes + manifest.rootfs.bytes,
            manifest,
            digest,
        };
        assert!(staged.matches_confirmation(&pending));
        for phase in ["preparing", "prepared", "failed", "cancelled"] {
            pending.phase = phase.into();
            assert!(!staged.matches_confirmation(&pending));
        }
        pending.phase = "confirmed".into();
        pending.boot_selection_changed = false;
        assert!(!staged.matches_confirmation(&pending));
        pending.boot_selection_changed = true;
        staged.policy.release_counter -= 1;
        assert!(!staged.matches_confirmation(&pending));
        staged.policy.release_counter += 1;
        staged.manifest.release_counter += 1;
        assert!(!staged.matches_confirmation(&pending));
        staged.manifest.release_counter -= 1;
        assert!(staged.matches_confirmation(&pending));
        staged.digest = "0".repeat(64);
        assert!(!staged.matches_confirmation(&pending));
    }

    #[test]
    fn a_signed_browser_upload_older_than_the_running_system_does_not_block_a_new_upload() {
        let (manifest, key, header) = signed_upload();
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
