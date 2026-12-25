//! Coordinate incoming payload reservations without holding a lock during I/O.
use super::{UploadError, policy, storage_error};
use std::{fs::File, io, os::fd::AsRawFd, sync::Mutex};
pub(super) struct Registry {
    reserved: Mutex<Reserved>,
}
struct Reserved {
    uploads: u64,
    application_import: u64,
}
impl Reserved {
    fn total(&self) -> Result<u64, UploadError> {
        self.uploads
            .checked_add(self.application_import)
            .ok_or(UploadError::Unavailable)
    }
}
#[derive(Clone, Copy)]
enum Scope {
    Upload,
    ApplicationImport,
}
pub(super) static GLOBAL: Registry = Registry::new();
pub(super) struct Lease<'a> {
    registry: &'a Registry,
    bytes: u64,
    scope: Scope,
}
fn available(directory: &File) -> Result<u64, UploadError> {
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(directory.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(storage_error(io::Error::last_os_error()));
    }
    let stat = unsafe { stat.assume_init() };
    stat.f_bavail
        .checked_mul(stat.f_frsize)
        .ok_or(UploadError::Unavailable)
}
impl Registry {
    const fn new() -> Self {
        Self {
            reserved: Mutex::new(Reserved {
                uploads: 0,
                application_import: 0,
            }),
        }
    }
    pub(super) fn observed(&self) -> Option<u64> {
        self.reserved.lock().ok().and_then(|value| {
            (value.uploads <= 2 * crate::storage_file_policy::MAX_BYTES).then_some(value.uploads)
        })
    }
    pub(super) fn set_floor(&self, data: &File, minimum: u64) -> Result<(), UploadError> {
        let reserved = self.reserved.lock().map_err(|_| UploadError::Unavailable)?;
        let current = policy::read(data).map_err(storage_error)?;
        if minimum == current {
            return Ok(());
        }
        if minimum > current && available(data)?.saturating_sub(reserved.total()?) < minimum {
            return Err(UploadError::ReserveProtected);
        }
        policy::write(data, minimum).map_err(storage_error)
    }

    pub(super) fn acquire(
        &self,
        directory: &File,
        data: &File,
        bytes: u64,
    ) -> Result<Lease<'_>, UploadError> {
        self.reserve(directory, data, bytes, Scope::Upload)
    }

    pub(super) fn acquire_application_import(
        &self,
        data: &File,
        bytes: u64,
    ) -> Result<Lease<'_>, UploadError> {
        self.reserve(data, data, bytes, Scope::ApplicationImport)
    }

    fn reserve(
        &self,
        directory: &File,
        data: &File,
        bytes: u64,
        scope: Scope,
    ) -> Result<Lease<'_>, UploadError> {
        let mut reserved = self.reserved.lock().map_err(|_| UploadError::Unavailable)?;
        let floor = policy::read(data).map_err(storage_error)?;
        let free = available(directory)?;
        if free
            < bytes
                .checked_add(policy::DEFAULT_BYTES)
                .ok_or(UploadError::Unavailable)?
        {
            return Err(UploadError::InsufficientSpace);
        }
        let direct = bytes.checked_add(floor).ok_or(UploadError::Unavailable)?;
        if free < direct {
            return Err(UploadError::ReserveProtected);
        }
        let needed = direct
            .checked_add(reserved.total()?)
            .ok_or(UploadError::Unavailable)?;
        if free < needed {
            return Err(UploadError::SpaceReserved);
        }
        match scope {
            Scope::Upload => reserved.uploads += bytes,
            Scope::ApplicationImport => reserved.application_import += bytes,
        }
        Ok(Lease {
            registry: self,
            bytes,
            scope,
        })
    }
}
impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let mut reserved = self
            .registry
            .reserved
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        // A broken ownership invariant must refuse subsequent admission, not grant space.
        let reserved = match self.scope {
            Scope::Upload => &mut reserved.uploads,
            Scope::ApplicationImport => &mut reserved.application_import,
        };
        *reserved = reserved.checked_sub(self.bytes).unwrap_or(u64::MAX);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Cursor, os::unix::fs::PermissionsExt};
    #[test]
    fn engine_import_protects_space_without_changing_upload_observations() {
        let base =
            std::env::temp_dir().join(format!("elysium-engine-reservation-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let directory = File::open(&base).unwrap();
        let registry = Registry::new();
        let free = available(&directory).unwrap();
        let lease = registry
            .acquire_application_import(&directory, free - 32 * 1024 * 1024)
            .unwrap();
        assert_eq!(registry.observed(), Some(0));
        assert!(matches!(
            registry.acquire(&directory, &directory, 32 * 1024 * 1024),
            Err(UploadError::SpaceReserved)
        ));
        drop(lease);
        assert!(
            registry
                .acquire(&directory, &directory, 32 * 1024 * 1024)
                .is_ok()
        );
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn persistent_reserve_blocks_growth_and_accounts_for_active_receives() {
        let base =
            std::env::temp_dir().join(format!("elysium-upload-policy-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let directory = File::open(&base).unwrap();
        let registry = Registry::new();
        let free = available(&directory).unwrap();
        let lease = registry
            .acquire(&directory, &directory, 32 * 1024 * 1024)
            .unwrap();
        let raised = free - 16 * 1024 * 1024;
        assert!(matches!(
            registry.set_floor(&directory, raised),
            Err(UploadError::ReserveProtected)
        ));
        assert_eq!(policy::read(&directory).unwrap(), policy::DEFAULT_BYTES);
        drop(lease);
        registry.set_floor(&directory, raised).unwrap();
        let reopened = File::open(&base).unwrap();
        assert_eq!(policy::read(&reopened).unwrap(), raised);
        assert!(matches!(
            registry.acquire(&reopened, &reopened, 24 * 1024 * 1024),
            Err(UploadError::ReserveProtected)
        ));
        registry
            .set_floor(&reopened, policy::DEFAULT_BYTES)
            .unwrap();
        assert!(
            registry
                .acquire(&reopened, &reopened, 24 * 1024 * 1024)
                .is_ok()
        );
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn competing_reservations_refuse_before_input_and_release_for_durable_retry() {
        let base =
            std::env::temp_dir().join(format!("elysium-upload-reservation-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let directory = File::open(&base).unwrap();
        let registry = Registry::new();
        let free = available(&directory).unwrap();
        let margin = 64 * 1024 * 1024;
        let blocked = registry
            .acquire(
                &directory,
                &directory,
                free.checked_sub(policy::DEFAULT_BYTES + margin)
                    .expect("filesystem fixture requires free space"),
            )
            .unwrap();
        let mut input = Cursor::new(b"must remain unread");
        assert!(matches!(
            super::super::write_pending_with_registry(
                &directory,
                &directory,
                1024 * 1024 * 1024,
                &mut input,
                &registry
            ),
            Err(UploadError::SpaceReserved)
        ));
        assert_eq!(input.position(), 0);
        assert_eq!(fs::read_dir(&base).unwrap().count(), 0);
        drop(blocked);
        let pending = super::super::write_pending_with_registry(
            &directory,
            &directory,
            256,
            &mut Cursor::new([7; 256]),
            &registry,
        )
        .unwrap();
        assert_eq!(registry.reserved.lock().unwrap().total().unwrap(), 0);
        super::super::publish(&pending, &directory, c"complete.bin").unwrap();
        assert_eq!(fs::read(base.join("complete.bin")).unwrap(), [7; 256]);
        let mut short = Cursor::new(b"short");
        assert!(matches!(
            super::super::write_pending_with_registry(
                &directory, &directory, 4096, &mut short, &registry
            ),
            Err(UploadError::Interrupted)
        ));
        assert_eq!(registry.reserved.lock().unwrap().total().unwrap(), 0);
        assert_eq!(fs::read_dir(&base).unwrap().count(), 1);
        fs::remove_dir_all(base).unwrap();
    }
}
