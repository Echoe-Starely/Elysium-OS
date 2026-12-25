//! Browse an external filesystem in an ephemeral, private mount namespace.
use super::*;
use std::{
    process::Command,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};

#[path = "storage_external_download.rs"]
mod download;
pub(crate) use download::open_file;
pub use download::serve_cli as file_cli;

const MAX_OUTPUT: usize = 256 * 1024;
static ACTIVE: AtomicBool = AtomicBool::new(false);
struct Permit;
impl Drop for Permit {
    fn drop(&mut self) {
        ACTIVE.store(false, Ordering::Release);
    }
}

pub(crate) fn browse(
    partition: &str,
    directory: Option<&str>,
    cursor: Option<&str>,
) -> serde_json::Value {
    if ACTIVE
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return reply(409, "storage_external_busy");
    }
    let permit = Permit;
    let args = [
        partition.to_owned(),
        directory.unwrap_or("-").to_owned(),
        cursor.unwrap_or("-").to_owned(),
    ];
    if args.iter().any(|argument| argument.len() > 4096) {
        return reply(400, "invalid_storage_external_query");
    }
    let (sender, receiver) = mpsc::sync_channel(1);
    let launched = std::thread::Builder::new()
        .name("storage-external-files".into())
        .spawn(move || {
            let _permit = permit;
            let mut command = Command::new("/usr/sbin/elysiumd");
            command
                .env_clear()
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                .arg("--storage-external-page")
                .args(args);
            let value = crate::package_command::capture(
                &mut command,
                MAX_OUTPUT,
                Duration::from_secs(10),
                false,
            )
            .ok()
            .filter(|output| output.status.success())
            .and_then(|output| serde_json::from_slice::<serde_json::Value>(&output.stdout).ok())
            .filter(valid_reply)
            .unwrap_or_else(|| reply(503, "storage_external_unavailable"));
            let _ = sender.send(value);
        });
    if launched.is_err() {
        return reply(503, "storage_external_unavailable");
    }
    receiver
        .recv_timeout(Duration::from_secs(12))
        .unwrap_or_else(|_| reply(503, "storage_external_timed_out"))
}

fn valid_reply(value: &serde_json::Value) -> bool {
    value.as_object().is_some_and(|object| object.len() == 2)
        && value["status"]
            .as_u64()
            .is_some_and(|status| [200, 400, 404, 409, 422, 503].contains(&status))
        && value["body"].is_object()
}

fn reply(status: u16, error: &str) -> serde_json::Value {
    serde_json::json!({"status":status, "body":{"error":error}})
}

pub fn run_cli(
    partition: &str,
    directory: Option<&str>,
    cursor: Option<&str>,
) -> serde_json::Value {
    match browse_private(partition, directory, cursor) {
        Ok(page) => {
            serde_json::json!({"status":200,"body":{"schemaVersion":1,"partitionId":partition,"readOnly":true,"page":page}})
        }
        Err(error) => reply(error.0, error.1),
    }
}

fn preview_error(error: storage_filesystem_preview::PreviewError) -> (u16, &'static str) {
    use storage_filesystem_preview::PreviewError;
    match error {
        PreviewError::Invalid => (400, "invalid_storage_partition"),
        PreviewError::NotFound => (404, "storage_partition_absent"),
        PreviewError::Protected => (409, "storage_partition_protected"),
        PreviewError::Changed => (409, "storage_partition_changed"),
        PreviewError::InvalidGeometry => (422, "storage_filesystem_geometry_invalid"),
        PreviewError::Busy => (409, "storage_external_busy"),
        _ => (503, "storage_external_unavailable"),
    }
}

struct OpenedVolume {
    root: File,
    _mount: TemporaryMount,
    _device: File,
    binding: String,
}

fn open_volume(partition: &str) -> Result<OpenedVolume, (u16, &'static str)> {
    if unsafe { libc::geteuid() } != 0 {
        return Err((503, "storage_external_unavailable"));
    }
    let (preview, device, sequence) =
        storage_filesystem_preview::inspect_partition(partition).map_err(preview_error)?;
    if !preview.clean_ext4() {
        return Err((409, "storage_external_clean_ext4_required"));
    }
    // The helper process alone receives the namespace. All inherited mounts
    // become private before the external filesystem is mounted.
    if unsafe { libc::unshare(libc::CLONE_NEWNS | libc::CLONE_FS) } != 0
        || unsafe {
            libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            )
        } != 0
    {
        return Err((503, "storage_external_unavailable"));
    }
    let mounted =
        TemporaryMount::open(&device).map_err(|_| (503, "storage_external_mount_refused"))?;
    storage_filesystem_preview::validate_held(&device, &preview, sequence)
        .map_err(preview_error)?;
    let root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&mounted.path)
        .map_err(|_| (503, "storage_external_mount_refused"))?;
    let metadata = root
        .metadata()
        .map_err(|_| (503, "storage_external_mount_refused"))?;
    let expected = device
        .metadata()
        .map_err(|_| (503, "storage_external_mount_refused"))?;
    if metadata.dev() != expected.rdev() {
        return Err((409, "storage_partition_changed"));
    }
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|_| (503, "storage_external_unavailable"))?;
    let boot = boot.trim();
    if boot.len() != 36
        || !boot
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
    {
        return Err((503, "storage_external_unavailable"));
    }
    let context = format!("{boot}/{partition}@{sequence}");

    let mut state = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(root.as_raw_fd(), state.as_mut_ptr()) } != 0 {
        return Err((503, "storage_external_mount_refused"));
    }
    let flags = unsafe { state.assume_init() }.f_flag;
    let required = libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV | libc::ST_NOEXEC;
    if flags & required != required {
        return Err((503, "storage_external_mount_refused"));
    }
    Ok(OpenedVolume {
        root,
        _mount: mounted,
        _device: device,
        binding: context,
    })
}

fn browse_private(
    partition: &str,
    directory: Option<&str>,
    cursor: Option<&str>,
) -> Result<storage_files::Page, (u16, &'static str)> {
    let volume = open_volume(partition)?;
    storage_files::browse_external_page(&volume.root, directory, cursor, &volume.binding).map_err(
        |error| {
            use storage_files::{FilesError, PageError};
            match error {
                PageError::InvalidCursor => (400, "invalid_storage_cursor"),
                PageError::Changed => (409, "storage_listing_changed"),
                PageError::Files(FilesError::InvalidPath) => (400, "invalid_storage_directory"),
                PageError::Files(FilesError::DirectoryNotFound) => {
                    (404, "storage_directory_absent")
                }
                PageError::Files(FilesError::DirectoryTooLarge) => {
                    (409, "storage_directory_scan_limit")
                }
                _ => (503, "storage_external_files_unavailable"),
            }
        },
    )
}

struct TemporaryMount {
    path: PathBuf,
    mounted: bool,
}

impl TemporaryMount {
    fn open(device: &File) -> io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let parent =
            application_data::private_child(&File::open("/tmp")?, "elysium-external-files")?;
        let base = Path::new("/tmp/elysium-external-files");
        let named = fs::symlink_metadata(base)?;
        let held = parent.metadata()?;
        if (named.dev(), named.ino()) != (held.dev(), held.ino()) {
            return Err(refused("external mount directory changed"));
        }
        let path = base.join(std::process::id().to_string());
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let mut mounted = Self {
            path,
            mounted: false,
        };
        let source = CString::new(format!("/proc/self/fd/{}", device.as_raw_fd())).unwrap();
        let target =
            CString::new(mounted.path.as_os_str().as_encoded_bytes()).map_err(io::Error::other)?;
        if unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                c"ext4".as_ptr(),
                libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                c"noload".as_ptr().cast(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        mounted.mounted = true;
        Ok(mounted)
    }
}

impl Drop for TemporaryMount {
    fn drop(&mut self) {
        if self.mounted {
            let target = CString::new(self.path.as_os_str().as_encoded_bytes()).unwrap();
            unsafe {
                libc::umount2(target.as_ptr(), libc::MNT_DETACH);
            }
        }
        let _ = fs::remove_dir(&self.path);
    }
}
