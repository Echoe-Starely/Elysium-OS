//! Registered, preallocated candidate images on a disposable backing disk only.
use elysiumd::{package_workspace_mount, package_workspace_registry::Registry};
use serde_json::{Value, json};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::Path,
};
const ROOT: &str = "/tmp/elysium-package-candidate/rootfs";
const OUTER: &str = "/root/package-execution-backing";
const CATALOG: &str = "/root/package-execution-catalog";
const IMAGES: &str = "/root/package-execution-backing/images";
const SIZE: u64 = 128 * 1024 * 1024;
#[repr(C)]
struct LoopInfo {
    device: u64,
    inode: u64,
    rdevice: u64,
    offset: u64,
    size_limit: u64,
    number: u32,
    encrypt_type: u32,
    encrypt_key_size: u32,
    flags: u32,
    file_name: [u8; 64],
    crypt_name: [u8; 64],
    encrypt_key: [u8; 32],
    init: [u64; 2],
}
#[repr(C)]
struct LoopConfig {
    fd: u32,
    block_size: u32,
    info: LoopInfo,
    reserved: [u64; 8],
}

fn outer(create: bool) -> Result<(), String> {
    let device = super::durable::device()?;
    if create {
        fs::create_dir(OUTER).map_err(|e| e.to_string())?;
    }
    let meta = fs::symlink_metadata(OUTER).map_err(|e| e.to_string())?;
    if !meta.is_dir()
        || meta.uid() != 0
        || (!create && meta.mode() & 0o7777 != 0o700)
        || fs::read_dir(OUTER)
            .map_err(|e| e.to_string())?
            .next()
            .is_some()
    {
        return Err("execution backing mountpoint must be private and empty".into());
    }
    fs::set_permissions(OUTER, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    let source = CString::new(format!("/proc/self/fd/{}", device.as_raw_fd())).unwrap();
    if unsafe {
        libc::mount(
            source.as_ptr(),
            c"/root/package-execution-backing".as_ptr(),
            c"ext4".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            c"nodiscard".as_ptr().cast(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error().to_string());
    }
    fs::set_permissions(OUTER, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    check_outer()
}
fn check_outer() -> Result<(), String> {
    let device = super::durable::device()?;
    let meta = fs::symlink_metadata(OUTER).map_err(|e| e.to_string())?;
    if !meta.is_dir()
        || meta.uid() != 0
        || meta.mode() & 0o7777 != 0o700
        || meta.dev() != device.metadata().map_err(|e| e.to_string())?.rdev()
    {
        return Err("execution backing is not selected disposable disk".into());
    }
    Ok(())
}
pub(super) fn open() -> Result<Registry, String> {
    check_outer()?;
    Registry::open_candidate(Path::new(CATALOG), Path::new(IMAGES)).map_err(|e| e.to_string())
}
pub(super) fn mount_image(image: &File, readonly: bool) -> io::Result<()> {
    let target = fs::symlink_metadata(ROOT)?;
    if !target.is_dir()
        || target.uid() != 0
        || target.mode() & 0o7777 != 0o700
        || fs::read_dir(ROOT)?.next().is_some()
    {
        return Err(io::Error::other(
            "fresh private candidate mountpoint required",
        ));
    }
    let control = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/dev/loop-control")?;
    let m = control.metadata()?;
    if !m.file_type().is_char_device()
        || libc::major(m.rdev()) != 10
        || libc::minor(m.rdev()) != 237
    {
        return Err(io::Error::other("invalid loop controller"));
    }
    let index = unsafe { libc::ioctl(control.as_raw_fd(), 0x4c82) };
    if !(0..=1024).contains(&index) {
        return Err(io::Error::last_os_error());
    }
    let loop_file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(format!("/dev/loop{index}"))?;
    let m = loop_file.metadata()?;
    if !m.file_type().is_block_device()
        || libc::major(m.rdev()) != 7
        || libc::minor(m.rdev()) != index as u32
    {
        return Err(io::Error::other("invalid loop device"));
    }
    let mut config: LoopConfig = unsafe { std::mem::zeroed() };
    config.fd = image.as_raw_fd() as u32;
    config.info.flags = 4;
    if unsafe { libc::ioctl(loop_file.as_raw_fd(), 0x4c0a, &config) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let source = CString::new(format!("/proc/self/fd/{}", loop_file.as_raw_fd())).unwrap();
    let flags = libc::MS_NOSUID
        | libc::MS_NODEV
        | libc::MS_NOATIME
        | if readonly {
            libc::MS_RDONLY | libc::MS_NOEXEC
        } else {
            0
        };
    if unsafe {
        libc::mount(
            source.as_ptr(),
            c"/tmp/elysium-package-candidate/rootfs".as_ptr(),
            c"ext4".as_ptr(),
            flags,
            c"nodiscard".as_ptr().cast(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if !readonly {
        fs::set_permissions(ROOT, fs::Permissions::from_mode(0o700))?;
    }
    package_workspace_mount::verify_candidate(image, Path::new(ROOT), readonly)?;
    Ok(())
}
fn formatter_failure(recovery: bool) -> Result<Value, String> {
    let (catalog, images) = if recovery {
        (
            Path::new("/root/package-recovery-format-failure-catalog"),
            Path::new("/root/package-execution-backing/recovery-format-failure-images"),
        )
    } else {
        (
            Path::new("/root/package-execution-format-failure-catalog"),
            Path::new("/root/package-execution-backing/format-failure-images"),
        )
    };
    let mut registry = if recovery {
        Registry::initialize(catalog, images)
    } else {
        Registry::initialize_candidate(catalog, images)
    }
    .map_err(|e| e.to_string())?;
    let formatter = Path::new("/usr/sbin/mkfs.ext4");
    let retained = Path::new("/usr/sbin/mkfs.ext4.elysium-preparation-test");
    if retained.try_exists().map_err(|e| e.to_string())? {
        return Err("formatter failure fixture already exists".into());
    }
    // Disposable guest only: preserve the actual formatter, refuse its spawn,
    // then restore it before inspecting any result. No product fault parameter.
    fs::rename(formatter, retained).map_err(|e| e.to_string())?;
    let result = if recovery {
        elysiumd::package_workspace_prepare::recovery(&mut registry, 32 * 1024 * 1024)
    } else {
        elysiumd::package_workspace_prepare::candidate(&mut registry, 32 * 1024 * 1024)
    };
    fs::rename(retained, formatter).map_err(|e| e.to_string())?;
    let spawn_refused = result.err().is_some_and(|e| {
        e.get_ref()
            .and_then(|e| e.downcast_ref::<elysiumd::package_command::CaptureError>())
            .is_some_and(|e| matches!(&e.failure, elysiumd::package_command::Failure::Io(error) if error.kind() == io::ErrorKind::NotFound))
    });
    let requires_reopen = registry.inspect().is_err();
    drop(registry);
    let mut registry = if recovery {
        Registry::open(catalog, images)
    } else {
        Registry::open_candidate(catalog, images)
    }
    .map_err(|e| e.to_string())?;
    let receipts = registry.inspect().map_err(|e| e.to_string())?;
    if !spawn_refused
        || !requires_reopen
        || receipts.len() != 1
        || receipts[0].bytes != 32 * 1024 * 1024
    {
        return Err("formatter spawn refusal lost original allocation".into());
    }
    registry
        .with_image(&receipts[0].reservation_id, |image| {
            let mut raw = [1; 1024];
            image.read_exact_at(&mut raw, 1024)?;
            if raw != [0; 1024] {
                return Err(io::Error::other("failed preparation produced a filesystem"));
            }
            Ok(())
        })
        .map_err(|e| e.to_string())?;
    if fs::read_dir(catalog)
        .map_err(|e| e.to_string())?
        .any(|entry| {
            entry.map_or(true, |entry| {
                entry.file_name().as_encoded_bytes().starts_with(b"tx-")
            })
        })
    {
        return Err("failed preparation assigned its allocation".into());
    }
    Ok(
        json!({"spawnRefused":true,"requiresReopen":true,"unformattedSuperblock":true,"unassigned":true,"reservation":receipts[0]}),
    )
}
pub fn create() -> Result<Value, String> {
    outer(true)?;
    let failure = formatter_failure(false)?;
    let recovery_failure = formatter_failure(true)?;
    // Wrong-role and invalid-size calls must not allocate or poison a registry.
    let mut recovery = Registry::initialize(
        Path::new("/root/package-execution-format-role-catalog"),
        Path::new("/root/package-execution-backing/format-role-images"),
    )
    .map_err(|e| e.to_string())?;
    let wrong_role = elysiumd::package_workspace_prepare::candidate(&mut recovery, SIZE)
        .err()
        .is_some_and(|e| e.to_string() == "candidate preparation requires candidate registry");
    if !wrong_role || !recovery.inspect().map_err(|e| e.to_string())?.is_empty() {
        return Err("candidate preparation changed recovery registry".into());
    }
    for bytes in [0, SIZE + 1, 4 * 1024 * 1024 * 1024 + 4096] {
        if !elysiumd::package_workspace_prepare::recovery(&mut recovery, bytes)
            .err()
            .is_some_and(|e| e.to_string() == "invalid recovery preparation size")
            || !recovery.inspect().map_err(|e| e.to_string())?.is_empty()
        {
            return Err("invalid recovery size changed registry".into());
        }
    }
    let recovery_shortage =
        elysiumd::package_workspace_prepare::recovery(&mut recovery, 4 * 1024 * 1024 * 1024)
            .err()
            .is_some_and(|e| e.to_string() == "insufficient workspace space");
    drop(recovery);
    let mut recovery = Registry::open(
        Path::new("/root/package-execution-format-role-catalog"),
        Path::new("/root/package-execution-backing/format-role-images"),
    )
    .map_err(|e| e.to_string())?;
    if !recovery_shortage || !recovery.inspect().map_err(|e| e.to_string())?.is_empty() {
        return Err("recovery shortage left an allocation".into());
    }
    drop(recovery);
    let mut registry = Registry::initialize_candidate(Path::new(CATALOG), Path::new(IMAGES))
        .map_err(|e| e.to_string())?;
    if !elysiumd::package_workspace_prepare::recovery(&mut registry, SIZE)
        .err()
        .is_some_and(|e| e.to_string() == "recovery preparation requires recovery registry")
        || !registry.inspect().map_err(|e| e.to_string())?.is_empty()
    {
        return Err("recovery preparation accepted candidate role".into());
    }
    for bytes in [0, SIZE + 1, 4 * 1024 * 1024 * 1024 + 4096] {
        if !elysiumd::package_workspace_prepare::candidate(&mut registry, bytes)
            .err()
            .is_some_and(|e| e.to_string() == "invalid candidate preparation size")
            || !registry.inspect().map_err(|e| e.to_string())?.is_empty()
        {
            return Err("invalid preparation size changed candidate registry".into());
        }
    }
    let shortage =
        elysiumd::package_workspace_prepare::candidate(&mut registry, 4 * 1024 * 1024 * 1024)
            .err()
            .is_some_and(|e| e.to_string() == "insufficient workspace space");
    drop(registry); // Allocation refusal requires a fresh catalog validation.
    let mut registry = open()?;
    if !shortage || !registry.inspect().map_err(|e| e.to_string())?.is_empty() {
        return Err("candidate preparation shortage left an allocation".into());
    }
    let prepared = elysiumd::package_workspace_prepare::candidate(&mut registry, SIZE)
        .map_err(|e| e.to_string())?;
    registry
        .with_image(&prepared.reservation.reservation_id, |image| {
            mount_image(image, false)
        })
        .map_err(|e| e.to_string())?;
    drop(registry);
    let wrong = Registry::open(Path::new(CATALOG), Path::new(IMAGES))
        .err()
        .ok_or("recovery role accepted execution registry")?;
    if wrong.to_string() != "workspace role or root pair mismatch" {
        return Err(format!("wrong-role check: {wrong}"));
    }
    if failure["reservation"]["reservationId"] == prepared.reservation.reservation_id {
        return Err("fresh preparation reused failed allocation".into());
    }
    Ok(
        json!({"receipt":prepared,"formatterFailure":failure,"failedAllocationNotReused":true,"wrongRoleBeforeAllocation":true,"invalidSizesBeforeAllocation":3,"realShortageBeforeAllocation":true,"recoveryChecks":{"formatterFailure":recovery_failure,"wrongRoleBeforeAllocation":true,"invalidSizesBeforeAllocation":3,"realShortageBeforeAllocation":true}}),
    )
}
pub fn inspect(readonly: bool) -> Result<Value, String> {
    let mut registry = open()?;
    let receipts = registry.inspect().map_err(|e| e.to_string())?;
    if receipts.len() != 1 {
        return Err("one registered candidate required".into());
    }
    let mount = registry
        .with_image(&receipts[0].reservation_id, |image| {
            let receipt =
                package_workspace_mount::verify_candidate(image, Path::new(ROOT), readonly)?;
            let wrong = File::open(Path::new(CATALOG).join("registry.json"))?;
            if package_workspace_mount::verify_candidate(&wrong, Path::new(ROOT), readonly).is_ok()
                || package_workspace_mount::verify_candidate(image, Path::new(ROOT), !readonly)
                    .is_ok()
                || package_workspace_mount::verify(image, Path::new(ROOT)).is_ok()
            {
                return Err(io::Error::other(
                    "candidate mount accepted wrong backing or role/mode",
                ));
            }
            Ok(receipt)
        })
        .map_err(|e| e.to_string())?;
    Ok(
        json!({"role":registry.role(),"reservation":receipts[0],"mount":mount,"wrongBackingAndModeRejected":true,"canExecute":false}),
    )
}
pub fn assign(plan: &elysiumd::package_transaction::Plan) -> Result<Value, String> {
    if !super::durable::enabled() {
        return Ok(Value::Null);
    }
    let mut registry = open()?;
    let receipts = registry.inspect().map_err(|e| e.to_string())?;
    if receipts.len() != 1 {
        return Err("one registered candidate required".into());
    }
    registry
        .with_image(&receipts[0].reservation_id, |image| {
            package_workspace_mount::verify_candidate(image, Path::new(ROOT), false)
        })
        .map_err(|e| e.to_string())?;
    let assignment = registry
        .assign(&receipts[0].reservation_id, plan)
        .map_err(|e| e.to_string())?;
    serde_json::to_value(assignment).map_err(|e| e.to_string())
}
pub fn reopen(plan: &str) -> Result<(), String> {
    outer(false)?;
    open()?
        .with_candidate_plan(plan, |image| mount_image(image, true))
        .map_err(|e| e.to_string())
}
pub fn with_plan<T>(
    plan: &str,
    readonly: bool,
    operation: impl FnOnce() -> Result<T, String>,
) -> Result<(T, Value), String> {
    let mut registry = open()?;
    let assignment = registry.assignment(plan).map_err(|e| e.to_string())?;
    let value = registry
        .with_candidate_plan(plan, |image| {
            let before =
                package_workspace_mount::verify_candidate(image, Path::new(ROOT), readonly)?;
            let result = operation().map_err(io::Error::other)?;
            if package_workspace_mount::verify_candidate(image, Path::new(ROOT), readonly)?
                != before
            {
                return Err(io::Error::other("candidate mount changed"));
            }
            Ok(result)
        })
        .map_err(|e| e.to_string())?;
    Ok((
        value,
        serde_json::to_value(assignment).map_err(|e| e.to_string())?,
    ))
}
