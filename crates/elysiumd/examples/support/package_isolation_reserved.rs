//! Preallocated filesystem experiment on the disposable candidate disk only.
//! No product partition/layout choice and no host or physical device formatting.
use elysiumd::package_transaction_budget::observe;
use serde_json::{Value, json};
use std::{
    ffi::CString,
    fs::{self, File},
    io::Write,
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::Path,
};

const OUTER: &str = "/root/package-candidate-backing";
const IMAGES: &str = "/root/package-candidate-backing/reservations";
const CATALOG: &str = "/root/package-workspace-catalog";
const INNER: &str = "/root/package-candidate-store";
const SIZE: u64 = 192 * 1024 * 1024;

// Linux UAPI linux/loop.h: LOOP_CONFIGURE atomically binds an unused loop device.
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

fn fail() -> String {
    std::io::Error::last_os_error().to_string()
}
fn guard() -> Result<File, String> {
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu") {
        return Err("disposable guest required".into());
    }
    let outer = File::open(OUTER).map_err(|e| e.to_string())?;
    let meta = outer.metadata().map_err(|e| e.to_string())?;
    if !meta.is_dir()
        || meta.uid() != 0
        || meta.mode() & 0o7777 != 0o700
        || meta.dev() == fs::metadata("/").map_err(|e| e.to_string())?.dev()
    {
        return Err("dedicated private outer test disk required".into());
    }
    Ok(outer)
}
fn verify_image(file: &File) -> Result<(), String> {
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != 0
        || meta.mode() & 0o7777 != 0o600
        || meta.len() != SIZE
        || meta
            .blocks()
            .checked_mul(512)
            .is_none_or(|bytes| bytes < SIZE)
        || meta.dev() != fs::metadata(OUTER).map_err(|e| e.to_string())?.dev()
    {
        return Err("recovery image missing physical allocation or identity boundary".into());
    }
    Ok(())
}
fn mount_image(image: &File) -> Result<String, String> {
    let control = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open("/dev/loop-control")
        .map_err(|e| e.to_string())?;
    if !control
        .metadata()
        .map_err(|e| e.to_string())?
        .file_type()
        .is_char_device()
    {
        return Err("invalid loop control".into());
    }
    let index = unsafe { libc::ioctl(control.as_raw_fd(), 0x4c82) };
    if !(0..=1024).contains(&index) {
        return Err(fail());
    }
    let path = format!("/dev/loop{index}");
    let loop_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|e| e.to_string())?;
    let meta = loop_file.metadata().map_err(|e| e.to_string())?;
    if !meta.file_type().is_block_device()
        || libc::major(meta.rdev()) != 7
        || libc::minor(meta.rdev()) != index as u32
    {
        return Err("invalid loop device".into());
    }
    let mut config: LoopConfig = unsafe { std::mem::zeroed() };
    config.fd = image.as_raw_fd() as u32;
    config.info.flags = 4; // AUTOCLEAR; mount pins it after this process exits.
    if unsafe { libc::ioctl(loop_file.as_raw_fd(), 0x4c0a, &config) } != 0 {
        return Err(fail());
    }
    verify_loop(&loop_file, image)?;
    prepare_mount(&path)?;
    Ok(path)
}
pub fn loop_detached(index: u32) -> Result<bool, String> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(format!("/dev/loop{index}"))
        .map_err(|e| e.to_string())?;
    let mut info: LoopInfo = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(file.as_raw_fd(), 0x4c05, &mut info) } == 0 {
        return Ok(false);
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ENXIO) {
        Ok(true)
    } else {
        Err(error.to_string())
    }
}
fn verify_loop(loop_file: &File, image: &File) -> Result<(), String> {
    let mut info: LoopInfo = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(loop_file.as_raw_fd(), 0x4c05, &mut info) } != 0 {
        return Err(fail());
    }
    let image_meta = image.metadata().map_err(|e| e.to_string())?;
    if info.inode != image_meta.ino()
        || info.device != image_meta.dev()
        || info.offset != 0
        || info.flags & 4 == 0
    {
        return Err("loop backing identity mismatch".into());
    }
    Ok(())
}
fn prepare_mount(path: &str) -> Result<(), String> {
    if Path::new(INNER).exists() {
        let meta = fs::symlink_metadata(INNER).map_err(|e| e.to_string())?;
        if !meta.is_dir()
            || fs::read_dir(INNER)
                .map_err(|e| e.to_string())?
                .next()
                .is_some()
        {
            return Err("recovery mountpoint not empty".into());
        }
    } else {
        fs::create_dir(INNER).map_err(|e| e.to_string())?;
    }
    fs::set_permissions(INNER, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    let source = CString::new(path).unwrap();
    if unsafe {
        libc::mount(
            source.as_ptr(),
            c"/root/package-candidate-store".as_ptr(),
            c"ext4".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            c"nodiscard".as_ptr().cast(),
        )
    } != 0
    {
        return Err(fail());
    }
    fs::set_permissions(INNER, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    Ok(())
}
fn fill_outer() -> Result<(), String> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(format!("{OUTER}/competing-writer.bin"))
        .map_err(|e| e.to_string())?;
    let chunk = vec![0u8; 1024 * 1024];
    for _ in 0..256 {
        match file.write_all(&chunk) {
            Ok(()) => (),
            Err(e) if e.raw_os_error() == Some(libc::ENOSPC) => {
                file.sync_all().map_err(|e| e.to_string())?;
                return Ok(());
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("outer capacity was not exhausted within test disk bound".into())
}
pub fn with_root<T>(
    plan: &str,
    operation: impl FnOnce() -> Result<T, String>,
) -> Result<(T, Option<elysiumd::package_workspace_mount::Receipt>), String> {
    if std::env::var("ELYSIUM_RESERVED_WORKSPACE").as_deref() != Ok("1") {
        return operation().map(|result| (result, None));
    }
    let _outer = guard()?;
    let mut registry =
        elysiumd::package_workspace_registry::Registry::open(Path::new(CATALOG), Path::new(IMAGES))
            .map_err(|e| e.to_string())?;
    registry
        .with_plan(plan, |image| {
            let before = elysiumd::package_workspace_mount::verify(image, Path::new(INNER))?;
            let result = operation().map_err(std::io::Error::other)?;
            let after = elysiumd::package_workspace_mount::verify(image, Path::new(INNER))?;
            if before != after {
                return Err(std::io::Error::other("recovery mount identity changed"));
            }
            Ok((result, Some(after)))
        })
        .map_err(|e| e.to_string())
}
pub fn assign(plan: &elysiumd::package_transaction::Plan) -> Result<Value, String> {
    if std::env::var("ELYSIUM_RESERVED_WORKSPACE").as_deref() != Ok("1") {
        return Ok(Value::Null);
    }
    let _outer = guard()?;
    let mut registry =
        elysiumd::package_workspace_registry::Registry::open(Path::new(CATALOG), Path::new(IMAGES))
            .map_err(|e| e.to_string())?;
    let receipts = registry.inspect().map_err(|e| e.to_string())?;
    if receipts.len() != 1 {
        return Err("single test workspace required".into());
    }
    registry
        .with_image(&receipts[0].reservation_id, |image| {
            elysiumd::package_workspace_mount::verify(image, Path::new(INNER)).map(|_| ())
        })
        .map_err(|e| e.to_string())?;
    let binding = registry
        .assign(&receipts[0].reservation_id, plan)
        .map_err(|e| e.to_string())?;
    serde_json::to_value(binding).map_err(|e| e.to_string())
}
pub fn run(mode: &str) -> Result<Value, String> {
    if !["create", "reopen", "inspect"].contains(&mode) {
        return Err("invalid reserved workspace mode".into());
    }
    let outer = guard()?;
    use elysiumd::package_workspace_registry::Registry;
    let mut registry = if mode == "create" {
        Registry::initialize(Path::new(CATALOG), Path::new(IMAGES))
    } else {
        Registry::open(Path::new(CATALOG), Path::new(IMAGES))
    }
    .map_err(|e| e.to_string())?;
    let preparation = if mode == "create" {
        // Product generates the fresh ID; environment values only audit reopening.
        Some(
            elysiumd::package_workspace_prepare::recovery(&mut registry, SIZE)
                .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    let identity = if let Some(prepared) = &preparation {
        prepared.reservation.reservation_id.clone()
    } else {
        std::env::var("ELYSIUM_RESERVED_ID").map_err(|_| "trusted reservation identity missing")?
    };
    let receipts = registry.inspect().map_err(|e| e.to_string())?;
    if receipts.len() != 1 || receipts[0].reservation_id != identity {
        return Err("registered allocation differs from test evidence".into());
    }
    // Product opens from its catalog; host independently audits the original receipt.
    if mode != "create"
        && std::env::var("ELYSIUM_RESERVED_MANIFEST").as_deref()
            != Ok(receipts[0].manifest_sha256.as_str())
    {
        return Err("catalog differs from independent test evidence".into());
    }
    let plan = if mode == "create" {
        None
    } else {
        Some(
            std::env::var("ELYSIUM_RESERVED_PLAN")
                .map_err(|_| "expected workspace plan missing")?,
        )
    };
    let mut report = if let Some(plan) = &plan {
        let assigned = registry.assignment(plan).map_err(|e| e.to_string())?;
        if assigned.reservation_id != identity {
            return Err("plan selects a different workspace".into());
        }
        registry.with_recovery_plan(plan, |backing| {
            run_image(mode, &outer, backing).map_err(std::io::Error::other)
        })
    } else {
        registry.with_image(&identity, |backing| {
            run_image(mode, &outer, backing).map_err(std::io::Error::other)
        })
    }
    .map_err(|e| e.to_string())?;
    if let Some(plan) = &plan {
        report["assignment"] =
            serde_json::to_value(registry.assignment(plan).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
    }
    let receipts = registry.inspect().map_err(|e| e.to_string())?;
    report["reservation"] = serde_json::to_value(&receipts[0]).map_err(|e| e.to_string())?;
    report["registryVerified"] = json!(true);
    if let Some(prepared) = preparation {
        report["productPreparation"] = json!(prepared);
    }
    drop(registry);
    report["privateMountLifecycle"] = super::private_mount::run(&identity, mode)?;
    let mut registry =
        Registry::open(Path::new(CATALOG), Path::new(IMAGES)).map_err(|e| e.to_string())?;
    registry
        .with_image(&identity, |image| {
            report["loopDevice"] = json!(mount_image(image).map_err(std::io::Error::other)?);
            report["mountVerification"] = serde_json::to_value(
                elysiumd::package_workspace_mount::verify(image, Path::new(INNER))?,
            )
            .map_err(std::io::Error::other)?;
            Ok(())
        })
        .map_err(|e| e.to_string())?;

    if mode == "reopen"
        && std::env::var("ELYSIUM_RESERVED_EXPECT_APPLYING").as_deref() == Ok("1")
        && Path::new(INNER)
            .join(elysiumd::package_workspace_recovery::DESTINATION)
            .try_exists()
            .map_err(|e| e.to_string())?
    {
        return Err("unreconciled private recovery created output".into());
    }
    if mode == "inspect" && std::env::var("ELYSIUM_RESERVED_JOURNAL").as_deref() == Ok("1") {
        let restored = elysiumd::package_candidate_state::CandidateState::capture(
            &Path::new(INNER).join(elysiumd::package_workspace_recovery::DESTINATION),
        )
        .map_err(|e| e.to_string())?;
        let original = elysiumd::package_candidate_state::CandidateState::capture(
            &Path::new(INNER).join("restored-before-reboot"),
        )
        .map_err(|e| e.to_string())?;
        if !restored.same_state(&original) {
            return Err("private worker restored package state differs".into());
        }
        report["privateRestoredStateMatches"] = json!(true);
    }
    Ok(report)
}

fn run_image(mode: &str, outer: &File, backing: &File) -> Result<Value, String> {
    let create = mode == "create";
    if create {
        verify_image(backing)?; // Product preparation has checked filesystem readback.
        backing.sync_all().map_err(|e| e.to_string())?;
        outer.sync_all().map_err(|e| e.to_string())?;
    }
    let loop_device = if mode == "inspect" {
        let device = fs::metadata(INNER).map_err(|e| e.to_string())?.dev();
        if libc::major(device) != 7 {
            return Err("reserved mount is not a loop filesystem".into());
        }
        let path = format!("/dev/loop{}", libc::minor(device));
        let loop_file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|e| e.to_string())?;
        verify_loop(&loop_file, backing)?;
        path
    } else {
        mount_image(backing)?
    };
    if create {
        fill_outer()?;
    }
    let outer_state = observe(outer).map_err(str::to_owned)?;
    if outer_state.available_bytes != 0 {
        return Err("outer disk did not remain full".into());
    }
    let mut rejected = fs::OpenOptions::new()
        .append(true)
        .open(format!("{OUTER}/competing-writer.bin"))
        .map_err(|e| e.to_string())?;
    // At a page boundary once full, no further byte can allocate a new block.
    if rejected
        .write_all(&vec![0u8; 8192])
        .err()
        .and_then(|e| e.raw_os_error())
        != Some(libc::ENOSPC)
    {
        return Err("outer writer was not refused while reserved workspace usable".into());
    }
    let inner = File::open(INNER).map_err(|e| e.to_string())?;
    if inner.metadata().map_err(|e| e.to_string())?.dev() == outer_state.device {
        return Err("reserved filesystem not isolated".into());
    }
    verify_image(backing)?;
    let mounted = elysiumd::package_workspace_mount::verify(backing, Path::new(INNER))
        .map_err(|e| e.to_string())?;
    let wrong = File::open(format!("{OUTER}/competing-writer.bin")).map_err(|e| e.to_string())?;
    if elysiumd::package_workspace_mount::verify(&wrong, Path::new(INNER)).is_ok()
        || elysiumd::package_workspace_mount::verify(backing, &Path::new(INNER).join("lost+found"))
            .is_ok()
    {
        return Err("wrong backing or subdirectory accepted as recovery root".into());
    }
    Ok(
        json!({"scope":"preallocatedDisposableRecoveryFilesystemOnly","mode":mode,
        "backingBytes":SIZE,"backingAllocatedBytes":backing.metadata().map_err(|e| e.to_string())?.blocks()*512,
        "mountVerification":mounted,"wrongBackingAndSubdirectoryRejected":true,
        "loopDevice":loop_device,"outerAvailableBytes":outer_state.available_bytes,"outerEnospc":true,
        "inner":observe(&inner).map_err(str::to_owned)?,"canExecute":false}),
    )
}
