//! Disposable-worker lifecycle checks for the product private mount scope.
use elysiumd::{package_workspace_mount::private::Namespace, package_workspace_registry::Registry};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
const CATALOG: &str = "/root/package-workspace-catalog";
const IMAGES: &str = "/root/package-candidate-backing/reservations";
const INNER: &str = "/root/package-candidate-store";
fn guard(mode: &str, phase: &str) -> Result<PathBuf, String> {
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu")
        || !["attached", "normal", "failure", "killed"].contains(&mode)
        || !["create", "reopen", "inspect"].contains(&phase)
    {
        return Err("invalid disposable mount worker".into());
    }
    Ok(PathBuf::from(format!(
        "/root/package-private-mounts/{phase}-{mode}"
    )))
}
pub fn worker(id: &str, mode: &str, phase: &str) -> Result<Value, String> {
    let target = guard(mode, phase)?;
    let mut registry =
        Registry::open(Path::new(CATALOG), Path::new(IMAGES)).map_err(|e| e.to_string())?;
    let mut namespace = Namespace::enter().map_err(|e| e.to_string())?;
    registry.with_image(id,|image| {
        let mut mount=None;
        let result=namespace.with_mount(image,&target,|_,receipt| {
            mount=Some(serde_json::to_value(receipt).map_err(std::io::Error::other)?);
            if mode=="killed" {
                println!("{}",json!({"ready":true,"mount":mount}));
                std::io::stdout().flush()?;
                loop { unsafe {libc::pause()}; }
            }
            if mode=="failure" {return Err(std::io::Error::other("injected callback failure"));}
            Ok(())
        });
        if mode=="attached" {
            if result.as_ref().err().is_none_or(|e| e.to_string() != "recovery image already attached to loop device") || mount.is_some() {return Err(std::io::Error::other("already attached image accepted"));}
            return Ok(json!({"alreadyAttachedRejected":true,"canExecute":false}));
        }
        if (mode=="normal" && result.is_err()) || (mode=="failure" && result.is_ok()) || mount.is_none() {
            return Err(std::io::Error::other(format!("unexpected private mount outcome: {result:?}")));
        }
        if mode=="failure" && namespace.with_mount(image,&target,|_,_|Ok(())).is_ok() {
            return Err(std::io::Error::other("failed mount scope reused"));
        }
        if fs::metadata(&target)?.dev()==mount.as_ref().unwrap()["device"].as_u64().unwrap_or(0) {
            return Err(std::io::Error::other("private mount not detached"));
        }
        Ok(json!({"mount":mount,"callbackFailure":mode=="failure","normalUnmount":true,"canExecute":false}))
    }).map_err(|e|e.to_string())
}
fn invoke(id: &str, mode: &str, phase: &str) -> Result<Value, String> {
    let target = guard(mode, phase)?;
    fs::create_dir(&target).map_err(|e| e.to_string())?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    let before = fs::metadata(&target).map_err(|e| e.to_string())?;
    let namespace = fs::metadata("/proc/self/ns/mnt")
        .map_err(|e| e.to_string())?
        .ino();
    let mut command = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    command
        .env_clear()
        .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
        .args(["--private-mount-worker", id, mode, phase]);
    let outcome = elysiumd::package_command::capture(
        &mut command,
        16384,
        Duration::from_secs(if mode == "killed" { 3 } else { 15 }),
        false,
    );
    let report: Value = match outcome {
        Ok(output) if mode != "killed" && output.status.success() => {
            serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())?
        }
        Err(error)
            if mode == "killed"
                && matches!(error.failure, elysiumd::package_command::Failure::Timeout) =>
        {
            let value: Value = serde_json::from_slice(&error.stdout)
                .map_err(|e| format!("mount worker not ready before kill: {e}"))?;
            if value["ready"] != true {
                return Err("worker killed before mount readiness".into());
            }
            value
        }
        other => return Err(format!("private worker failed: {other:?}")),
    };
    let after = fs::metadata(&target).map_err(|e| e.to_string())?;
    if (before.dev(), before.ino()) != (after.dev(), after.ino())
        || fs::metadata("/proc/self/ns/mnt")
            .map_err(|e| e.to_string())?
            .ino()
            != namespace
        || fs::read_dir(&target)
            .map_err(|e| e.to_string())?
            .next()
            .is_some()
    {
        return Err("worker mount leaked into parent namespace".into());
    }
    if mode != "attached" {
        let device = report["mount"]["device"]
            .as_u64()
            .ok_or("worker mount evidence missing")?;
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            if super::reserved::loop_detached(libc::minor(device))? {
                break;
            }
            if std::time::Instant::now() >= deadline {
                return Err("private loop remained attached after worker".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    } else if report["alreadyAttachedRejected"] != true {
        return Err("duplicate attachment guard missing".into());
    }
    // Only this invocation's newly-created empty mountpoint, never recursive.
    fs::remove_dir(&target).map_err(|e| e.to_string())?;
    Ok(report)
}
pub fn run(id: &str, phase: &str) -> Result<Value, String> {
    let parent = Path::new("/root/package-private-mounts");
    if phase == "create" {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(parent)
            .map_err(|e| e.to_string())?;
    }
    let parent_meta = fs::symlink_metadata(parent).map_err(|e| e.to_string())?;
    if !parent_meta.is_dir() || parent_meta.mode() & 0o7777 != 0o700 || parent_meta.uid() != 0 {
        return Err("private test mount parent required".into());
    }

    let attached = invoke(id, "attached", phase)?;
    let mut registry =
        Registry::open(Path::new(CATALOG), Path::new(IMAGES)).map_err(|e| e.to_string())?;
    registry
        .with_image(id, |image| {
            elysiumd::package_workspace_mount::verify(image, Path::new(INNER))?;
            use std::os::fd::AsRawFd;
            let root = File::open(INNER)?;
            if unsafe { libc::syncfs(root.as_raw_fd()) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            drop(root);
            if unsafe { libc::umount2(c"/root/package-candidate-store".as_ptr(), 0) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        })
        .map_err(|e| e.to_string())?;
    drop(registry);
    let normal = invoke(id, "normal", phase)?;
    let failure = invoke(id, "failure", phase)?;
    let killed = invoke(id, "killed", phase)?;
    let private_reconstruction = super::private_recovery::run(id, phase)?;
    Ok(
        json!({"scope":"disposablePrivateMountLifecycleOnly","alreadyAttached":attached,"privateReconstruction":private_reconstruction,
        "normal":normal,"failure":failure,"killed":killed,"parentNamespaceUnchanged":true,"loopsDetached":true,"canExecute":false}),
    )
}
