//! Real product reconstruction in a disposable private mount worker.
use elysiumd::{
    package_workspace_mount::private::Namespace, package_workspace_recovery,
    package_workspace_registry::Registry,
};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
const CATALOG: &str = "/root/package-workspace-catalog";
const IMAGES: &str = "/root/package-candidate-backing/reservations";
fn target(mode: &str) -> Result<PathBuf, String> {
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu")
        || !["unreconciled", "reconstruct", "replay"].contains(&mode)
    {
        return Err("invalid private reconstruction test mode".into());
    }
    Ok(PathBuf::from(format!(
        "/root/package-private-mounts/recovery-{mode}"
    )))
}
pub fn worker(id: &str, plan: &str, mode: &str) -> Result<Value, String> {
    let root = target(mode)?;
    let mut registry =
        Registry::open(Path::new(CATALOG), Path::new(IMAGES)).map_err(|e| e.to_string())?;
    if registry
        .assignment(plan)
        .map_err(|e| e.to_string())?
        .reservation_id
        != id
    {
        return Err("test plan selected wrong image".into());
    }
    let mut namespace = Namespace::enter().map_err(|e| e.to_string())?;
    let owned = std::env::var("ELYSIUM_OWNED_CANDIDATE").as_deref() == Ok("1");
    let outcome = if owned {
        package_workspace_recovery::reconstruct_owned(&mut registry, &mut namespace, plan, &root)
    } else {
        package_workspace_recovery::reconstruct(&mut registry, &mut namespace, plan, &root)
    };
    match outcome {
        Ok(receipt) if mode == "reconstruct" => {
            serde_json::to_value(receipt).map_err(|e| e.to_string())
        }
        Err(error)
            if mode == "unreconciled"
                && error.to_string() == "history requires startup reconciliation" =>
        {
            Ok(json!({"unreconciledRejected":true,"canExecute":false}))
        }
        Err(error) if mode == "replay" && error.kind() == std::io::ErrorKind::AlreadyExists => {
            Ok(json!({"existingDestinationRejected":true,"canExecute":false}))
        }
        other => Err(format!(
            "unexpected private recovery outcome: {}",
            match other {
                Ok(_) => "unexpected success".into(),
                Err(e) => e.to_string(),
            }
        )),
    }
}
fn invoke(id: &str, plan: &str, mode: &str) -> Result<Value, String> {
    let root = target(mode)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .map_err(|e| e.to_string())?;
    let original = fs::metadata(&root).map_err(|e| e.to_string())?;
    let namespace = fs::metadata("/proc/self/ns/mnt")
        .map_err(|e| e.to_string())?
        .ino();
    let mut command = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    command
        .env_clear()
        .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
        .args(["--private-recovery-worker", id, plan, mode]);
    if super::owned_execution::enabled() {
        command.env("ELYSIUM_OWNED_CANDIDATE", "1");
    }
    let output =
        elysiumd::package_command::capture(&mut command, 65536, Duration::from_secs(45), false)
            .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "private recovery worker: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let report: Value = serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())?;
    let after = fs::metadata(&root).map_err(|e| e.to_string())?;
    if (original.dev(), original.ino()) != (after.dev(), after.ino())
        || fs::metadata("/proc/self/ns/mnt")
            .map_err(|e| e.to_string())?
            .ino()
            != namespace
        || fs::read_dir(&root)
            .map_err(|e| e.to_string())?
            .next()
            .is_some()
    {
        return Err("private recovery mount leaked".into());
    }
    if mode == "reconstruct" {
        let device = report["mountedRoot"]["device"]
            .as_u64()
            .ok_or("recovery mount receipt missing")?;
        if !super::reserved::loop_detached(libc::minor(device))? {
            return Err("private recovery loop still attached".into());
        }
        if report["scope"] != "privateMountedReconstructionOnly"
            || report["planSha256"] != plan
            || report["canExecute"] != false
        {
            return Err("private recovery receipt mismatch".into());
        }
    }
    fs::remove_dir(root).map_err(|e| e.to_string())?;
    Ok(report)
}
pub fn run(id: &str, phase: &str) -> Result<Value, String> {
    if std::env::var("ELYSIUM_RESERVED_JOURNAL").as_deref() != Ok("1") {
        return Ok(Value::Null);
    }
    let plan = std::env::var("ELYSIUM_RESERVED_PLAN")
        .map_err(|_| "expected private recovery plan missing")?;
    if phase == "reopen" && std::env::var("ELYSIUM_RESERVED_EXPECT_APPLYING").as_deref() == Ok("1")
    {
        return invoke(id, &plan, "unreconciled");
    }
    if phase != "inspect" {
        return Ok(Value::Null);
    }
    let reconstructed = invoke(id, &plan, "reconstruct")?;
    let replay = invoke(id, &plan, "replay")?;
    if replay["existingDestinationRejected"] != true {
        return Err("private reconstruction replay was not rejected".into());
    }
    Ok(
        json!({"reconstructed":reconstructed,"replay":replay,"parentNamespaceUnchanged":true,"canExecute":false}),
    )
}
