//! Explicit disposable APK ownership provisioning; retained frozen identities.
use elysiumd::{package_transaction::Record, package_workload::Quiescent};
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    time::{Duration, Instant},
};
const ROOT: &str = "/sys/fs/cgroup/elysium-packages";
pub fn enabled() -> bool {
    std::env::var("ELYSIUM_OWNED_CANDIDATE").as_deref() == Ok("1")
}
pub struct Root {
    controllers: super::resources::Controllers,
    identity: (u64, u64),
}
impl Root {
    pub fn create() -> Result<Self, String> {
        if !enabled()
            || std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu")
        {
            return Err("disposable owned execution required".into());
        }
        let controllers = super::resources::Controllers::enable_for_disposable_guest()?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(ROOT)
            .map_err(|e| e.to_string())?;
        let meta = fs::metadata(ROOT).map_err(|e| e.to_string())?;
        fs::write(
            format!("{ROOT}/cgroup.subtree_control"),
            b"+cpu +memory +pids",
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            controllers,
            identity: (meta.dev(), meta.ino()),
        })
    }
    pub fn finish_recovered(
        record: &Record,
        controllers: super::resources::Controllers,
    ) -> Result<Value, String> {
        super::coordinator_crash::guard()?;
        Quiescent::observe(record).map_err(|e| e.to_string())?;
        let meta = fs::metadata(ROOT).map_err(|e| e.to_string())?;
        Self {
            controllers,
            identity: (meta.dev(), meta.ino()),
        }
        .finish(record)
    }
    pub fn finish(self, record: &Record) -> Result<Value, String> {
        let proof = Quiescent::observe(record).map_err(|e| e.to_string())?;
        let binding = record
            .workload
            .as_ref()
            .ok_or("owned execution binding missing")?;
        let meta = fs::metadata(ROOT).map_err(|e| e.to_string())?;
        if self.identity != (meta.dev(), meta.ino()) {
            return Err("owned execution root changed".into());
        }
        let run = format!("{ROOT}/run-{}", binding.run_id);
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            proof.verify(record).map_err(|e| e.to_string())?;
            match fs::write(
                format!("{run}/cgroup.subtree_control"),
                b"-cpu -memory -pids",
            ) {
                Ok(()) => break,
                Err(e) if e.raw_os_error() == Some(libc::EBUSY) && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        fs::write(
            format!("{ROOT}/cgroup.subtree_control"),
            b"-cpu -memory -pids",
        )
        .map_err(|e| e.to_string())?;
        let result = self.controllers.finish()?;
        proof.verify(record).map_err(|e| e.to_string())?;
        Ok(result)
    }
}

/// Fixture-only lifecycle entry. Plan fingerprint describes the locked outer
/// system; the sealed journal baseline separately pins the private target tree.
pub fn lifecycle(
    mut coordinator: elysiumd::package_coordinator::Coordinator,
    plan: &elysiumd::package_transaction::Plan,
    native: elysiumd::package_native_lock::NativeApkLock,
) -> Result<(Value, Value, elysiumd::package_coordinator::Coordinator), String> {
    use std::path::Path;
    let mut prepared = coordinator
        .prepare_with_native(plan.clone(), native)
        .map_err(|e| e.to_string())?;
    let mut baseline = super::persistence::baseline_prepared(
        Path::new("/tmp/elysium-package-candidate/rootfs"),
        plan,
        &mut prepared,
    )?;
    let root = Root::create()?;
    let mut report = super::private_candidate::run_preparation(prepared, plan)?;
    let record = coordinator.current().ok_or("lifecycle history missing")?;
    let restored = root.finish(record)?;
    report["controllerSettings"] = restored.clone();
    report["privateExecution"]["supervisorControllers"] = restored;
    report["privateExecution"]["persistedWorkload"] =
        serde_json::to_value(&record.workload).map_err(|e| e.to_string())?;
    baseline["journalState"] = serde_json::json!("applying");
    Ok((report, baseline, coordinator))
}
