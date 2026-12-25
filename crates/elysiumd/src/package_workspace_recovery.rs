//! Coordinated reconstruction inside a dedicated private mount worker.
//! Fixed internal layout only; no activation, journal transition, or HTTP authority.
use crate::{
    package_backup,
    package_coordinator::Coordinator,
    package_recovery_inputs,
    package_workspace_mount::{self, private::Namespace},
    package_workspace_registry::Registry,
};
use serde::Serialize;
use std::{fs, io, path::Path};

pub const DESTINATION: &str = "reconstructed-private";
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Receipt {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub restored: package_backup::Receipt,
    pub recovery_inputs: package_recovery_inputs::Receipt,
    pub mounted_root: package_workspace_mount::Receipt,
    pub can_execute: bool,
}
/// Caller retains the configured registry and a dedicated worker namespace.
/// The image layout contains journal/tx-<plan>, backup and service-baseline.
/// The destination is fixed, fresh and never reset after failure or success.
pub fn reconstruct(
    registry: &mut Registry,
    namespace: &mut Namespace,
    plan: &str,
    mountpoint: &Path,
) -> io::Result<Receipt> {
    reconstruct_inner(registry, namespace, plan, mountpoint, false)
}
/// Explicit owned-history variant. Startup reconciliation must already have
/// completed; private reconstruction verifies the retained kernel proof again.
pub fn reconstruct_owned(
    registry: &mut Registry,
    namespace: &mut Namespace,
    plan: &str,
    mountpoint: &Path,
) -> io::Result<Receipt> {
    reconstruct_inner(registry, namespace, plan, mountpoint, true)
}
fn reconstruct_inner(
    registry: &mut Registry,
    namespace: &mut Namespace,
    plan: &str,
    mountpoint: &Path,
    owned: bool,
) -> io::Result<Receipt> {
    registry.with_recovery_plan(plan, |image| {
        namespace.with_mount(image, mountpoint, |root, mounted| {
            let mut coordinator = Coordinator::open(&root.join("journal"))?;
            reconstruct_mounted(&mut coordinator, plan, root, mounted, owned)
        })
    })
}

/// Existing externally configured coordinator, retained across the entire mount
/// and reconstruction. Never searches for a journal in the recovery image.
pub(crate) fn reconstruct_configured(
    coordinator: &mut Coordinator,
    registry: &mut Registry,
    namespace: &mut Namespace,
    plan: &str,
    mountpoint: &Path,
    owned: bool,
) -> io::Result<Receipt> {
    registry.with_recovery_plan(plan, |image| {
        namespace.with_mount(image, mountpoint, |root, mounted| {
            reconstruct_mounted(coordinator, plan, root, mounted, owned)
        })
    })
}
fn reconstruct_mounted(
    coordinator: &mut Coordinator,
    plan: &str,
    root: &Path,
    mounted: &package_workspace_mount::Receipt,
    owned: bool,
) -> io::Result<Receipt> {
    if owned
        && coordinator.inspect()?.iter().any(|(_, state)| {
            matches!(
                state,
                crate::package_transaction::State::Prepared
                    | crate::package_transaction::State::Applying
            )
        })
    {
        return Err(io::Error::other("history requires startup reconciliation"));
    }
    let operation = |inputs: &mut package_recovery_inputs::RecoveryInputs<'_>| {
        let destination = root.join(DESTINATION);
        match fs::symlink_metadata(&destination) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "private reconstruction already exists",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
        let restored = inputs.reconstruct(&destination)?;
        let recovery_inputs = inputs.receipt()?;
        Ok(Receipt {
            scope: "privateMountedReconstructionOnly",
            plan_sha256: plan.into(),
            restored,
            recovery_inputs,
            mounted_root: mounted.clone(),
            can_execute: false,
        })
    };
    if owned {
        coordinator.with_owned_recovery_inputs(
            &format!("tx-{plan}"),
            &root.join("backup"),
            &root.join("service-baseline"),
            operation,
        )
    } else {
        coordinator.with_recovery_inputs(
            &format!("tx-{plan}"),
            &root.join("backup"),
            &root.join("service-baseline"),
            operation,
        )
    }
}
