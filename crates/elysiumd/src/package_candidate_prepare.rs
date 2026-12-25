//! Original preparation to fixed candidate inputs and joint recovery binding.
//! Service-selected, already mounted/assigned workspaces only. No activation.
use crate::{
    package_artifacts::{CandidateReport, CandidateTreeReport, PreparedArtifacts},
    package_backup::Receipt,
    package_candidate_resources::open_directory,
    package_candidate_tree,
    package_candidate_worker::Paths,
    package_coordinator::Preparation,
    package_service_state::{self, store::Binding, store::Stored},
    package_transaction::Plan,
    package_transaction_budget::{self, Volume},
    package_workspace_mount::{self, Receipt as Mount},
    package_workspace_registry::Registry,
};
use serde::Serialize;
use std::{
    fs::File,
    io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Candidate {
    pub scope: &'static str,
    pub tree: CandidateTreeReport,
    pub inputs: CandidateReport,
    pub can_execute: bool,
}

/// Both phases use the original private artifact plan while Preparation retains
/// native/global/history locks. Reports are diagnostics, never preparation tokens.
/// Source writers must already be excluded; repeated checks are not a snapshot.
pub fn build_install(
    preparation: &mut Preparation<'_>,
    artifacts: &PreparedArtifacts,
    snapshot: &Path,
    candidate_root: &Path,
) -> io::Result<Candidate> {
    build_update(
        preparation,
        artifacts,
        snapshot,
        candidate_root,
        crate::package_preflight::Action::Install,
    )
}
pub fn build_upgrade(
    preparation: &mut Preparation<'_>,
    artifacts: &PreparedArtifacts,
    snapshot: &Path,
    candidate_root: &Path,
) -> io::Result<Candidate> {
    build_update(
        preparation,
        artifacts,
        snapshot,
        candidate_root,
        crate::package_preflight::Action::Upgrade,
    )
}
fn build_update(
    preparation: &mut Preparation<'_>,
    artifacts: &PreparedArtifacts,
    snapshot: &Path,
    candidate_root: &Path,
    action: crate::package_preflight::Action,
) -> io::Result<Candidate> {
    preparation.prepare_resources(|_, plan| {
        if plan.action != action {
            return Err(io::Error::other("candidate preparation action differs"));
        }
        artifacts.verify_plan(plan).map_err(io::Error::other)?;
        crate::package_candidate_apk::validate_update(plan)?;
        let tree = artifacts
            .build_candidate_tree(snapshot, candidate_root)
            .map_err(io::Error::other)?;
        let inputs = artifacts
            .stage_candidate(candidate_root)
            .map_err(io::Error::other)?;
        Ok(Candidate {
            scope: "preparedCandidateTreeAndInputsOnly",
            tree,
            inputs,
            can_execute: false,
        })
    })
}

pub(crate) fn build_removal(
    plan: &Plan,
    snapshot: &Path,
    candidate_root: &Path,
) -> io::Result<Candidate> {
    crate::package_candidate_apk::validate_removal(plan)?;
    let tree = crate::package_artifacts::build_live_candidate_tree(plan, snapshot, candidate_root)
        .map_err(io::Error::other)?;
    let inputs =
        crate::package_artifacts::stage_removal(plan, candidate_root).map_err(io::Error::other)?;
    Ok(Candidate {
        scope: "preparedCandidateTreeAndInputsOnly",
        tree,
        inputs,
        can_execute: false,
    })
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Capacity {
    pub scope: &'static str,
    pub required_bytes: u64,
    pub required_inodes: u64,
    pub available_bytes: u64,
    pub available_inodes: u64,
    pub can_execute: bool,
}
fn capacity(bytes: u64, inodes: u64, allocation_unit: u64, volume: Volume) -> io::Result<Capacity> {
    if allocation_unit != volume.allocation_unit {
        return Err(io::Error::other("baseline allocation unit differs"));
    }
    // Bounded service envelope plus four journal generations and publication
    // metadata. This is only the remaining baseline phase, not a whole-transaction
    // budget or a reservation of future reconstruction/diagnostic/runtime space.
    let required_bytes = volume
        .allocation_unit
        .checked_mul(16)
        .and_then(|n| n.checked_add(4 * 1024 * 1024))
        .and_then(|n| n.checked_add(bytes))
        .and_then(|n| n.checked_add(crate::package_artifacts::FREE_FLOOR))
        .ok_or_else(|| io::Error::other("baseline space overflow"))?;
    let required_inodes = inodes
        .checked_add(12 + 128)
        .ok_or_else(|| io::Error::other("baseline inode overflow"))?;
    if volume.available_bytes < required_bytes || volume.available_inodes < required_inodes {
        return Err(io::Error::other("insufficient baseline preparation space"));
    }
    Ok(Capacity {
        scope: "remainingJointBaselineCapacityOnly",
        required_bytes,
        required_inodes,
        available_bytes: volume.available_bytes,
        available_inodes: volume.available_inodes,
        can_execute: false,
    })
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryCapacity {
    pub scope: &'static str,
    pub backup_bytes: u64,
    pub backup_inodes: u64,
    pub reconstruction_copies: u32,
    pub reconstruction_bytes: u64,
    pub reconstruction_inodes: u64,
    pub capacity: Capacity,
    pub physical_reservation: bool,
    pub can_execute: bool,
}
fn recovery_capacity(
    backup: (u64, u64),
    reconstruction: (u64, u64),
    allocation_unit: u64,
    volume: Volume,
) -> io::Result<RecoveryCapacity> {
    crate::package_footprint::rounded(0, allocation_unit).map_err(io::Error::other)?;
    if backup.0 == 0 || backup.1 < 2 || reconstruction.0 < allocation_unit || reconstruction.1 == 0
    {
        return Err(io::Error::other("incomplete joint recovery demand"));
    }
    let bytes = backup
        .0
        .checked_add(reconstruction.0)
        .ok_or_else(|| io::Error::other("joint recovery byte overflow"))?;
    let inodes = backup
        .1
        .checked_add(reconstruction.1)
        .ok_or_else(|| io::Error::other("joint recovery inode overflow"))?;
    let mut capacity = capacity(bytes, inodes, allocation_unit, volume)
        .map_err(|error| io::Error::other(format!("joint recovery capacity: {error}")))?;
    let scope = "remainingJointBaselineAndOnePrivateReconstructionOnly";
    capacity.scope = scope;
    Ok(RecoveryCapacity {
        scope,
        backup_bytes: backup.0,
        backup_inodes: backup.1,
        reconstruction_copies: 1,
        reconstruction_bytes: reconstruction.0,
        reconstruction_inodes: reconstruction.1,
        capacity,
        physical_reservation: false,
        can_execute: false,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Recovery {
    pub scope: &'static str,
    pub receipt: Receipt,
    pub service_binding: Binding,
    pub capacity: Capacity,
    pub recovery_capacity: RecoveryCapacity,
    pub recovery_mount: Mount,
    pub candidate_mount: Mount,
    pub candidate_reverified: bool,
    pub services_reverified: bool,
    pub journal_bound: bool,
    pub transaction_finalized: bool,
    pub can_execute: bool,
}
fn identity(file: &File) -> io::Result<(u64, u64)> {
    let meta = file.metadata()?;
    Ok((meta.dev(), meta.ino()))
}

/// Capture all stopped candidate contents and actual service state at fixed
/// backup/service-baseline paths, then bind both originals in one journal update.
/// Original role/plan registries and image locks stay held through binding.
/// Fresh destinations only; any error poisons Preparation, retains partial files
/// and leaves durable history for explicit reopen/reconciliation. No retry token.
pub fn bind_recovery(preparation: &mut Preparation<'_>, paths: Paths<'_>) -> io::Result<Recovery> {
    preparation.prepare_resources(|preparation, plan| {
        crate::package_candidate_entry::validate_plan(plan)?;
        paths.validate()?;
        let mut recovery = Registry::open(paths.recovery_catalog, paths.recovery_images)?;
        recovery.with_recovery_plan(&plan.digest(), |recovery_image| {
            let mut candidate =
                Registry::open_candidate(paths.candidate_catalog, paths.candidate_images)?;
            candidate.with_candidate_plan(&plan.digest(), |candidate_image| {
                bind_mounted(preparation, plan, paths, recovery_image, candidate_image)
            })
        })
    })
}
/// Original registries/images are already held by the paired preparation path.
/// Never reopen their locks or reconstruct authority from an allocation report.
pub(crate) fn bind_mounted(
    preparation: &mut Preparation<'_>,
    plan: &Plan,
    paths: Paths<'_>,
    recovery_image: &File,
    candidate_image: &File,
) -> io::Result<Recovery> {
    let recovery_root = open_directory(paths.recovery_root)?;
    let candidate_root = open_directory(paths.candidate_root)?;
    let recovery_mount = package_workspace_mount::verify(recovery_image, paths.recovery_root)?;
    let candidate_mount =
        package_workspace_mount::verify_candidate(candidate_image, paths.candidate_root, false)?;
    let result = capture(preparation, plan, paths, &recovery_root);
    // Identity/cleanup failures take precedence over phase errors.
    if recovery_mount != package_workspace_mount::verify(recovery_image, paths.recovery_root)?
        || candidate_mount
            != package_workspace_mount::verify_candidate(
                candidate_image,
                paths.candidate_root,
                false,
            )?
        || identity(&recovery_root)? != identity(&open_directory(paths.recovery_root)?)?
        || identity(&candidate_root)? != identity(&open_directory(paths.candidate_root)?)?
    {
        return Err(io::Error::other("baseline workspace identity changed"));
    }
    let (receipt, service_binding, capacity, recovery_capacity) = result?;
    Ok(Recovery {
        scope: "preparedJointCandidateBaselineOnly",
        receipt,
        service_binding,
        capacity,
        recovery_capacity,
        recovery_mount,
        candidate_mount,
        candidate_reverified: true,
        services_reverified: true,
        journal_bound: true,
        transaction_finalized: false,
        can_execute: false,
    })
}

fn destinations(root: &Path) -> io::Result<(PathBuf, PathBuf)> {
    let backup_path = root.join("backup");
    let services_path = root.join("service-baseline");
    for path in [&backup_path, &services_path] {
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            _ => return Err(io::Error::other("baseline destination exists")),
        }
    }
    Ok((backup_path, services_path))
}
fn capture(
    preparation: &mut Preparation<'_>,
    plan: &Plan,
    paths: Paths<'_>,
    storage: &File,
) -> io::Result<(Receipt, Binding, Capacity, RecoveryCapacity)> {
    let (backup_path, services_path) = destinations(paths.recovery_root)?;
    let tree = package_candidate_tree::assess_for_restore(
        paths.candidate_root,
        &backup_path,
        storage,
        plan.digest(),
    )
    .map_err(io::Error::other)?;
    let volume = package_transaction_budget::observe(storage).map_err(io::Error::other)?;
    let capacity = capacity(
        tree.backup_bytes,
        tree.backup_inodes,
        tree.backup_allocation_unit,
        volume,
    )?;
    // Backup and the fixed reconstructed-private destination coexist in this
    // original recovery root. Include both before publishing either baseline;
    // do not count prospective deletion or an already allocated image again.
    if !tree.same_filesystem || tree.restore_allocation_unit != volume.allocation_unit {
        return Err(io::Error::other("joint recovery filesystem differs"));
    }
    let recovery_capacity = recovery_capacity(
        (tree.backup_bytes, tree.backup_inodes),
        (tree.restore_bytes, tree.restore_inodes),
        tree.backup_allocation_unit,
        volume,
    )?;
    let snapshot = package_service_state::capture(&plan.digest()).map_err(io::Error::other)?;
    let mut services = Stored::create(&services_path, &snapshot).map_err(io::Error::other)?;
    services.release_snapshot();
    let backup = package_candidate_tree::capture_for_restore(
        paths.candidate_root,
        &backup_path,
        storage,
        plan.digest(),
    )
    .map_err(io::Error::other)?;
    let receipt = backup.verified_receipt().map_err(io::Error::other)?;
    let observed = package_candidate_tree::observe(paths.candidate_root, plan.digest())
        .map_err(io::Error::other)?;
    if receipt.manifest_sha256 != observed.manifest_sha256 {
        return Err(io::Error::other(
            "candidate changed during baseline preparation",
        ));
    }
    let after = package_service_state::capture(&plan.digest()).map_err(io::Error::other)?;
    if !snapshot
        .compare(&after)
        .map_err(io::Error::other)?
        .matches_except_process_ids
    {
        return Err(io::Error::other(
            "services changed during baseline preparation",
        ));
    }
    drop((snapshot, after));
    services.validate().map_err(io::Error::other)?;
    preparation.bind_recovery(&backup, &services)?;
    Ok((receipt, services.binding(), capacity, recovery_capacity))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn volume() -> Volume {
        Volume {
            device: 1,
            allocation_unit: 4096,
            available_bytes: 128 * 1024 * 1024,
            available_inodes: 16384,
        }
    }
    #[test]
    fn joint_baseline_requires_combined_capacity_and_preserves_floors() {
        let report = capacity(8 * 1024 * 1024, 100, 4096, volume()).unwrap();
        assert_eq!(report.required_bytes, 28 * 1024 * 1024 + 16 * 4096);
        assert_eq!(report.required_inodes, 240);
        assert!(!report.can_execute);
        let mut exact = volume();
        exact.available_bytes = report.required_bytes;
        exact.available_inodes = report.required_inodes;
        capacity(8 * 1024 * 1024, 100, 4096, exact).unwrap();
        exact.available_bytes -= 1;
        assert!(capacity(8 * 1024 * 1024, 100, 4096, exact).is_err());
        exact.available_bytes += 1;
        exact.available_inodes -= 1;
        assert!(capacity(8 * 1024 * 1024, 100, 4096, exact).is_err());
    }
    #[test]
    fn baseline_budget_rejects_overflow_and_changed_allocation_units() {
        assert!(capacity(u64::MAX, 0, 4096, volume()).is_err());
        assert!(capacity(0, u64::MAX, 4096, volume()).is_err());
        assert!(capacity(0, 0, 1024, volume()).is_err());
        let mut huge = volume();
        huge.allocation_unit = u64::MAX;
        assert!(capacity(0, 0, u64::MAX, huge).is_err());
    }
    #[test]
    fn recovery_budget_combines_backup_and_one_restore_without_reusing_free_space() {
        let backup = (8 * 1024 * 1024, 100);
        let restore = (20 * 1024 * 1024, 200);
        let report = recovery_capacity(backup, restore, 4096, volume()).unwrap();
        assert_eq!(report.reconstruction_copies, 1);
        assert_eq!(report.capacity.required_bytes, 48 * 1024 * 1024 + 16 * 4096);
        assert_eq!(report.capacity.required_inodes, 440);
        assert!(
            !report.physical_reservation && !report.can_execute && !report.capacity.can_execute
        );
        let mut exact = volume();
        exact.available_bytes = report.capacity.required_bytes;
        exact.available_inodes = report.capacity.required_inodes;
        recovery_capacity(backup, restore, 4096, exact).unwrap();
        exact.available_bytes -= 1;
        // Both individual demands fit, but their simultaneous sum does not.
        capacity(backup.0, backup.1, 4096, exact).unwrap();
        assert!(exact.available_bytes >= restore.0 + crate::package_artifacts::FREE_FLOOR);
        assert!(recovery_capacity(backup, restore, 4096, exact).is_err());
        exact.available_bytes += 1;
        exact.available_inodes -= 1;
        assert!(recovery_capacity(backup, restore, 4096, exact).is_err());
    }
    #[test]
    fn recovery_budget_refuses_missing_root_overflow_or_changed_allocation_units() {
        for (backup, restore) in [
            ((u64::MAX, 2), (4096, 1)),
            ((4096, u64::MAX), (4096, 1)),
            ((0, 2), (4096, 1)),
            ((4096, 1), (4096, 1)),
            ((4096, 2), (4095, 1)),
            ((4096, 2), (4096, 0)),
        ] {
            assert!(recovery_capacity(backup, restore, 4096, volume()).is_err());
        }
        assert!(recovery_capacity((4096, 2), (4096, 1), 1024, volume()).is_err());
        for unit in [0, 3, u64::MAX] {
            assert!(recovery_capacity((4096, 2), (4096, 1), unit, volume()).is_err());
        }
    }
    #[test]
    fn partial_baselines_and_symlinks_are_preserved_without_adoption() {
        use std::{
            fs,
            os::unix::fs::symlink,
            time::{SystemTime, UNIX_EPOCH},
        };
        let root = std::env::temp_dir().join(format!(
            "candidate-preparation-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        for name in ["backup", "service-baseline"] {
            destinations(&root).unwrap();
            let path = root.join(name);
            fs::create_dir(&path).unwrap();
            fs::write(path.join("partial"), b"retained failure").unwrap();
            assert!(destinations(&root).is_err());
            assert_eq!(fs::read(path.join("partial")).unwrap(), b"retained failure");
            fs::remove_file(path.join("partial")).unwrap();
            fs::remove_dir(&path).unwrap();
            symlink("missing", &path).unwrap();
            assert!(destinations(&root).is_err());
            assert_eq!(fs::read_link(&path).unwrap(), Path::new("missing"));
            fs::remove_file(path).unwrap();
            assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        }
        fs::remove_dir(&root).unwrap();
    }
}
