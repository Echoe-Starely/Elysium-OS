//! Service-configured, originally locked paired workspace allocation only.
//! No raw device formatter, adoption, deletion or package permission.
use crate::{
    package_coordinator::Preparation,
    package_transaction_budget::{Volume, VolumeBudget},
    package_workspace_prepare::{self, Receipt},
    package_workspace_registry::{Assignment, Registry},
};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    io,
    path::{Component, Path, PathBuf},
};

#[derive(Clone, Copy)]
pub struct Directories<'a> {
    pub recovery_catalog: &'a Path,
    pub recovery_images: &'a Path,
    pub candidate_catalog: &'a Path,
    pub candidate_images: &'a Path,
}
impl Directories<'_> {
    fn paths(self) -> [PathBuf; 4] {
        [
            self.recovery_catalog,
            self.recovery_images,
            self.candidate_catalog,
            self.candidate_images,
        ]
        .map(Path::to_path_buf)
    }
}
fn layout(paths: &[PathBuf; 4]) -> io::Result<()> {
    for (index, path) in paths.iter().enumerate() {
        if !path.is_absolute()
            || path == Path::new("/")
            || path
                .components()
                .any(|p| !matches!(p, Component::RootDir | Component::Normal(_)))
            || path
                .as_os_str()
                .as_encoded_bytes()
                .split(|b| *b == b'/')
                .any(|p| p == b".")
            || paths[..index]
                .iter()
                .any(|p| path.starts_with(p) || p.starts_with(path))
        {
            return Err(io::Error::other(
                "distinct absolute allocation roots required",
            ));
        }
    }
    Ok(())
}
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Sizes {
    pub recovery_bytes: u64,
    pub candidate_bytes: u64,
}
impl Sizes {
    fn validate(self) -> io::Result<()> {
        if !package_workspace_prepare::valid_size(self.recovery_bytes)
            || !package_workspace_prepare::valid_size(self.candidate_bytes)
        {
            return Err(io::Error::other("invalid paired workspace sizes"));
        }
        Ok(())
    }
}
/// Open existing role registries in recovery -> candidate order. The configuration
/// retains all four original directories/locks until consumed. Paths and sizes
/// are trusted service configuration, never package, report or HTTP selections.
pub struct Configuration {
    paths: [PathBuf; 4],
    sizes: Sizes,
    recovery: Registry,
    candidate: Registry,
}
impl Configuration {
    pub fn open(directories: Directories<'_>, sizes: Sizes) -> io::Result<Self> {
        sizes.validate()?;
        let paths = directories.paths();
        layout(&paths)?;
        let recovery = Registry::open(&paths[0], &paths[1])?;
        let candidate = Registry::open_candidate(&paths[2], &paths[3])?;
        let value = Self {
            paths,
            sizes,
            recovery,
            candidate,
        };
        value.observe(None)?;
        Ok(value)
    }
    fn observe(&self, plan: Option<&str>) -> io::Result<[Volume; 4]> {
        let recovery = self
            .recovery
            .allocation_volumes(&self.paths[0], &self.paths[1], plan)?;
        let candidate = self
            .candidate
            .allocation_volumes(&self.paths[2], &self.paths[3], plan)?;
        Ok([recovery[0], recovery[1], candidate[0], candidate[1]])
    }
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Demand {
    pub role: &'static str,
    pub purpose: &'static str,
    pub volume: Volume,
    pub additional_bytes: u64,
    pub additional_inodes: u64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Capacity {
    pub scope: &'static str,
    pub demands: Vec<Demand>,
    pub volumes: Vec<VolumeBudget>,
    pub known_budget_fits: bool,
    pub physical_reservation: bool,
    pub can_execute: bool,
}
fn capacity(sizes: Sizes, observed: [Volume; 4]) -> io::Result<Capacity> {
    sizes.validate()?;
    let mut volumes: BTreeMap<u64, VolumeBudget> = BTreeMap::new();
    let mut demands = Vec::new();
    for (index, volume) in observed.into_iter().enumerate() {
        let metadata = volume
            .allocation_unit
            .checked_mul(8)
            .ok_or_else(|| io::Error::other("paired allocation overflow"))?;
        let payload = match index {
            1 => sizes.recovery_bytes,
            3 => sizes.candidate_bytes,
            _ => 0,
        };
        let bytes = metadata
            .checked_add(payload)
            .ok_or_else(|| io::Error::other("paired allocation overflow"))?;
        let bytes = crate::package_footprint::rounded(bytes, volume.allocation_unit)
            .map_err(io::Error::other)?;
        let current = volumes.entry(volume.device).or_insert(VolumeBudget {
            device: volume.device,
            allocation_unit: volume.allocation_unit,
            available_bytes: volume.available_bytes,
            available_inodes: volume.available_inodes,
            required_bytes: crate::package_artifacts::FREE_FLOOR,
            required_inodes: 128,
            fits: false,
        });
        if current.allocation_unit != volume.allocation_unit {
            return Err(io::Error::other("paired allocation unit differs"));
        }
        current.available_bytes = current.available_bytes.min(volume.available_bytes);
        current.available_inodes = current.available_inodes.min(volume.available_inodes);
        current.required_bytes = current
            .required_bytes
            .checked_add(bytes)
            .ok_or_else(|| io::Error::other("paired allocation overflow"))?;
        current.required_inodes = current
            .required_inodes
            .checked_add(8)
            .ok_or_else(|| io::Error::other("paired allocation overflow"))?;
        demands.push(Demand {
            role: if index < 2 { "recovery" } else { "candidate" },
            purpose: if index % 2 == 0 { "catalog" } else { "images" },
            volume,
            additional_bytes: bytes,
            additional_inodes: 8,
        });
    }
    let mut known_budget_fits = true;
    for volume in volumes.values_mut() {
        volume.fits = volume.available_bytes >= volume.required_bytes
            && volume.available_inodes >= volume.required_inodes;
        known_budget_fits &= volume.fits;
    }
    Ok(Capacity {
        scope: "pairedWorkspaceAllocationCapacityOnly",
        demands,
        volumes: volumes.into_values().collect(),
        known_budget_fits,
        physical_reservation: false,
        can_execute: false,
    })
}

fn capacity_with_journal(
    sizes: Sizes,
    observed: [Volume; 4],
    journal: crate::package_transaction_budget::Demand,
) -> io::Result<Capacity> {
    if journal.purpose != crate::package_transaction_budget::Purpose::Journal {
        return Err(io::Error::other("original journal demand required"));
    }
    let mut report = capacity(sizes, observed)?;
    let volume = journal.volume;
    let bytes = crate::package_footprint::rounded(journal.additional_bytes, volume.allocation_unit)
        .map_err(io::Error::other)?;
    let index = match report
        .volumes
        .iter()
        .position(|v| v.device == volume.device)
    {
        Some(index) => index,
        None => {
            report.volumes.push(VolumeBudget {
                device: volume.device,
                allocation_unit: volume.allocation_unit,
                available_bytes: volume.available_bytes,
                available_inodes: volume.available_inodes,
                required_bytes: crate::package_artifacts::FREE_FLOOR,
                required_inodes: 128,
                fits: false,
            });
            report.volumes.len() - 1
        }
    };
    let current = &mut report.volumes[index];
    if current.allocation_unit != volume.allocation_unit {
        return Err(io::Error::other("paired journal allocation unit differs"));
    }
    current.available_bytes = current.available_bytes.min(volume.available_bytes);
    current.available_inodes = current.available_inodes.min(volume.available_inodes);
    current.required_bytes = current
        .required_bytes
        .checked_add(bytes)
        .ok_or_else(|| io::Error::other("paired journal byte overflow"))?;
    current.required_inodes = current
        .required_inodes
        .checked_add(journal.additional_inodes)
        .ok_or_else(|| io::Error::other("paired journal inode overflow"))?;
    current.fits = current.available_bytes >= current.required_bytes
        && current.available_inodes >= current.required_inodes;
    report.known_budget_fits = report.volumes.iter().all(|v| v.fits);
    report.volumes.sort_by_key(|v| v.device);
    report.demands.push(Demand {
        role: "transaction",
        purpose: "journal",
        volume,
        additional_bytes: bytes,
        additional_inodes: journal.additional_inodes,
    });
    report.scope = "pairedWorkspaceAndRemainingJournalCapacityOnly";
    Ok(report)
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Prepared {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub sizes: Sizes,
    pub capacity: Capacity,
    pub recovery: Receipt,
    pub candidate: Receipt,
    pub recovery_assignment: Assignment,
    pub candidate_assignment: Assignment,
    pub transaction_finalized: bool,
    pub can_execute: bool,
}
/// Consume an original locked configuration within the original Preparation.
/// Reobserve both roles and reject existing plan assignments before allocating
/// either image. Format only fresh service-generated IDs; assign only after both
/// filesystem readbacks pass. Cross-catalog assignment is not atomic: failures
/// retain every allocation/partial binding and poison Preparation for reopen.
pub fn allocate(
    preparation: &mut Preparation<'_>,
    mut selected: Configuration,
) -> io::Result<Prepared> {
    preparation
        .prepare_resources(|preparation, plan| allocate_locked(preparation, plan, &mut selected))
}

pub(super) fn allocate_locked(
    preparation: &mut Preparation<'_>,
    plan: &crate::package_transaction::Plan,
    selected: &mut Configuration,
) -> io::Result<Prepared> {
    let digest = plan.digest();
    let observed = selected.observe(Some(&digest))?;
    let journal = preparation.journal_demand()?;
    let capacity = capacity_with_journal(selected.sizes, observed, journal)?;
    if !capacity.known_budget_fits {
        return Err(io::Error::other("insufficient paired workspace space"));
    }
    let recovery =
        package_workspace_prepare::recovery(&mut selected.recovery, selected.sizes.recovery_bytes)?;
    let candidate = package_workspace_prepare::candidate(
        &mut selected.candidate,
        selected.sizes.candidate_bytes,
    )?;
    // Neither successful first formatting nor a diagnostic receipt is a plan
    // binding. Only the original registries publish the two assignments.
    selected.observe(None)?;
    preparation.validate()?;
    let recovery_assignment = selected
        .recovery
        .assign(&recovery.reservation.reservation_id, plan)?;
    let candidate_assignment = selected
        .candidate
        .assign(&candidate.reservation.reservation_id, plan)?;
    selected.observe(None)?;
    Ok(Prepared {
        scope: "preparedRegisteredWorkspacePairOnly",
        plan_sha256: digest,
        sizes: selected.sizes,
        capacity,
        recovery,
        candidate,
        recovery_assignment,
        candidate_assignment,
        transaction_finalized: false,
        can_execute: false,
    })
}

#[path = "package_candidate_storage_mounted.rs"]
mod mounted;
pub(crate) use mounted::prepare_removal;
pub use mounted::{Mountpoints, PreparationReport, prepare_install, prepare_upgrade};

#[cfg(test)]
#[path = "package_candidate_storage_tests.rs"]
mod tests;
