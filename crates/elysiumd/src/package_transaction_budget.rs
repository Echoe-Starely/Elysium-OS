//! Aggregate remaining persistent storage demands. Not a reservation or permit.
//! Already allocated files are reflected in observed free space, never credited
//! as future deletions. Callers must supply every component and retain ownership.
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Purpose {
    Artifacts,
    Candidate,
    Backup,
    Reconstruction,
    Journal,
    Diagnostics,
}
const REQUIRED: [Purpose; 6] = [
    Purpose::Artifacts,
    Purpose::Candidate,
    Purpose::Backup,
    Purpose::Reconstruction,
    Purpose::Journal,
    Purpose::Diagnostics,
];

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Volume {
    pub device: u64,
    pub allocation_unit: u64,
    pub available_bytes: u64,
    pub available_inodes: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Demand {
    pub purpose: Purpose,
    pub volume: Volume,
    /// Additional allocation, including component-specific metadata overhead.
    /// Zero is explicit: e.g. artifacts already fully allocated and verified.
    pub additional_bytes: u64,
    pub additional_inodes: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VolumeBudget {
    pub device: u64,
    pub allocation_unit: u64,
    pub available_bytes: u64,
    pub available_inodes: u64,
    pub required_bytes: u64,
    pub required_inodes: u64,
    pub fits: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Assessment {
    pub plan_sha256: String,
    pub scope: &'static str,
    pub demands: Vec<Demand>,
    pub volumes: Vec<VolumeBudget>,
    pub free_floor_bytes_per_volume: u64,
    pub inode_floor_per_volume: u64,
    pub known_budget_fits: bool,
    pub physical_reservation: bool,
    pub can_execute: bool,
    pub blockers: Vec<&'static str>,
}

/// All six purposes are mandatory, even if a component has no remaining demand.
/// Multiple reconstruction copies must be included together by the caller;
/// no assumed reclamation or phase ordering reduces the simultaneous maximum.
pub fn assess(plan_sha256: String, demands: Vec<Demand>) -> Result<Assessment, &'static str> {
    if !crate::package_transaction::fingerprint(&plan_sha256) || demands.len() != REQUIRED.len() {
        return Err("incompleteTransactionBudget");
    }
    let mut seen = BTreeSet::new();
    let mut volumes: BTreeMap<u64, VolumeBudget> = BTreeMap::new();
    for demand in &demands {
        if !seen.insert(demand.purpose) {
            return Err("duplicateTransactionBudgetComponent");
        }
        let volume = demand.volume;
        let bytes =
            crate::package_footprint::rounded(demand.additional_bytes, volume.allocation_unit)?;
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
            return Err("inconsistentFilesystem");
        }
        // Observations may be taken at different instants. Never sum free space
        // for paths on the same filesystem; use the smaller observation.
        current.available_bytes = current.available_bytes.min(volume.available_bytes);
        current.available_inodes = current.available_inodes.min(volume.available_inodes);
        current.required_bytes = current
            .required_bytes
            .checked_add(bytes)
            .ok_or("spaceOverflow")?;
        current.required_inodes = current
            .required_inodes
            .checked_add(demand.additional_inodes)
            .ok_or("spaceOverflow")?;
    }
    if REQUIRED.iter().any(|purpose| !seen.contains(purpose)) {
        return Err("incompleteTransactionBudget");
    }
    let mut fits = true;
    for volume in volumes.values_mut() {
        volume.fits = volume.available_bytes >= volume.required_bytes
            && volume.available_inodes >= volume.required_inodes;
        fits &= volume.fits;
    }
    let mut blockers = vec![
        "physicalReservationRequired",
        "fullTransactionBudgetIncomplete",
        "liveRecoveryUnavailable",
    ];
    if !fits {
        blockers.push("insufficientTransactionSpace");
    }
    Ok(Assessment {
        plan_sha256,
        scope: "remainingPersistentTransactionCapacityOnly",
        demands,
        volumes: volumes.into_values().collect(),
        free_floor_bytes_per_volume: crate::package_artifacts::FREE_FLOOR,
        inode_floor_per_volume: 128,
        known_budget_fits: fits,
        physical_reservation: false,
        can_execute: false,
        blockers,
    })
}

#[cfg(target_os = "linux")]
pub fn observe(directory: &std::fs::File) -> Result<Volume, &'static str> {
    use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
    let metadata = directory.metadata().map_err(|_| "spaceUnavailable")?;
    if !metadata.is_dir() {
        return Err("budgetDirectoryRequired");
    }
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatvfs(directory.as_raw_fd(), &mut stat) } != 0 {
        return Err("spaceUnavailable");
    }
    if stat.f_flag & libc::ST_RDONLY != 0 {
        return Err("readOnlyTransactionVolume");
    }
    // Validate the allocation unit even for a zero-byte demand.
    crate::package_footprint::rounded(0, stat.f_frsize)?;
    Ok(Volume {
        device: metadata.dev(),
        allocation_unit: stat.f_frsize,
        available_bytes: stat
            .f_bavail
            .checked_mul(stat.f_frsize)
            .ok_or("spaceOverflow")?,
        available_inodes: stat.f_favail,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn demands() -> Vec<Demand> {
        REQUIRED
            .iter()
            .map(|purpose| Demand {
                purpose: *purpose,
                volume: Volume {
                    device: 1,
                    allocation_unit: 4096,
                    available_bytes: 128 * 1024 * 1024,
                    available_inodes: 10000,
                },
                additional_bytes: 1,
                additional_inodes: 1,
            })
            .collect()
    }
    fn run(demands: Vec<Demand>) -> Result<Assessment, &'static str> {
        assess("a".repeat(64), demands)
    }
    #[test]
    fn one_filesystem_is_summed_once_with_per_component_rounding() {
        let report = run(demands()).unwrap();
        assert_eq!(report.volumes.len(), 1);
        assert_eq!(
            report.volumes[0].required_bytes,
            16 * 1024 * 1024 + 6 * 4096
        );
        assert_eq!(report.volumes[0].required_inodes, 134);
        assert!(report.known_budget_fits);
        assert!(!report.physical_reservation && !report.can_execute);
    }
    #[test]
    fn individually_fitting_components_cannot_double_spend_free_space() {
        let mut input = demands();
        for demand in &mut input {
            demand.additional_bytes = 4 * 1024 * 1024;
            demand.volume.available_bytes = 24 * 1024 * 1024;
        }
        let report = run(input).unwrap();
        assert!(!report.known_budget_fits);
        assert!(report.blockers.contains(&"insufficientTransactionSpace"));
    }
    #[test]
    fn different_volumes_each_need_their_own_floor() {
        let mut input = demands();
        input[0].volume.device = 2;
        let report = run(input).unwrap();
        assert_eq!(report.volumes.len(), 2);
        assert_eq!(
            report.volumes.iter().map(|v| v.required_bytes).sum::<u64>(),
            32 * 1024 * 1024 + 6 * 4096
        );
    }
    #[test]
    fn exact_thresholds_and_stale_free_space_are_conservative() {
        let mut input = demands();
        let requirement = run(input.clone()).unwrap().volumes.remove(0);
        input[0].volume.available_bytes = requirement.required_bytes;
        input[0].volume.available_inodes = requirement.required_inodes;
        assert!(run(input.clone()).unwrap().known_budget_fits);
        input[1].volume.available_bytes = requirement.required_bytes - 1;
        assert!(!run(input.clone()).unwrap().known_budget_fits);
        input[1].volume.available_bytes += 1;
        input[2].volume.available_inodes = requirement.required_inodes - 1;
        assert!(!run(input).unwrap().known_budget_fits);
    }
    #[test]
    fn missing_duplicate_inconsistent_and_overflow_demands_fail() {
        let mut input = demands();
        input.pop();
        assert!(run(input).is_err());
        let mut input = demands();
        input[0].purpose = input[1].purpose;
        assert!(run(input).is_err());
        let mut input = demands();
        input[0].volume.allocation_unit = 8192;
        assert!(run(input).is_err());
        let mut input = demands();
        input[0].additional_bytes = u64::MAX;
        assert!(run(input).is_err());
        let mut input = demands();
        input[0].additional_inodes = u64::MAX;
        assert!(run(input).is_err());
        let mut input = demands();
        input[0].volume.allocation_unit = 0;
        assert!(run(input).is_err());
    }
}
