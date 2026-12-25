//! Known candidate files only; no hook effects, APK execution or live recovery permit.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
use crate::package_footprint::rounded;
use serde::Serialize;

pub(crate) const MANIFEST_RESERVE: u64 = 8 * 1024 * 1024;
const INODE_RESERVE: u64 = 128;
#[derive(Clone, Copy)]
pub(crate) struct Volume {
    pub device: u64,
    pub unit: u64,
    pub available_bytes: u64,
    pub available_inodes: u64,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Budget {
    pub plan_sha256: String,
    pub scope: &'static str,
    pub entries: usize,
    pub files: usize,
    pub symlinks: usize,
    pub hardlinks: usize,
    pub link_target_bytes: u64,
    pub extended_attribute_bytes: u64,
    pub restore_attribute_allocation: u64,
    pub directories: usize,
    pub missing: usize,
    pub content_bytes: u64,
    pub backup_allocation_unit: u64,
    pub restore_allocation_unit: u64,
    pub backup_bytes: u64,
    pub backup_inodes: u64,
    pub restore_bytes: u64,
    pub restore_inodes: u64,
    pub manifest_reserve_bytes: u64,
    pub free_floor_bytes: u64,
    pub inode_reserve: u64,
    pub same_filesystem: bool,
    pub required_backup_volume_bytes: u64,
    pub required_backup_volume_inodes: u64,
    pub required_restore_volume_bytes: u64,
    pub required_restore_volume_inodes: u64,
    pub available_backup_bytes: u64,
    pub available_backup_inodes: u64,
    pub available_restore_bytes: u64,
    pub available_restore_inodes: u64,
    pub known_budget_fits: bool,
    pub blockers: Vec<&'static str>,
    pub can_execute: bool,
}
fn add(a: u64, b: u64) -> Result<u64, &'static str> {
    a.checked_add(b).ok_or("spaceOverflow")
}
fn files(sizes: &[u64], unit: u64) -> Result<u64, &'static str> {
    // Validate even an empty list.
    rounded(0, unit)?;
    sizes
        .iter()
        .try_fold(0, |sum, size| add(sum, rounded(*size, unit)?))
}
pub(crate) fn restore_requirement(
    sizes: &[u64],
    directories: usize,
    volume: Volume,
) -> Result<(u64, u64), &'static str> {
    if sizes
        .len()
        .checked_add(directories)
        .is_none_or(|n| n > 16384)
    {
        return Err("backupTooLarge");
    }
    let bytes = add(
        files(sizes, volume.unit)?,
        (directories as u64 + 1)
            .checked_mul(volume.unit)
            .ok_or("spaceOverflow")?,
    )?;
    Ok((
        add(bytes, crate::package_artifacts::FREE_FLOOR)?,
        add(sizes.len() as u64 + directories as u64 + 1, INODE_RESERVE)?,
    ))
}
pub(crate) struct Content(u64);
impl Content {
    pub(crate) fn checked(sizes: impl IntoIterator<Item = u64>) -> Result<Self, &'static str> {
        let bytes = sizes.into_iter().try_fold(0u64, |sum, bytes| {
            if bytes > 16 * 1024 * 1024 {
                return Err("backupTooLarge");
            }
            add(sum, bytes)
        })?;
        if bytes > 64 * 1024 * 1024 {
            return Err("backupTooLarge");
        }
        Ok(Self(bytes))
    }
}
pub(crate) fn calculate(
    plan_sha256: String,
    sizes: &[u64],
    directories: usize,
    missing: usize,
    backup: Volume,
    restore: Volume,
) -> Result<Budget, &'static str> {
    if !crate::package_transaction::fingerprint(&plan_sha256) {
        return Err("invalidBackupRequest");
    }
    sizes
        .len()
        .checked_add(directories)
        .and_then(|n| n.checked_add(missing))
        .ok_or("backupTooLarge")?;
    let content = Content::checked(sizes.iter().copied())?;
    calculate_with_content(
        plan_sha256,
        sizes,
        directories,
        missing,
        backup,
        restore,
        content,
    )
}
// Allocation sizes include link targets and conservative alias blocks. They
// do not all represent regular-file content subject to the body-byte limit.
pub(crate) fn calculate_with_content(
    plan_sha256: String,
    sizes: &[u64],
    directories: usize,
    missing: usize,
    backup: Volume,
    restore: Volume,
    content: Content,
) -> Result<Budget, &'static str> {
    if !crate::package_transaction::fingerprint(&plan_sha256) {
        return Err("invalidBackupRequest");
    }
    let entries = sizes
        .len()
        .checked_add(directories)
        .and_then(|n| n.checked_add(missing))
        .ok_or("backupTooLarge")?;
    let content_bytes = content.0;
    if entries == 0 || entries > 16384 || sizes.iter().any(|bytes| *bytes > 16 * 1024 * 1024) {
        return Err("backupTooLarge");
    }
    let backup_bytes = add(
        add(
            files(sizes, backup.unit)?,
            rounded(MANIFEST_RESERVE, backup.unit)?,
        )?,
        backup.unit,
    )?;
    let backup_inodes = sizes.len() as u64 + 2; // private root and manifest, plus payloads
    let (restore_required, restore_inodes_required) =
        restore_requirement(sizes, directories, restore)?;
    let restore_bytes = restore_required - crate::package_artifacts::FREE_FLOOR;
    let restore_inodes = restore_inodes_required - INODE_RESERVE;
    let same_filesystem = backup.device == restore.device;
    if same_filesystem && backup.unit != restore.unit {
        return Err("inconsistentFilesystem");
    }
    let backup_required = add(
        add(
            backup_bytes,
            if same_filesystem { restore_bytes } else { 0 },
        )?,
        crate::package_artifacts::FREE_FLOOR,
    )?;
    let backup_required_inodes = add(
        add(
            backup_inodes,
            if same_filesystem { restore_inodes } else { 0 },
        )?,
        INODE_RESERVE,
    )?;
    let required_restore_bytes = if same_filesystem {
        backup_required
    } else {
        restore_required
    };
    let required_restore_inodes = if same_filesystem {
        backup_required_inodes
    } else {
        restore_inodes_required
    };
    let known_budget_fits = backup.available_bytes >= backup_required
        && backup.available_inodes >= backup_required_inodes
        && restore.available_bytes >= required_restore_bytes
        && restore.available_inodes >= required_restore_inodes;
    let mut blockers = vec![
        "fullTransactionBudgetIncomplete",
        "scriptSideEffectsUnbounded",
        "liveRecoveryUnavailable",
    ];
    if !known_budget_fits {
        blockers.push("insufficientCandidateBackupBudget");
    }
    Ok(Budget {
        plan_sha256,
        scope: "candidateBackupAndIsolatedRestoreOnly",
        entries,
        files: sizes.len(),
        symlinks: 0,
        hardlinks: 0,
        link_target_bytes: 0,
        extended_attribute_bytes: 0,
        restore_attribute_allocation: 0,
        directories,
        missing,
        content_bytes,
        backup_allocation_unit: backup.unit,
        restore_allocation_unit: restore.unit,
        backup_bytes,
        backup_inodes,
        restore_bytes,
        restore_inodes,
        manifest_reserve_bytes: MANIFEST_RESERVE,
        free_floor_bytes: crate::package_artifacts::FREE_FLOOR,
        inode_reserve: INODE_RESERVE,
        same_filesystem,
        required_backup_volume_bytes: backup_required,
        required_backup_volume_inodes: backup_required_inodes,
        required_restore_volume_bytes: required_restore_bytes,
        required_restore_volume_inodes: required_restore_inodes,
        available_backup_bytes: backup.available_bytes,
        available_backup_inodes: backup.available_inodes,
        available_restore_bytes: restore.available_bytes,
        available_restore_inodes: restore.available_inodes,
        known_budget_fits,
        blockers,
        can_execute: false,
    })
}

pub(crate) fn attribute_allocation(sizes: &[u64], unit: u64) -> Result<u64, &'static str> {
    // Round per object: small attributes on many files may each require a block.
    files(sizes, unit)
}

pub(crate) fn add_attribute_budget(budget: &mut Budget, sizes: &[u64]) -> Result<(), &'static str> {
    let extra = attribute_allocation(sizes, budget.restore_allocation_unit)?;
    budget.extended_attribute_bytes = sizes.iter().try_fold(0, |sum, size| add(sum, *size))?;
    budget.restore_attribute_allocation = extra;
    budget.restore_bytes = add(budget.restore_bytes, extra)?;
    budget.required_restore_volume_bytes = add(budget.required_restore_volume_bytes, extra)?;
    if budget.same_filesystem {
        budget.required_backup_volume_bytes = add(budget.required_backup_volume_bytes, extra)?;
    }
    budget.known_budget_fits = budget.known_budget_fits
        && budget.available_backup_bytes >= budget.required_backup_volume_bytes
        && budget.available_restore_bytes >= budget.required_restore_volume_bytes;
    if !budget.known_budget_fits
        && !budget
            .blockers
            .contains(&"insufficientCandidateBackupBudget")
    {
        budget.blockers.push("insufficientCandidateBackupBudget");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn volume(device: u64, unit: u64) -> Volume {
        Volume {
            device,
            unit,
            available_bytes: 256 * 1024 * 1024,
            available_inodes: 10000,
        }
    }
    #[test]
    fn same_volume_counts_backup_and_restore_without_deletion_credit() {
        let v = volume(1, 4096);
        let b = calculate("a".repeat(64), &[1, 4097, 0], 2, 7, v, v).unwrap();
        assert_eq!(b.entries, 12);
        assert_eq!(b.backup_bytes, 3 * 4096 + MANIFEST_RESERVE + 4096);
        assert_eq!(b.restore_bytes, 6 * 4096);
        assert_eq!(
            b.required_backup_volume_bytes,
            b.backup_bytes + b.restore_bytes + crate::package_artifacts::FREE_FLOOR
        );
        assert_eq!(b.required_backup_volume_inodes, 5 + 6 + 128);
        assert!(b.known_budget_fits);
        assert!(!b.can_execute);
        assert!(b.blockers.contains(&"scriptSideEffectsUnbounded"));
    }

    #[test]
    fn link_allocation_bytes_do_not_consume_regular_content_limit() {
        let v = volume(1, 4096);
        let body = 16 * 1024 * 1024;
        let layout = [body, body, body, body, 1, 3];
        assert_eq!(
            calculate("a".repeat(64), &layout, 0, 0, v, v).err(),
            Some("backupTooLarge")
        );
        let content = Content::checked([body; 4]).unwrap();
        let budget = calculate_with_content("a".repeat(64), &layout, 0, 0, v, v, content).unwrap();
        assert_eq!(budget.content_bytes, 64 * 1024 * 1024);
        assert_eq!(
            budget.backup_bytes,
            64 * 1024 * 1024 + 2 * 4096 + MANIFEST_RESERVE + 4096
        );
        assert_eq!(budget.restore_bytes, 64 * 1024 * 1024 + 3 * 4096);
        assert_eq!(budget.backup_inodes, 8);
        assert_eq!(budget.restore_inodes, 7);
        assert_eq!(
            budget.required_backup_volume_bytes,
            budget.backup_bytes + budget.restore_bytes + crate::package_artifacts::FREE_FLOOR
        );
        assert_eq!(budget.required_backup_volume_inodes, 8 + 7 + INODE_RESERVE);
        assert!(budget.known_budget_fits);
        assert!(!budget.can_execute);
    }

    #[test]
    fn regular_content_still_rejects_oversized_files_and_totals() {
        assert_eq!(
            Content::checked([17 * 1024 * 1024]).err(),
            Some("backupTooLarge")
        );
        assert_eq!(
            Content::checked([16 * 1024 * 1024; 5]).err(),
            Some("backupTooLarge")
        );
        let backup = volume(1, 4096);
        let mut restore = volume(2, 8192);
        let content = Content::checked([64]).unwrap();
        let layout = [64, 1, 4096];
        let budget =
            calculate_with_content("a".repeat(64), &layout, 0, 0, backup, restore, content)
                .unwrap();
        restore.available_bytes = budget.required_restore_volume_bytes - 1;
        let short = calculate_with_content(
            "a".repeat(64),
            &layout,
            0,
            0,
            backup,
            restore,
            Content::checked([64]).unwrap(),
        )
        .unwrap();
        assert!(!short.known_budget_fits);
        assert!(
            short
                .blockers
                .contains(&"insufficientCandidateBackupBudget")
        );
        assert_eq!(short.restore_allocation_unit, 8192);
        assert!(!short.can_execute);
    }

    #[test]
    fn attribute_storage_is_rounded_per_object_and_can_exhaust_restore_budget() {
        let mut backup =
            calculate("a".repeat(64), &[1], 1, 0, volume(1, 4096), volume(2, 4096)).unwrap();
        let before = backup.required_restore_volume_bytes;
        backup.available_restore_bytes = before + 8191;
        add_attribute_budget(&mut backup, &[1, 1]).unwrap();
        assert_eq!(backup.restore_attribute_allocation, 8192);
        assert_eq!(backup.extended_attribute_bytes, 2);
        assert_eq!(backup.required_restore_volume_bytes, before + 8192);
        assert!(!backup.known_budget_fits);
        let mut same =
            calculate("a".repeat(64), &[1], 1, 0, volume(1, 4096), volume(1, 4096)).unwrap();
        let before = same.required_backup_volume_bytes;
        add_attribute_budget(&mut same, &[4097]).unwrap();
        assert_eq!(same.required_backup_volume_bytes, before + 8192);
        assert_eq!(
            same.required_backup_volume_bytes,
            same.required_restore_volume_bytes
        );
    }
    #[test]
    fn separate_volumes_check_each_allocation_unit_bytes_and_inodes() {
        let b = calculate(
            "a".repeat(64),
            &[4097],
            1,
            0,
            volume(1, 4096),
            volume(2, 8192),
        )
        .unwrap();
        assert!(!b.same_filesystem);
        assert_eq!(b.restore_bytes, 3 * 8192);
        let mut short = volume(1, 4096);
        short.available_bytes = b.required_backup_volume_bytes - 1;
        assert!(
            !calculate("a".repeat(64), &[4097], 1, 0, short, volume(2, 8192))
                .unwrap()
                .known_budget_fits
        );
        let mut short = volume(2, 8192);
        short.available_inodes = b.required_restore_volume_inodes - 1;
        assert!(
            !calculate("a".repeat(64), &[4097], 1, 0, volume(1, 4096), short)
                .unwrap()
                .known_budget_fits
        );
    }
    #[test]
    fn restore_rounding_and_attributes_follow_destination_units() {
        let mut small = calculate(
            "a".repeat(64),
            &[1025, 1025],
            2,
            0,
            volume(1, 4096),
            volume(2, 1024),
        )
        .unwrap();
        let mut large = calculate(
            "a".repeat(64),
            &[1025, 1025],
            2,
            0,
            volume(1, 4096),
            volume(2, 8192),
        )
        .unwrap();
        assert_eq!(small.backup_bytes, large.backup_bytes);
        assert_eq!(small.restore_bytes, 7 * 1024);
        assert_eq!(large.restore_bytes, 5 * 8192);
        add_attribute_budget(&mut small, &[1025, 1025]).unwrap();
        add_attribute_budget(&mut large, &[1025, 1025]).unwrap();
        assert_eq!(small.restore_attribute_allocation, 4 * 1024);
        assert_eq!(large.restore_attribute_allocation, 2 * 8192);
        assert_eq!(small.restore_bytes, 11 * 1024);
        assert_eq!(large.restore_bytes, 7 * 8192);
        assert_eq!(small.restore_inodes, large.restore_inodes);
    }

    #[test]
    fn invalid_limits_units_and_overflows_rejected() {
        let v = volume(1, 4096);
        for sizes in [&[][..], &[17 * 1024 * 1024][..], &[16 * 1024 * 1024; 5][..]] {
            assert!(calculate("a".repeat(64), sizes, 0, 0, v, v).is_err());
        }
        assert!(calculate("bad".into(), &[1], 0, 0, v, v).is_err());
        assert!(calculate("a".repeat(64), &[1], 16384, 0, v, v).is_err());
        assert!(calculate("a".repeat(64), &[1], 0, 0, volume(1, 0), v).is_err());
        assert!(calculate("a".repeat(64), &[1], 0, 0, v, volume(1, 8192)).is_err());
        assert!(restore_requirement(&[u64::MAX], 0, v).is_err());
    }
}
