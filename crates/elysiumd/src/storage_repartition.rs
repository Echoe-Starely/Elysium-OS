//! Geometry planning for the two-region Elysium storage layout.
//!
//! This module is deliberately side-effect free. The maintenance executor must
//! validate the live disk again immediately before changing GPT or filesystems.

use std::io;

pub const SECTOR_BYTES: u64 = 512;
pub const ALIGNMENT_SECTORS: u64 = 2048;
pub const GPT_RESERVED_SECTORS: u64 = 33;
pub const MIN_SYSTEM_BYTES: u64 = 1024 * 1024 * 1024;
pub const MIN_APPLICATION_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionExtent {
    pub start_sector: u64,
    pub sectors: u64,
}

impl PartitionExtent {
    pub fn end_sector(self) -> io::Result<u64> {
        self.start_sector
            .checked_add(self.sectors)
            .ok_or_else(|| io::Error::other("partition extent overflow"))
    }

    pub fn bytes(self) -> io::Result<u64> {
        self.sectors
            .checked_mul(SECTOR_BYTES)
            .ok_or_else(|| io::Error::other("partition byte count overflow"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CanonicalLayout {
    pub disk_sectors: u64,
    pub efi: PartitionExtent,
    /// The only system partition on single-root installations, or slot A on legacy disks.
    pub root_a: PartitionExtent,
    pub root_b: Option<PartitionExtent>,
    pub data: PartitionExtent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionLayout {
    pub system_bytes: u64,
    pub applications_bytes: u64,
    pub unallocated_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RepartitionPlan {
    pub layout: CanonicalLayout,
    pub regions: RegionLayout,
    pub target_system_bytes: u64,
    pub target_applications_bytes: u64,
}

fn aligned(value: u64) -> bool {
    value.is_multiple_of(ALIGNMENT_SECTORS)
}

fn aligned_down(value: u64) -> u64 {
    value / ALIGNMENT_SECTORS * ALIGNMENT_SECTORS
}

pub fn validate_layout(layout: CanonicalLayout) -> io::Result<()> {
    let mut next = ALIGNMENT_SECTORS;
    for partition in [
        Some(layout.efi),
        Some(layout.root_a),
        layout.root_b,
        Some(layout.data),
    ]
    .into_iter()
    .flatten()
    {
        if partition.start_sector != next || partition.sectors == 0 || !aligned(partition.sectors) {
            return Err(io::Error::other(
                "expected contiguous, nonempty, MiB-aligned partitions",
            ));
        }
        next = partition.end_sector()?;
    }
    // Existing compact single-slot factory disks have a 512 MiB or larger
    // root. Offline updates replace exactly one 512 MiB image. This check
    // describes the source only, plan() still enforces the new layout minimum.
    let minimum_slot = MIN_SYSTEM_BYTES / 2;
    if next > layout.disk_sectors.saturating_sub(GPT_RESERVED_SECTORS)
        || layout.root_a.bytes()? < minimum_slot
        || layout
            .root_b
            .is_some_and(|b| b.sectors != layout.root_a.sectors)
    {
        return Err(io::Error::other(
            "partition layout violates protected extents",
        ));
    }
    Ok(())
}

pub fn current_regions(layout: CanonicalLayout) -> io::Result<RegionLayout> {
    validate_layout(layout)?;
    let system_bytes = layout
        .root_a
        .bytes()?
        .checked_add(
            layout
                .root_b
                .map(PartitionExtent::bytes)
                .transpose()?
                .unwrap_or(0),
        )
        .ok_or_else(|| io::Error::other("system byte count overflow"))?;
    let applications_bytes = layout.data.bytes()?;
    let tail = aligned_down(layout.disk_sectors - GPT_RESERVED_SECTORS)
        .checked_sub(layout.data.end_sector()?)
        .ok_or_else(|| io::Error::other("invalid disk tail"))?
        .checked_mul(SECTOR_BYTES)
        .ok_or_else(|| io::Error::other("disk byte count overflow"))?;
    Ok(RegionLayout {
        system_bytes,
        applications_bytes,
        unallocated_bytes: tail,
    })
}

pub fn plan(
    layout: CanonicalLayout,
    target_system_bytes: u64,
    target_applications_bytes: u64,
) -> io::Result<RepartitionPlan> {
    let current = current_regions(layout)?;
    // GPT validation also calls plan() for a byte-for-byte, in-place
    // single-slot update. Only an unchanged source can keep compact extents.
    if layout.root_b.is_none()
        && target_system_bytes == current.system_bytes
        && target_applications_bytes == current.applications_bytes
    {
        return Ok(RepartitionPlan {
            layout,
            regions: current,
            target_system_bytes,
            target_applications_bytes,
        });
    }
    if target_system_bytes < MIN_SYSTEM_BYTES
        || target_applications_bytes < MIN_APPLICATION_BYTES
        || !target_system_bytes.is_multiple_of(ALIGNMENT_SECTORS * SECTOR_BYTES)
        || !target_applications_bytes.is_multiple_of(ALIGNMENT_SECTORS * SECTOR_BYTES)
    {
        return Err(io::Error::other(
            "target regions must be aligned and above minimums",
        ));
    }
    let total_regions = target_system_bytes
        .checked_add(target_applications_bytes)
        .ok_or_else(|| io::Error::other("target region byte count overflow"))?;
    let available = current
        .system_bytes
        .checked_add(current.applications_bytes)
        .and_then(|value| value.checked_add(current.unallocated_bytes))
        .ok_or_else(|| io::Error::other("available byte count overflow"))?;
    if total_regions > available {
        return Err(io::Error::other(
            "target regions exceed available disk capacity",
        ));
    }
    let root_count = if layout.root_b.is_some() { 2 } else { 1 };
    if !target_system_bytes.is_multiple_of(root_count * ALIGNMENT_SECTORS * SECTOR_BYTES) {
        return Err(io::Error::other(
            "system target cannot be split into two aligned roots",
        ));
    }
    let efi_end = layout.efi.end_sector()?;
    let root_sectors = target_system_bytes / root_count / SECTOR_BYTES;
    let root_a = PartitionExtent {
        start_sector: efi_end,
        sectors: root_sectors,
    };
    let root_end = root_a.end_sector()?;
    let root_b = layout.root_b.map(|_| PartitionExtent {
        start_sector: root_end,
        sectors: root_sectors,
    });
    let data_start = root_b.unwrap_or(root_a).end_sector()?;
    let data = PartitionExtent {
        start_sector: data_start,
        sectors: target_applications_bytes / SECTOR_BYTES,
    };
    let end = data.end_sector()?;
    if end > layout.disk_sectors.saturating_sub(GPT_RESERVED_SECTORS) {
        return Err(io::Error::other("target partition reaches GPT reserve"));
    }
    Ok(RepartitionPlan {
        layout: CanonicalLayout {
            root_a,
            root_b,
            data,
            ..layout
        },
        regions: current,
        target_system_bytes,
        target_applications_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> CanonicalLayout {
        let efi = PartitionExtent {
            start_sector: 2048,
            sectors: 128 * 2048,
        };
        let root_sectors = 15 * 1024 * 1024 * 1024 / SECTOR_BYTES;
        let root_a = PartitionExtent {
            start_sector: efi.end_sector().unwrap(),
            sectors: root_sectors,
        };
        let root_b = PartitionExtent {
            start_sector: root_a.end_sector().unwrap(),
            sectors: root_sectors,
        };
        let data = PartitionExtent {
            start_sector: root_b.end_sector().unwrap(),
            sectors: 1024 * 2048,
        };
        CanonicalLayout {
            disk_sectors: data.end_sector().unwrap() + 90 * 1024 * 2048,
            efi,
            root_a,
            root_b: Some(root_b),
            data,
        }
    }

    #[test]
    fn compact_factory_is_a_valid_source_but_not_a_resize_target() {
        for mib in [511, 512, 640, 1024] {
            let mut source = fixture();
            source.root_b = None;
            source.root_a.sectors = mib * ALIGNMENT_SECTORS;
            source.data.start_sector = source.root_a.end_sector().unwrap();
            assert_eq!(current_regions(source).is_ok(), mib >= 512);
            assert!(plan(source, MIN_SYSTEM_BYTES / 2, MIN_APPLICATION_BYTES).is_err());
            if mib >= 512 {
                let bytes = source.root_a.bytes().unwrap();
                let data = source.data.bytes().unwrap();
                assert_eq!(plan(source, bytes, data).unwrap().layout, source);
                assert!(plan(source, bytes, data - 1).is_err());
            }
        }
    }

    #[test]
    fn computes_two_regions_and_unallocated_tail() {
        let regions = current_regions(fixture()).unwrap();
        assert_eq!(regions.system_bytes, 30 * 1024 * 1024 * 1024);
        assert_eq!(regions.applications_bytes, 1024 * 1024 * 1024);
        assert!(regions.unallocated_bytes > 80 * 1024 * 1024 * 1024);
    }

    #[test]
    fn rejects_targets_below_protected_minimums() {
        let result = plan(fixture(), MIN_SYSTEM_BYTES - 1, MIN_APPLICATION_BYTES);
        assert!(result.is_err());
    }

    #[test]
    fn plans_aligned_system_and_application_regions() {
        let result = plan(fixture(), 32 * 1024 * 1024 * 1024, 8 * 1024 * 1024 * 1024).unwrap();
        assert_eq!(
            result.layout.root_a.bytes().unwrap(),
            16 * 1024 * 1024 * 1024
        );
        assert_eq!(result.layout.data.bytes().unwrap(), 8 * 1024 * 1024 * 1024);
        assert!(
            result.layout.data.end_sector().unwrap()
                <= fixture().disk_sectors - GPT_RESERVED_SECTORS
        );
    }
}
