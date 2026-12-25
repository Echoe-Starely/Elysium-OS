use super::*;
const MIB: u64 = 1024 * 1024;
fn sizes() -> Sizes {
    Sizes {
        recovery_bytes: 32 * MIB,
        candidate_bytes: 32 * MIB,
    }
}
fn volumes() -> [Volume; 4] {
    [Volume {
        device: 1,
        allocation_unit: 4096,
        available_bytes: 128 * MIB,
        available_inodes: 16384,
    }; 4]
}
#[test]
fn shared_volume_combines_images_metadata_and_one_floor() {
    let report = capacity(sizes(), volumes()).unwrap();
    assert_eq!(report.volumes.len(), 1);
    assert_eq!(report.demands.len(), 4);
    let volume = &report.volumes[0];
    assert_eq!(volume.required_bytes, 80 * MIB + 32 * 4096);
    assert_eq!(volume.required_inodes, 160);
    assert!(report.known_budget_fits);
    assert!(!report.can_execute && !report.physical_reservation);
}
#[test]
fn individually_fitting_images_cannot_spend_shared_space_twice() {
    let requested = Sizes {
        recovery_bytes: 64 * MIB,
        candidate_bytes: 64 * MIB,
    };
    assert!(volumes()[0].available_bytes > requested.recovery_bytes + 16 * MIB + 32 * 4096);
    let report = capacity(requested, volumes()).unwrap();
    assert!(!report.known_budget_fits);
    assert_eq!(report.volumes[0].required_bytes, 144 * MIB + 32 * 4096);
}
#[test]
fn each_distinct_volume_keeps_its_own_floor() {
    let mut input = volumes();
    for (index, value) in input.iter_mut().enumerate() {
        value.device = index as u64 + 1;
    }
    let report = capacity(sizes(), input).unwrap();
    assert_eq!(report.volumes.len(), 4);
    assert_eq!(
        report.volumes.iter().map(|v| v.required_bytes).sum::<u64>(),
        128 * MIB + 32 * 4096
    );
    assert!(report.known_budget_fits);
}
#[test]
fn exact_boundaries_use_the_smallest_free_observation() {
    let report = capacity(sizes(), volumes()).unwrap();
    let mut input = volumes();
    input[2].available_bytes = report.volumes[0].required_bytes;
    input[3].available_inodes = report.volumes[0].required_inodes;
    assert!(capacity(sizes(), input).unwrap().known_budget_fits);
    input[2].available_bytes -= 1;
    assert!(!capacity(sizes(), input).unwrap().known_budget_fits);
    input[2].available_bytes += 1;
    input[3].available_inodes -= 1;
    assert!(!capacity(sizes(), input).unwrap().known_budget_fits);
    input[1].allocation_unit = 1024;
    assert!(capacity(sizes(), input).is_err());
}
#[test]
fn invalid_sizes_units_and_overflow_are_refused_before_allocating() {
    for bytes in [0, 32 * MIB - 4096, 32 * MIB + 1, 4 * 1024 * MIB + 4096] {
        for recovery in [true, false] {
            let mut request = sizes();
            if recovery {
                request.recovery_bytes = bytes;
            } else {
                request.candidate_bytes = bytes;
            }
            assert!(capacity(request, volumes()).is_err());
        }
    }
    for unit in [0, 3, u64::MAX] {
        let mut input = volumes();
        input[0].allocation_unit = unit;
        assert!(capacity(sizes(), input).is_err());
    }
    let mut input = volumes();
    input[0].allocation_unit = 1u64 << 63;
    assert!(capacity(sizes(), input).is_err());
}

fn journal(volume: Volume) -> crate::package_transaction_budget::Demand {
    crate::package_transaction_budget::Demand {
        purpose: crate::package_transaction_budget::Purpose::Journal,
        volume,
        additional_bytes: 3 * 512 * 1024 + 8 * volume.allocation_unit,
        additional_inodes: 3,
    }
}
#[test]
fn paired_images_and_journal_cannot_spend_the_same_remaining_capacity() {
    let old = capacity(sizes(), volumes()).unwrap();
    let demand = journal(volumes()[0]);
    let required = old.volumes[0].required_bytes + demand.additional_bytes;
    let mut observed = volumes();
    for v in &mut observed {
        v.available_bytes = required - 1;
    }
    assert!(capacity(sizes(), observed).unwrap().known_budget_fits);
    let report = capacity_with_journal(sizes(), observed, demand).unwrap();
    assert!(!report.known_budget_fits);
    assert_eq!(report.volumes.len(), 1);
    assert_eq!(report.demands.len(), 5);
    assert_eq!(report.volumes[0].required_bytes, required);
    assert_eq!(report.volumes[0].required_inodes, 163);
    assert!(!report.can_execute && !report.physical_reservation);
}
#[test]
fn separate_journal_volume_keeps_its_own_floor_and_inode_threshold() {
    let mut v = volumes()[0];
    v.device = 2;
    let bytes = journal(v).additional_bytes;
    v.available_bytes = crate::package_artifacts::FREE_FLOOR + bytes;
    v.available_inodes = 131;
    let report = capacity_with_journal(sizes(), volumes(), journal(v)).unwrap();
    assert!(report.known_budget_fits);
    assert_eq!(report.volumes.len(), 2);
    assert_eq!(report.volumes[1].required_bytes, v.available_bytes);
    v.available_inodes -= 1;
    assert!(
        !capacity_with_journal(sizes(), volumes(), journal(v))
            .unwrap()
            .known_budget_fits
    );
    v.available_inodes += 1;
    v.available_bytes -= 1;
    assert!(
        !capacity_with_journal(sizes(), volumes(), journal(v))
            .unwrap()
            .known_budget_fits
    );
}
#[test]
fn journal_observation_rejects_stale_space_wrong_purpose_units_and_overflow() {
    let mut v = volumes()[0];
    v.available_bytes = 1;
    assert!(
        !capacity_with_journal(sizes(), volumes(), journal(v))
            .unwrap()
            .known_budget_fits
    );
    v = volumes()[0];
    v.allocation_unit = 1024;
    assert!(capacity_with_journal(sizes(), volumes(), journal(v)).is_err());
    let mut d = journal(volumes()[0]);
    d.purpose = crate::package_transaction_budget::Purpose::Artifacts;
    assert!(capacity_with_journal(sizes(), volumes(), d).is_err());
    let mut d = journal(volumes()[0]);
    d.additional_bytes = u64::MAX;
    assert!(capacity_with_journal(sizes(), volumes(), d).is_err());
    let mut d = journal(volumes()[0]);
    d.additional_inodes = u64::MAX;
    assert!(capacity_with_journal(sizes(), volumes(), d).is_err());
}
#[test]
fn configuration_refuses_ambiguous_and_overlapping_paths() {
    let original = [
        "/service/recovery",
        "/disk/recovery",
        "/service/candidate",
        "/disk/candidate",
    ]
    .map(PathBuf::from);
    layout(&original).unwrap();
    for path in [
        "relative",
        "/",
        "/service/./candidate",
        "/disk/../candidate",
        "/service/recovery/sub",
        "/disk",
        "/disk/recovery",
    ] {
        let mut changed = original.clone();
        changed[2] = PathBuf::from(path);
        assert!(layout(&changed).is_err(), "{path}");
    }
}

#[path = "package_candidate_storage_guest_tests.rs"]
mod guest;
