use std::io;

/// The filesystem size that resize2fs can represent within this partition.
/// This mirrors e2fsprogs resize/resize2fs.c::adjust_new_size for the factory
/// ext4 formats. A partial group must fit its own metadata and 50 spare blocks.
pub(crate) fn filesystem_target(sb: &[u8; 1024], partition_bytes: u64) -> io::Result<u64> {
    let field = |offset| {
        u64::from(u32::from_le_bytes(
            sb[offset..offset + 4].try_into().unwrap(),
        ))
    };
    let short = |offset| {
        u64::from(u16::from_le_bytes(
            sb[offset..offset + 2].try_into().unwrap(),
        ))
    };
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported ext4 group geometry",
        )
    };
    let shift = field(24);
    if shift > 6 || short(56) != 0xef53 {
        return Err(invalid());
    }
    let block = 1024 << shift;
    let first = field(20);
    let group_blocks = field(32);
    let inodes = field(40);
    let inode_size = short(88);
    let descriptor = if field(96) & 0x80 != 0 {
        short(254)
    } else {
        32
    };
    if group_blocks == 0
        || group_blocks > block * 8
        || inodes == 0
        || inodes > block * 8
        || !inode_size.is_power_of_two()
        || !(128..=block).contains(&inode_size)
        || !descriptor.is_power_of_two()
        || !(32..=block).contains(&descriptor)
        || first > 1
        || partition_bytes / block <= first
    {
        return Err(invalid());
    }
    let blocks = partition_bytes / block;
    let groups = (blocks - first).div_ceil(group_blocks);
    let last_group = groups - 1;
    let tail = (blocks - first) % group_blocks;
    if groups
        .checked_mul(inodes)
        .is_none_or(|n| n > u64::from(u32::MAX))
    {
        return Err(invalid());
    }
    if tail == 0 || last_group == 0 {
        return Ok(blocks * block);
    }
    let is_power_of = |mut group: u64, base| {
        while group != 0 && group.is_multiple_of(base) {
            group /= base;
        }
        group == 1
    };
    let has_backup = if field(92) & 0x200 != 0 {
        field(if groups == 2 { 588 } else { 592 }) != 0
    } else {
        field(100) & 1 == 0 || [3, 5, 7].iter().any(|&n| is_power_of(last_group, n))
    };
    let mut minimum = 2 + (inodes * inode_size).div_ceil(block) + 50;
    if has_backup {
        minimum += 1 + groups.div_ceil(block / descriptor) + short(206);
    }
    let effective = if tail < minimum {
        blocks - tail
    } else {
        blocks
    };
    Ok(effective * block)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_capacity_and_small_trailing_groups() {
        let mut sb = [0; 1024];
        for (offset, value) in [(24, 2u32), (32, 32768), (40, 8192), (100, 1)] {
            sb[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        sb[56..58].copy_from_slice(&0xef53u16.to_le_bytes());
        sb[88..90].copy_from_slice(&256u16.to_le_bytes());
        let mib = 1024 * 1024;
        for (allocated, measured) in [
            (2048, 2048),
            (2049, 2048),
            (2050, 2048),
            (2051, 2051),
            (31744, 31744),
            (82432, 82432),
        ] {
            assert_eq!(
                filesystem_target(&sb, allocated * mib).unwrap(),
                measured * mib
            );
        }
        // Group 9 carries a sparse backup superblock and reserved descriptor blocks.
        sb[206..208].copy_from_slice(&511u16.to_le_bytes());
        assert_eq!(filesystem_target(&sb, 1156 * mib).unwrap(), 1152 * mib);
        assert_eq!(filesystem_target(&sb, 1157 * mib).unwrap(), 1157 * mib);
        sb[32..36].fill(0);
        assert!(filesystem_target(&sb, 2049 * mib).is_err());
    }
}
