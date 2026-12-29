//! Size only the detached, unarmed candidate on Data. The installed GPT
//! is a hard boundary, never a request to move or grow a user's partitions.
use super::*;

const MIB: u64 = 1024 * 1024;
const STEP: u64 = 16 * MIB;
const DATA_RESERVE: u64 = super::super::spool::RESERVED_BYTES;
const CODE_MARGIN: u64 = 4 * MIB;

fn no_space() -> io::Error {
    io::Error::from_raw_os_error(libc::ENOSPC)
}

pub(super) fn allocate(file: &File, bytes: u64) -> io::Result<()> {
    let current = file.metadata()?.len();
    let growth = bytes.checked_sub(current).ok_or_else(no_space)?;
    if !bundle::valid_single_payload(bytes) || data_free()? < growth + DATA_RESERVE {
        return Err(no_space());
    }
    let result = unsafe {
        libc::posix_fallocate(
            file.as_raw_fd(),
            current as libc::off_t,
            growth as libc::off_t,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result));
    }
    if file.metadata()?.len() != bytes {
        return Err(refused("candidate allocation length differs"));
    }
    Ok(())
}

fn observe(path: &Path) -> io::Result<crate::package_transaction_budget::Volume> {
    crate::package_transaction_budget::observe(&File::open(path)?).map_err(refused)
}

fn data_free() -> io::Result<u64> {
    Ok(observe(&directory())?.available_bytes)
}

fn plan(signed: u64, slot: u64, data: u64, free: u64, code: u64) -> io::Result<u64> {
    if !bundle::valid_single_payload(signed)
        || !(signed..=bundle::MAX_SINGLE_ROOT_BYTES).contains(&slot)
        || data < DATA_RESERVE
    {
        return Err(no_space());
    }
    let required = code.checked_add(CODE_MARGIN).ok_or_else(no_space)?;
    // Space for metadata, receipts and a little working room after boot.
    // The latter is best-effort on smaller installations.
    let gap = code.saturating_add(STEP).saturating_sub(free);
    if gap == 0 {
        return Ok(signed);
    }
    let limit = slot.min(signed.saturating_add(data - DATA_RESERVE)) / MIB * MIB;
    let wanted = signed.saturating_add(gap).saturating_add(CODE_MARGIN);
    let size = wanted
        .checked_next_multiple_of(STEP)
        .unwrap_or(limit)
        .min(limit);
    if free.saturating_add(size - signed) < required {
        return Err(no_space());
    }
    Ok(size)
}

fn resize(device: &Path, size: u64, uuid: &[u8; 16]) -> io::Result<()> {
    for name in ["/usr/sbin/e2fsck", "/usr/sbin/resize2fs"] {
        let check = name.ends_with("e2fsck");
        let mut command = std::process::Command::new(name);
        if check {
            command.arg("-pf");
        }
        command
            .arg(device)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        let status = crate::package_command::capture(
            &mut command,
            64 * 1024,
            std::time::Duration::from_secs(180),
            false,
        )
        .map_err(io::Error::other)?
        .status;
        if !(status.success() || (check && status.code() == Some(1))) {
            return Err(refused("candidate filesystem expansion failed"));
        }
    }
    let mut after = open_device(device, false)?;
    let mut sb = [0; 1024];
    after.seek(SeekFrom::Start(1024))?;
    after.read_exact(&mut sb)?;
    if &sb[104..120] != uuid || data_growth::ext_geometry(&sb)?.0 != size {
        return Err(refused("expanded candidate capacity or UUID differs"));
    }
    Ok(())
}

pub(in super::super) fn ensure_carry_room(
    root: Mount,
    staging: &mut Option<LoopDevice>,
    signed: u64,
    slot: u64,
    uuid: &[u8; 16],
) -> io::Result<(Mount, u64)> {
    let before = observe(&root.path)?;
    let (bytes, files) =
        app_install::store::projection_demand(Path::new("/"), before.allocation_unit)?;
    let size = plan(signed, slot, data_free()?, before.available_bytes, bytes)?;
    let root = if size > signed {
        let path = directory().join(CANDIDATE);
        let file = checked_file(&path, true)?;
        if file.metadata()?.len() != signed {
            return Err(refused("signed candidate length changed"));
        }
        root.close()?;
        drop(
            staging
                .take()
                .ok_or_else(|| refused("missing candidate loop"))?,
        );
        allocate(&file, size)?;
        file.sync_all()?;
        let grown = LoopDevice::attach(&path, 0, size, false)?;
        resize(grown.path(), size, uuid)?;
        let root = Mount::new(grown.path(), "ext4", "root")?;
        *staging = Some(grown);
        root
    } else {
        root
    };
    let after = observe(&root.path)?;
    if after.allocation_unit != before.allocation_unit
        || after.available_bytes < bytes.saturating_add(CODE_MARGIN)
        || after.available_inodes < files.saturating_add(16)
    {
        return Err(no_space());
    }
    Ok((root, size))
}

pub(super) fn checked_extent(
    proof: &Value,
    signed: u64,
    slot: u64,
    actual: u64,
) -> io::Result<u64> {
    if !bundle::valid_single_payload(signed)
        || !bundle::valid_single_payload(actual)
        || !(signed..=slot).contains(&actual)
        || slot > bundle::MAX_SINGLE_ROOT_BYTES
        || proof["candidateBytes"].as_u64() != Some(actual)
    {
        return Err(refused("configured filesystem extent differs"));
    }
    Ok(actual)
}

#[cfg(test)]
mod tests {
    use super::*;
    const DISK: u64 = 640 * MIB;

    #[test]
    fn expand_only_the_required_candidate_and_bound_both_volumes() {
        assert_eq!(
            plan(ROOT_BYTES, DISK, 512 * MIB, 55 * MIB, 24 * MIB).unwrap(),
            ROOT_BYTES
        );
        assert_eq!(
            plan(ROOT_BYTES, DISK, 512 * MIB, 55 * MIB, 48 * MIB).unwrap(),
            528 * MIB
        );
        assert_eq!(
            plan(ROOT_BYTES, DISK, 512 * MIB, 8 * MIB, 64 * MIB).unwrap(),
            592 * MIB
        );
        assert_eq!(
            plan(ROOT_BYTES, ROOT_BYTES, DATA_RESERVE, 52 * MIB, 48 * MIB).unwrap(),
            ROOT_BYTES
        );
        assert!(plan(ROOT_BYTES, ROOT_BYTES, 512 * MIB, 51 * MIB, 48 * MIB).is_err());
        assert!(plan(ROOT_BYTES, DISK, DATA_RESERVE, 51 * MIB, 48 * MIB).is_err());
        assert!(plan(DISK, ROOT_BYTES, 512 * MIB, 80 * MIB, 1).is_err());
        assert!(plan(ROOT_BYTES, DISK, 512 * MIB, 51 * MIB, u64::MAX).is_err());
    }

    #[test]
    fn extent_binds_file_to_proof_signed_minimum_and_physical_slot() {
        let proof = json!({"candidateBytes": 544 * MIB});
        let size = 544 * MIB;
        assert_eq!(
            checked_extent(&proof, ROOT_BYTES, DISK, size).unwrap(),
            size
        );
        for wrong in [0, size - 1, size + 1, size + MIB, u64::MAX] {
            assert!(checked_extent(&proof, ROOT_BYTES, DISK, wrong).is_err());
        }
        assert!(checked_extent(&proof, size + MIB, DISK, size).is_err());
        assert!(checked_extent(&proof, ROOT_BYTES, size - MIB, size).is_err());
        assert!(checked_extent(&json!({}), ROOT_BYTES, DISK, size).is_err());
        assert!(
            checked_extent(
                &json!({"candidateBytes": size + 1}),
                ROOT_BYTES,
                DISK,
                size + 1
            )
            .is_err()
        );
    }
}
