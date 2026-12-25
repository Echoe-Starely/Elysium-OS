//! No mounts, device opens, command execution or state writes on the HTTP read path.
use super::*;
use crate::{
    contract::SnapshotSource,
    system_update::{Installed, Operation, Slot, Snapshot},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Image {
    schema_version: u32,
    product: String,
    development: bool,
    package: ImagePackage,
}
#[derive(Deserialize)]
struct ImagePackage {
    name: String,
    version: String,
}
fn operation(record: &PreparedUpdate) -> io::Result<Operation> {
    let source =
        Slot::parse(&record.active_slot).ok_or_else(|| refused("invalid recorded source slot"))?;
    let candidate = Slot::parse(&record.candidate_slot)
        .ok_or_else(|| refused("invalid recorded candidate slot"))?;
    if record.schema_version != 1
        || !valid_candidate(&record.active_slot,&record.candidate_slot)
        || record.release_counter == 0
        || !crate::system_update::valid_version(&record.version)
        || !["preparing", "prepared", "armed", "confirmed"].contains(&record.phase.as_str())
        || record.manifest_sha256.len() != 64
        || !record
            .manifest_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(refused("invalid recorded update state"));
    }
    Ok(Operation {
        version: record.version.clone(),
        release_counter: record.release_counter.to_string(),
        source_slot: source,
        candidate_slot: candidate,
        recorded_phase: record.phase.clone(),
        manifest_sha256: record.manifest_sha256.clone(),
    })
}
fn optional_record(path: &Path) -> io::Result<Option<PreparedUpdate>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    json_file(path).map(Some)
}
fn observe_lock() -> io::Result<(bool, Option<File>)> {
    let f = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open("/tmp/elysium-system-update.lock")
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((false, None)),
        Err(e) => return Err(e),
    };
    let m = f.metadata()?;
    if !m.is_file() || m.uid() != 0 || m.nlink() != 1 || m.len() != 0 || m.mode() & 0o7777 != 0o600
    {
        return Err(refused("invalid update lock observation"));
    }
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
        return Ok((false, Some(f)));
    }
    if io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock {
        Ok((true, None))
    } else {
        Err(io::Error::last_os_error())
    }
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RestoreIdentity {
    recovery_point_id: String,
    manifest_sha256: String,
}

pub fn snapshot(observed: u64) -> io::Result<Snapshot> {
    observe(observed, false).map(|(status, _)| status)
}

pub(crate) fn restore_snapshot() -> io::Result<serde_json::Value> {
    let (status, restore) = observe(0, true)?;
    if !status.available {
        return Err(refused("installed A/B restore status is unavailable"));
    }
    Ok(serde_json::json!({ "schemaVersion":1, "phase":status.phase, "operation":restore }))
}

fn observe(
    observed: u64,
    include_restore: bool,
) -> io::Result<(Snapshot, Option<RestoreIdentity>)> {
    let unsupported =
        |issue| Snapshot::unavailable(SnapshotSource::Openwrt, observed, false, issue);
    if !Path::new("/etc/elysium/ab-layout.json").try_exists()?
        || !Path::new(STATE).join("policy.json").try_exists()?
    {
        return Ok((unsupported("abLayoutUnavailable"), None));
    }
    let (busy, _shared) = observe_lock()?;
    let layout: Layout = json_file(Path::new("/etc/elysium/ab-layout.json"))?;
    let policy: InstalledPolicy = json_file(&Path::new(STATE).join("policy.json"))?;
    let image: Image = json_file(Path::new("/etc/elysium/image.json"))?;
    if layout.partition_names().is_err()
        || policy.schema_version != 1
        || !policy.development
        || policy.release_counter == 0
        || image.schema_version != 1
        || image.product != "Elysium OS"
        || !image.development
        || image.package.name != "elysiumd"
        || !crate::system_update::valid_version(&image.package.version)
    {
        return Err(refused("invalid installed update metadata"));
    }
    let key: [u8; 32] = trusted_file(&Path::new(STATE).join("public-key.bin"), 32)?
        .try_into()
        .map_err(|_| refused("invalid installed update key"))?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(&key).map_err(io::Error::other)?;
    if key.is_weak() {
        return Err(refused("invalid installed update key"));
    }
    let current = Installed {
        version: image.package.version,
        release_counter: policy.release_counter.to_string(),
        slot: Slot::parse(&slot_from_cmdline(
            &fs::read_to_string("/proc/cmdline")?,
            &layout,
        )?)
        .ok_or_else(|| refused("unknown boot slot"))?,
    };
    let pending = optional_record(&Path::new(STATE).join("pending.json"))?;
    let prepared = optional_record(&Path::new(STATE).join("prepared.json"))?;
    let value = Snapshot::observed(
        observed,
        current,
        pending.as_ref().map(operation).transpose()?,
        prepared.as_ref().map(operation).transpose()?,
        busy,
    );
    // Snapshot chooses the candidate-side receipt for trial/confirmed and the
    // active-side receipt for newly prepared operations. Publish only that binding.
    if !include_restore {
        return Ok((value, None));
    }
    let record = match value.phase {
        crate::system_update::Phase::Trial | crate::system_update::Phase::Confirmed => pending,
        crate::system_update::Phase::Preparing
        | crate::system_update::Phase::Interrupted
        | crate::system_update::Phase::Prepared
        | crate::system_update::Phase::AwaitingBoot => prepared,
        _ => None,
    };
    let restore = match record {
        Some(record) => match record.configuration_restore {
            Some(restore) => {
                restore.validate()?;
                Some(RestoreIdentity {
                    recovery_point_id: restore.recovery_point_id,
                    manifest_sha256: record.manifest_sha256,
                })
            }
            None => None,
        },
        None => None,
    };
    Ok((value, restore))
}
