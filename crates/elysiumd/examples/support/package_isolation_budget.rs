//! Remaining persistent demand of this fixed test lifecycle, before capture.
use elysiumd::{
    package_backup_budget::Budget,
    package_candidate_tree,
    package_transaction::Plan,
    package_transaction_budget::{self as budget, Demand, Purpose},
};
use serde_json::{Value, json};
use std::{
    fs,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
};

const STORE: &str = "/root/package-candidate-store";

fn reconstruction_copies() -> u64 {
    if std::env::var("ELYSIUM_RESERVED_WORKSPACE").as_deref() == Ok("1") {
        4
    } else {
        3
    }
}
fn demands(tree: &Budget, storage: &fs::File) -> Result<Vec<Demand>, String> {
    let persistent = budget::observe(storage).map_err(str::to_owned)?;
    // The tree report must describe the actual backup and restore volume,
    // never the allocation unit of the candidate source filesystem.
    if tree.restore_allocation_unit != persistent.allocation_unit
        || tree.backup_allocation_unit != persistent.allocation_unit
    {
        return Err("test recovery allocation units differ".into());
    }
    let artifacts = budget::observe(
        &fs::File::open("/root/package-candidate-verified").map_err(|e| e.to_string())?,
    )
    .map_err(str::to_owned)?;
    let diagnostics = budget::observe(
        &fs::File::open(if super::owned_execution::enabled() {
            "/root"
        } else {
            "/tmp/elysium-package-candidate"
        })
        .map_err(|e| e.to_string())?,
    )
    .map_err(str::to_owned)?;
    let candidate = if super::durable::enabled() {
        budget::observe(
            &fs::File::open("/tmp/elysium-package-candidate/rootfs").map_err(|e| e.to_string())?,
        )
        .map_err(str::to_owned)?
    } else {
        persistent
    };
    let rows = [
        // Authenticated artifact files already allocated; remaining demand 0.
        (Purpose::Artifacts, artifacts, 0, 0),
        // Fixed fixture disk is already allocated. Account for known remaining
        // install/upgrade writes on its own volume; arbitrary script demand is unbounded.
        (
            Purpose::Candidate,
            candidate,
            if super::durable::enabled() {
                16 * 1024 * 1024
            } else {
                0
            },
            if super::durable::enabled() { 2048 } else { 0 },
        ),
        (
            Purpose::Backup,
            persistent,
            tree.backup_bytes,
            tree.backup_inodes,
        ),
        // Keep every destination at once, including private-worker output when enabled: initial proof, failure recovery,
        // post-reboot proof. No optimistic deletion credit or reuse assumption.
        (
            Purpose::Reconstruction,
            persistent,
            tree.restore_bytes
                .checked_mul(reconstruction_copies())
                .ok_or("spaceOverflow")?,
            tree.restore_inodes
                .checked_mul(reconstruction_copies())
                .ok_or("spaceOverflow")?,
        ),
        (
            Purpose::Journal,
            persistent,
            // Four journal generations plus a <=1MiB service observation,
            // its envelope and bounded publication metadata; no deletion credit.
            4 * 512 * 1024 + 2 * 1024 * 1024 + 16 * persistent.allocation_unit,
            12,
        ),
        (Purpose::Diagnostics, diagnostics, 32 * 1024 * 1024, 128),
    ];
    Ok(rows
        .into_iter()
        .map(
            |(purpose, volume, additional_bytes, additional_inodes)| Demand {
                purpose,
                volume,
                additional_bytes,
                additional_inodes,
            },
        )
        .collect())
}

// This fixed fixture may now have one held, unbound Prepared record before
// capacity admission. Shortage must not create a backup or alter that history.
fn prepared_history(plan: &Plan) -> Result<Value, String> {
    use std::{io::Read, os::unix::fs::MetadataExt};
    let root = Path::new(STORE).join("journal");
    let meta = match fs::symlink_metadata(&root) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Value::Null),
        Err(e) => return Err(e.to_string()),
    };
    let owned_lifecycle = super::owned_execution::enabled()
        && super::durable::enabled()
        && match plan.action {
            elysiumd::package_preflight::Action::Upgrade => {
                std::env::var("ELYSIUM_UPGRADE_RECOVERY").as_deref() == Ok("1")
            }
            elysiumd::package_preflight::Action::Remove => {
                std::env::var("ELYSIUM_REMOVAL_RECOVERY").as_deref() == Ok("1")
            }
            _ => false,
        };
    if !(owned_lifecycle
        || std::env::var("ELYSIUM_INSTALL_BASELINE").as_deref() == Ok("1")
        || (super::durable::enabled()
            && std::env::var("ELYSIUM_CANDIDATE_RECOVER").as_deref() == Ok("1")))
        || !meta.is_dir()
        || meta.mode() & 0o7777 != 0o700
    {
        return Err("unexpected pre-budget history".into());
    }
    let expected = format!("tx-{}", plan.digest());
    let names = fs::read_dir(&root)
        .map_err(|e| e.to_string())?
        .map(|entry| entry.map(|e| e.file_name()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    if names.len() != 1 || names[0] != expected.as_str() {
        return Err("unexpected pre-budget transactions".into());
    }
    let directory = root.join(&expected);
    let dm = fs::symlink_metadata(&directory).map_err(|e| e.to_string())?;
    if !dm.is_dir() || dm.mode() & 0o7777 != 0o700 {
        return Err("invalid pre-budget transaction".into());
    }
    let names = fs::read_dir(&directory)
        .map_err(|e| e.to_string())?
        .map(|entry| entry.map(|e| e.file_name()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    if names.len() != 1 || names[0] != "001.json" {
        return Err("budget history is not initial Prepared".into());
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory.join("001.json"))
        .map_err(|e| e.to_string())?;
    let fm = file.metadata().map_err(|e| e.to_string())?;
    if !fm.is_file() || fm.len() > 524288 || fm.nlink() != 1 {
        return Err("invalid initial record".into());
    }
    let mut bytes = Vec::new();
    file.take(524289)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > 524288 {
        return Err("initial record grew".into());
    }
    let envelope: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let record: elysiumd::package_transaction::Record =
        serde_json::from_value(envelope["record"].clone()).map_err(|e| e.to_string())?;
    record.validate(None).map_err(str::to_owned)?;
    if record.plan.digest() != plan.digest() || envelope["digest"] != record.digest() {
        return Err("pre-budget history mismatch".into());
    }
    Ok(
        json!({"root":[meta.dev(),meta.ino()],"directory":[dm.dev(),dm.ino()],"record":[fm.dev(),fm.ino()],"content":envelope}),
    )
}

pub fn verify(root: &Path, plan: &Plan) -> Result<Value, String> {
    let history_before = prepared_history(plan)?;
    let destination = Path::new(STORE).join("backup");
    let storage = fs::File::open(STORE).map_err(|e| e.to_string())?;
    let tree =
        package_candidate_tree::assess_for_restore(root, &destination, &storage, plan.digest())
            .map_err(str::to_owned)?;
    let initial =
        budget::assess(plan.digest(), demands(&tree, &storage)?).map_err(str::to_owned)?;
    if !initial.known_budget_fits {
        return Err(format!(
            "remaining persistent transaction budget insufficient: {}",
            serde_json::to_string(&json!({"assessment": initial, "tree": tree}))
                .map_err(|e| e.to_string())?
        ));
    }
    let volume = budget::observe(&storage).map_err(str::to_owned)?;
    let required = initial
        .volumes
        .iter()
        .find(|v| v.device == volume.device)
        .ok_or("missing recovery volume")?
        .required_bytes;
    let remaining = required
        .checked_sub(volume.allocation_unit)
        .ok_or("invalid short-space target")?;
    let allocation = volume
        .available_bytes
        .checked_sub(remaining)
        .ok_or("cannot exercise real capacity shortage")?;
    let path = Path::new(STORE).join("budget-capacity-test.bin");
    let blocker = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| e.to_string())?;
    let status = unsafe {
        libc::posix_fallocate(
            blocker.as_raw_fd(),
            0,
            i64::try_from(allocation).map_err(|_| "spaceOverflow")?,
        )
    };
    if status != 0 {
        return Err(format!(
            "capacity test allocation: {}",
            std::io::Error::from_raw_os_error(status)
        ));
    }
    blocker.sync_all().map_err(|e| e.to_string())?;
    let short = budget::assess(plan.digest(), demands(&tree, &storage)?).map_err(str::to_owned)?;
    if short.known_budget_fits || destination.exists() || prepared_history(plan)? != history_before
    {
        return Err("capacity shortage created backup or changed initial history".into());
    }
    drop(blocker);
    // Only the file created above in this fixed private test store is removed.
    fs::remove_file(&path).map_err(|e| e.to_string())?;
    storage.sync_all().map_err(|e| e.to_string())?;
    let restored =
        budget::assess(plan.digest(), demands(&tree, &storage)?).map_err(str::to_owned)?;
    if !restored.known_budget_fits {
        return Err("capacity did not recover after test allocation removal".into());
    }
    Ok(
        json!({"tree":tree,"initial":initial,"short":short,"after":restored,"realAllocatedShortageRejected":true,
        "noBackupOrJournalMutationDuringShortage":true,"initialPreparedHistory":!history_before.is_null(),"reconstructionCopies":reconstruction_copies(),"candidateStorage":if super::durable::enabled() { "boundedDurableSeparate" } else { "boundedVolatileSeparate" },
        "physicalReservation":false,"canExecute":false}),
    )
}
