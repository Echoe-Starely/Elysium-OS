//! Run synchronously before management workers and native services start.
//! The receipt, signed selection and data generation each have a separate role.
use super::*;
use std::collections::BTreeMap;

const IDS: [&str; 2] = ["world", "chat"];

#[derive(Deserialize)]
struct Target {
    version: String,
    counter: u64,
    sha256: String,
}

fn targets() -> Result<BTreeMap<String, Target>> {
    let image: Value = json_file(Path::new("/etc/elysium/image.json")).map_err(storage)?;
    serde_json::from_value(image["bundledApps"].clone()).map_err(|_| BAD)
}

// Two independent monotonic identifiers are required both when replacing
// installed code and when retaining a newer user-selected generation.
fn at_least(counter: u64, version: &str, target: &Target) -> Result<bool> {
    let order = app_release::version(version)?.cmp(&app_release::version(&target.version)?);
    if target.counter == 0 || counter == 0 || order != counter.cmp(&target.counter) {
        return Err("application_generation_conflict");
    }
    Ok(!order.is_lt())
}

pub(in super::super) fn check_migration(image: &Value, firmware: u64) -> io::Result<()> {
    let targets: BTreeMap<String, Target> = serde_json::from_value(image["bundledApps"].clone())?;
    for id in IDS {
        let target = targets.get(id).ok_or_else(|| refused(BAD))?;
        let Some((counter, version, false)) = app_install::completion(id, firmware).map_err(refused)? else {
            return Err(refused("application_receipt_missing_or_incomplete"));
        };
        at_least(counter, &version, target).map_err(refused)?;
    }
    Ok(())
}

fn meets_target(id: &str, firmware: u64, target: &Target) -> Result<bool> {
    let Some((counter, version, pending)) = app_install::completion(id, firmware)? else {
        return Ok(false);
    };
    Ok(!pending && at_least(counter, &version, target)?)
}

pub(in super::super) fn check(firmware: u64) -> io::Result<()> {
    let declared = targets().map_err(refused)?;
    for id in IDS {
        let target = declared.get(id).ok_or_else(|| refused(BAD))?;
        if !meets_target(id, firmware, target).map_err(refused)? {
            return Err(refused("bundled_application_pending"));
        }
    }
    Ok(())
}

pub(super) fn status(firmware: u64) -> Value {
    let mut result = json!({});
    let declared = targets().unwrap_or_default();
    for id in IDS {
        let target = declared.get(id);
        let installed = app_install::completion(id, firmware).ok().flatten();
        let matches = target.is_some_and(|t| meets_target(id, firmware, t).unwrap_or(false));
        let ready = matches
            && APPS.lock().is_ok_and(|apps| {
                apps.get(id)
                    .is_some_and(|a| !a.selection.enabled || a.worker.is_some())
            });
        result[id] = json!({"target":target.map(|t| &t.version),
            "installed":installed.map(|(_,v,_)| v), "ready":ready});
    }
    result
}

// Very small legacy system partitions can accommodate either generation
// alone, but not both during the atomic exchange. Keep the signed archive on
// Data in that case, with its expected digest still pinned by the OS image.
fn kit_for_boot(id: &str, firmware: u64, target: &Target) -> Result<Kit> {
    let archive = Path::new(ASSETS).join(format!("bundle-{id}.elypkg.gz"));
    let cache = app_dir(id)?.join("system-bundle.gz");
    let local = archive.try_exists().map_err(storage)?;
    let compressed =
        trusted_file(if local { &archive } else { &cache }, LIMIT as u64).map_err(storage)?;
    let kit = unpack(&compressed, firmware)?;
    if kit.hash != target.sha256
        || kit.meta.id != id
        || kit.meta.version != target.version
        || kit.meta.counter != target.counter
        || kit.meta.legacy == 0
    {
        return Err(BAD);
    }
    if local && id == "world" {
        let root = File::open("/").map_err(storage)?;
        let free = crate::package_transaction_budget::observe(&root)
            .map_err(storage)?
            .available_bytes;
        if free < (kit.meta.legacy + 4 * 1024 * 1024) as u64 {
            replace_file(&cache, &compressed, 0o600).map_err(storage)?;
            if trusted_file(&cache, LIMIT as u64).map_err(storage)? != compressed {
                return Err(IO);
            }
            fs::remove_file(&archive).map_err(storage)?;
            File::open(ASSETS)
                .and_then(|f| f.sync_all())
                .map_err(storage)?;
        }
    }
    Ok(kit)
}

fn make_repair_space(id: &str, firmware: u64, kit: &Kit) -> Result<()> {
    if firmware != 1288 || id != "world" {
        return Ok(());
    }
    let free = crate::package_transaction_budget::observe(&File::open("/").map_err(storage)?)
        .map_err(storage)?
        .available_bytes;
    if free >= (kit.meta.legacy + 4 * 1024 * 1024) as u64 {
        return Ok(());
    }
    // The compact r1288 image includes a second copy of the signed payload
    // but has no room to activate it. Preserve that archive on Data first.
    let source = Path::new(ASSETS).join("bundle-world.elypkg");
    if !source.try_exists().map_err(storage)? {
        return Ok(());
    }
    let original = Kit::decode(
        trusted_file(&source, LIMIT as u64).map_err(storage)?,
        firmware,
    )?;
    if original.meta.id != id || original.meta.legacy == 0 {
        return Err(BAD);
    }
    if original.hash != kit.hash {
        same_owner(&original, kit)?;
    }
    original.save(&app_dir(id)?)?;
    fs::remove_file(source).map_err(storage)?;
    File::open(ASSETS)
        .and_then(|f| f.sync_all())
        .map_err(storage)
}

fn bootstrap(id: &str, firmware: u64, target: Option<&Target>) -> Result<()> {
    let valid = app_install::store::ready(id, firmware);
    if target.is_none() && valid.is_ok() {
        // Recovery is restricted to pristine slots. Leave healthy siblings alone.
        return Ok(());
    }
    if let Err(reason) = valid
        && reason != "application_receipt_missing_or_incomplete"
    {
        return Err(reason);
    }
    restore(id, firmware, false)?;
    if let Some(t) = target
        && valid.is_ok()
        && meets_target(id, firmware, t)?
    {
        return Ok(());
    }
    let kit = if let Some(t) = target {
        kit_for_boot(id, firmware, t)?
    } else {
        let mut bytes = Vec::new();
        File::open(format!("bundle-{id}.elypkg.gz"))
            .map_err(storage)?
            .take(LIMIT as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(storage)?;
        let kit = unpack(&bytes, firmware)?;
        if kit.meta.id != id || kit.meta.legacy == 0 {
            return Err(BAD);
        }
        kit
    };
    eligible(&kit, firmware)?;
    if valid.is_err() && (!factory_selected(id)? || !app_install::store::empty_slot(id)?) {
        return Err("application_receipt_missing_or_incomplete");
    }
    if target.is_none() {
        make_repair_space(id, firmware, &kit)?;
    }
    install_mode(kit, firmware, false)?;
    app_install::store::ready(id, firmware)
}

#[test]
fn compare_native_versions_and_counters_together() {
    let target = Target { version: "1.1.10".into(), counter: 11, sha256: "a".repeat(64) };
    assert_eq!(at_least(10, "1.1.9", &target), Ok(false));
    assert_eq!(at_least(11, "1.1.10", &target), Ok(true));
    assert_eq!(at_least(12, "1.1.11", &target), Ok(true));
    assert!(at_least(11, "1.1.9", &target).is_err());
    assert!(at_least(13, "1.1.10", &target).is_err());
    assert!(at_least(9, "1.2.0", &target).is_err());
    assert!(at_least(14, "1.0.0", &target).is_err());
}

pub(in super::super) fn run(repair: bool) -> io::Result<()> {
    let firmware = os().map_err(refused)?;
    if repair != matches!(firmware, 1287 | 1288) || (!repair && firmware < 1289) {
        return Err(refused("unsupported factory release"));
    }
    let guard = if repair {
        access_policy::app_install_guard()?
    } else {
        // The new root is already active but has not yet been confirmed.
        // Never mutate a source which has staged a subsequent update.
        let lock = crate::system_mutation::AppInstall::acquire()?;
        if Path::new(STATE).join("prepared.json").try_exists()? {
            return Err(refused("a system update is already staged"));
        }
        lock
    };
    let declared = if repair {
        None
    } else {
        Some(targets().map_err(refused)?)
    };
    let mut failed = false;
    for id in IDS {
        guard.validate()?;
        let target = match &declared {
            Some(values) => Some(values.get(id).ok_or_else(|| refused(BAD))?),
            None => None,
        };
        if let Err(error) = bootstrap(id, firmware, target) {
            eprintln!("Bundled app {id}: {error}");
            failed = true;
        }
    }
    if failed {
        return Err(refused("bundled_application_pending"));
    }
    if !repair {
        check(firmware)?;
    }
    Ok(())
}
