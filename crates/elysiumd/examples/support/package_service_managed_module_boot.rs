// Disposable probe. The packaged init service performs the actual boot recovery.
use super::*;
use elysiumd::{
    package_activation::Service as ActivationService,
    package_inventory::{PackageManager, parse_database},
    package_managed_rpcd::{MODULE_FILE_PACKAGE, MODULE_FILE_ROOT, with_module_files},
    package_preflight::{Action, Intent, local_preflight},
    package_transaction_store::Store,
};
use std::{fs::File, process::Command};

const MODULE: &str = "/usr/lib/rpcd/ucode.so";
const JOURNAL: &str = "/etc/elysium/package-transactions";
const PRODUCT: &str = "/usr/sbin/elysiumd";
const OLD: &str = "2026.07.19~e37ed9d8-r0";
const NEW: &str = "2026.07.19~e37ed9d8-r1";

fn boot_id() -> io::Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .into())
}

fn ubus(args: &[&str]) -> io::Result<Value> {
    let output = elysiumd::package_command::capture(
        Command::new("/bin/ubus")
            .env_clear()
            .args(["-t", "2"])
            .args(args),
        64 * 1024,
        std::time::Duration::from_secs(3),
        false,
    )
    .map_err(io::Error::other)?;
    if !output.status.success() || !output.stderr.is_empty() {
        return Err(io::Error::other(format!("test ubus call failed: {args:?}")));
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn proof_service() -> io::Result<Value> {
    assert_eq!(
        ubus(&["call", "service", "list", r#"{"name":"rpcd"}"#])?,
        json!({})
    );
    let service = ubus(&[
        "call",
        "service",
        "list",
        r#"{"name":"elysium-rpcd","verbose":true}"#,
    ])?;
    let instance = &service["elysium-rpcd"]["instances"]["main"];
    assert_eq!(instance["running"], true);
    assert_eq!(
        instance["command"],
        json!([PRODUCT, elysiumd::package_managed_rpcd::PROCESS, "original"])
    );
    let pid = instance["pid"].as_u64().unwrap();
    let runtime = fs::metadata(format!("/proc/{pid}/exe"))?;
    let original = fs::metadata("/sbin/rpcd")?;
    assert_eq!(
        (runtime.dev(), runtime.ino()),
        (original.dev(), original.ino())
    );
    assert_eq!(
        fs::read_to_string(format!("/proc/{pid}/cgroup"))?.trim(),
        "0::/elysium-rpcd"
    );
    let module = fs::metadata(MODULE)?;
    let maps = fs::read_to_string(format!("/proc/{pid}/maps"))?;
    let mapping = maps
        .lines()
        .find(|line| {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            fields.get(5) == Some(&MODULE)
                && fields[4].parse::<u64>().ok() == Some(module.ino())
                && fields[3].split_once(':').is_some_and(|(major, minor)| {
                    u32::from_str_radix(major, 16).ok() == Some(libc::major(module.dev()))
                        && u32::from_str_radix(minor, 16).ok() == Some(libc::minor(module.dev()))
                })
        })
        .ok_or_else(|| {
            io::Error::other("the running module mapping does not match the installed file")
        })?;
    let reply = ubus(&["call", "elysium_test_module", "ping", "{}"])?;
    assert_eq!(reply, json!({"backend":"ucode","value":266}));
    Ok(
        json!({"pid":pid,"moduleInode":module.ino(),"mapping":mapping,"rpc":reply,"stockAbsent":true}),
    )
}

fn image(path: &str) -> io::Result<Value> {
    let meta = fs::symlink_metadata(path)?;
    assert!(
        meta.is_file()
            && meta.uid() == 0
            && meta.gid() == 0
            && meta.nlink() == 1
            && meta.len() <= 1024 * 1024
    );
    Ok(
        json!({"inode":meta.ino(),"mode":meta.mode() & 0o7777,"mtime":meta.mtime(),"mtimeNsec":meta.mtime_nsec(),
        "sha256":format!("{:x}",Sha256::digest(fs::read(path)?))}),
    )
}

fn snapshot(expected_version: &str) -> io::Result<Value> {
    let db = fs::read_to_string("/lib/apk/db/installed")?;
    let packages = parse_database(PackageManager::Apk, &db).map_err(io::Error::other)?;
    let package = packages
        .iter()
        .find(|p| p.name == MODULE_FILE_PACKAGE)
        .unwrap();
    assert_eq!(package.version, expected_version);
    let mut files = serde_json::Map::new();
    for path in [
        MODULE,
        "/lib/apk/db/installed",
        "/lib/apk/db/scripts.tar.gz",
        "/lib/apk/db/triggers",
        "/etc/apk/world",
        "/lib/apk/packages/rpcd-mod-ucode.list",
    ] {
        files.insert(path.into(), image(path)?);
    }
    Ok(json!({"version":expected_version,"files":files}))
}

struct Interrupted<'a, S> {
    adapter: &'a mut S,
    checks: usize,
}
impl<S: ActivationService> ActivationService for Interrupted<'_, S> {
    fn stop(&mut self) -> io::Result<()> {
        self.adapter.stop()
    }
    fn start(&mut self, release: &str) -> io::Result<()> {
        self.adapter.start(release)
    }
    fn check_health(&mut self, release: &str) -> io::Result<()> {
        self.adapter.check_health(release)?;
        if release == "original" {
            return Ok(());
        }
        self.checks += 1;
        if self.checks == 3 {
            return Err(io::Error::other(
                "managed module fixture interrupted before terminal decision",
            ));
        }
        Ok(())
    }
}

pub(super) fn seed() -> io::Result<()> {
    guard()?;
    let before = snapshot(OLD)?;
    let original_service = proof_service()?;
    let intent = Intent {
        action: Action::Upgrade,
        package: MODULE_FILE_PACKAGE.into(),
    };
    let preview = local_preflight(Intent {
        action: intent.action,
        package: intent.package.clone(),
    });
    save(
        "native-module-preflight.json",
        &serde_json::to_value(&preview)?,
    )?;
    let plan = Plan::from_preflight(&preview).map_err(io::Error::other)?;
    let [change] = plan.changes.as_slice() else {
        return Err(io::Error::other("expected only rpcd-mod-ucode to change"));
    };
    assert_eq!(change.package, MODULE_FILE_PACKAGE);
    assert_eq!(change.from_version.as_deref(), Some(OLD));
    assert_eq!(change.to_version.as_deref(), Some(NEW));
    let id = format!("tx-{}", plan.digest());
    let mut dirs = paths();
    dirs[0] = JOURNAL.into();
    assert!(Coordinator::open(&dirs[0])?.inspect()?.is_empty());
    drop(Registry::initialize(&dirs[1], &dirs[2])?);
    drop(Registry::initialize_candidate(&dirs[4], &dirs[5])?);
    for dir in [&dirs[3], &dirs[6], &Path::new(MODULE_FILE_ROOT).join(&id)] {
        fs::DirBuilder::new().mode(0o700).create(dir)?;
    }
    let mut service = Service::initialize(
        &path("config"),
        Layout {
            journal: &dirs[0],
            workspaces: workspaces(&dirs),
        },
        Sizes {
            recovery_bytes: 192 * 1024 * 1024,
            candidate_bytes: 128 * 1024 * 1024,
        },
    )?;
    let mut session = service.prepare_reviewed(intent, &id)?;
    let prepared = session.prepare_frozen_update(
        Path::new("/root/package-artifact-cache"),
        &path("artifacts"),
    )?;
    save(
        "native-module-prepared.json",
        &serde_json::to_value(&prepared)?,
    )?;
    let runtime = File::open(PRODUCT)?;
    let digest = format!("{:x}", Sha256::digest(fs::read(PRODUCT)?));
    let attempted = with_module_files(|module| {
        session.finalize_boot_managed_active_joint_upgrade(
            &runtime,
            &digest,
            Path::new(MODULE_FILE_ROOT),
            &mut Interrupted {
                adapter: module,
                checks: 0,
            },
        )
    });
    let error = match attempted {
        Err(error) => error,
        Ok((_, finalized)) => {
            return Err(io::Error::other(format!(
                "unexpected module terminal before the test interruption: {:?}: {:?}",
                finalized.record.state, finalized.rollback_cause
            )));
        }
    };
    assert!(
        error
            .to_string()
            .contains("managed module fixture interrupted"),
        "{error}"
    );
    drop(service);
    detached()?;
    let store = Store::open(&Path::new(JOURNAL).join(&id))?;
    assert_eq!(store.latest().state, State::Applying);
    let applied = snapshot(NEW)?;
    let candidate_service = proof_service()?;
    assert_ne!(candidate_service["pid"], original_service["pid"]);
    assert_eq!(
        candidate_service["moduleInode"],
        applied["files"][MODULE]["inode"]
    );
    save(
        "native-module-boot-seed.json",
        &json!({"bootId":boot_id()?,"planId":id,"record":store.latest(),
        "original":before,"applied":applied,"originalService":original_service,"candidateService":candidate_service,"productSha256":digest}),
    )
}

pub(super) fn verify() -> io::Result<()> {
    guard()?;
    let seed: Value = serde_json::from_slice(&fs::read(path("native-module-boot-seed.json"))?)?;
    let boot = boot_id()?;
    assert_ne!(seed["bootId"], boot);
    let id = seed["planId"].as_str().unwrap();
    let store = Store::open(&Path::new(JOURNAL).join(id))?;
    let record = store.latest();
    assert_eq!(record.state, State::RolledBack);
    assert_eq!(record.revision, 5);
    assert_eq!(format!("tx-{}", record.plan.digest()), id);
    let marker: Value = serde_json::from_slice(&fs::read(
        Path::new(JOURNAL)
            .join(id)
            .join("file-publication-complete.json"),
    )?)?;
    assert_eq!(marker["completion"]["terminal_sha256"], record.digest());
    let restored = snapshot(OLD)?;
    assert_eq!(restored, seed["original"]);
    let service = proof_service()?;
    assert_eq!(service["moduleInode"], restored["files"][MODULE]["inode"]);
    for directory in [
        "/usr/lib/rpcd",
        "/lib/apk/db",
        "/etc/apk",
        "/lib/apk/packages",
    ] {
        assert!(!fs::read_dir(directory)?.filter_map(Result::ok).any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".elysium-payload-")
        }));
    }
    let proof = json!({"status":"PASS","bootId":boot,"seed":seed,"record":record,"marker":marker,
        "restored":restored,"runningService":service,"remainingImages":0});
    save("native-module-boot-proof.json", &proof)
}
