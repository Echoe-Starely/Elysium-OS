//! Historical, hash-pinned local r1/r2 fixtures, never arbitrary untrusted APKs.
//! This candidate test does not grant product package execution permission.
use elysiumd::{
    package_candidate_state::CandidateState, package_native_lock::NativeApkLock,
    package_transaction::Plan,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const BUNDLE: &str = "/tmp/elysium-package-candidate";
const ROOT: &str = "/tmp/elysium-package-candidate/rootfs";
const FIXTURES: [(&str, &str); 2] = [
    (
        "r1",
        "7a6c89f6596df8c6a541b51d0abefbb26af9a76535310d9a67bb0d6389123f32",
    ),
    (
        "r2",
        "04139576e2f29663d3478e9cb215977d1be76c7e844cbc225d418789614d5465",
    ),
];
// Package payload digest after SDK packaging, not the input ELF digest.
const BINARY: &str = "af37eb563358c233ea75b67129cf39bdcffe11eb2f1a8f024138297d0dd01f37";

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn payload(mode: &str) -> Result<Value, String> {
    let (revision, expected) = match mode {
        "bootstrap" => FIXTURES[0],
        "upgrade" => FIXTURES[1],
        _ => return Err("unsupported upgrade fixture stage".into()),
    };
    if std::env::var("IPKG_INSTROOT").as_deref() != Ok("/")
        || !fs::read_to_string("/proc/self/status")
            .map_err(|e| e.to_string())?
            .contains("Seccomp:\t2")
    {
        return Err("upgrade candidate context missing".into());
    }
    let path = format!("/upgrade-fixture/{revision}.apk");
    if hash(&fs::read(&path).map_err(|e| e.to_string())?) != expected {
        return Err("unapproved local upgrade fixture".into());
    }
    let mut command = Command::new("/usr/bin/apk");
    // Only these two historical local fixtures are unsigned. Official closure
    // packages were separately authenticated by the prior candidate stage.
    command.args([
        "--allow-untrusted",
        // This root is deliberately disposable/offline, not an activated system.
        // APK otherwise rejects a local file with --no-cache as reboot-volatile.
        "--force-non-repository",
        "--no-network",
        "--preserve-env",
        "--no-cache",
        "--no-logfile",
        "--no-progress",
        "--repositories-file",
        "/dev/null",
        "add",
    ]);
    if mode == "upgrade" {
        command.arg("--upgrade");
    }
    command.args(["--", &path, &format!("elysiumd=0.1.0-{revision}")]);
    if mode == "upgrade" {
        super::commit_guard::prepare_and_reject_stale(&mut command)?;
    }
    let output = match elysiumd::package_command::capture(
        &mut command,
        256 * 1024,
        Duration::from_secs(30),
        false,
    ) {
        Ok(output) => output,
        Err(error) => {
            fs::write(format!("/tmp/upgrade-{mode}.stdout"), &error.stdout)
                .map_err(|e| e.to_string())?;
            fs::write(format!("/tmp/upgrade-{mode}.stderr"), &error.stderr)
                .map_err(|e| e.to_string())?;
            return Err(error.to_string());
        }
    };
    fs::write(format!("/tmp/upgrade-{mode}.stdout"), &output.stdout).map_err(|e| e.to_string())?;
    fs::write(format!("/tmp/upgrade-{mode}.stderr"), &output.stderr).map_err(|e| e.to_string())?;
    let stdout = String::from_utf8(output.stdout).map_err(|e| e.to_string())?;
    if !output.status.success()
        || !output.stderr.is_empty()
        || stdout.contains("ERROR")
        || stdout.contains("WARNING")
    {
        return Err(format!(
            "upgrade fixture APK {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let commit_guard = if mode == "upgrade" {
        Some(super::commit_guard::finish()?)
    } else {
        None
    };
    if mode == "bootstrap" {
        fs::OpenOptions::new()
            .append(true)
            .open("/etc/config/elysiumd")
            .and_then(|mut f| f.write_all(b"\n# elysium-upgrade-preservation\n"))
            .map_err(|e| e.to_string())?;
    }
    let processes = fs::read_dir("/proc")
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().parse::<u32>().is_ok())
        .count();
    if processes != 1 {
        return Err("upgrade stage left background processes".into());
    }
    let report = json!({"mode":mode,"revision":revision,"artifactSha256":expected,"nativeExitCode":0,
        "scriptsDisabled":false,"onlySupervisorRemains":true,"offlineRootSemantics":true,"commitGuard":commit_guard});
    fs::write(
        format!("/tmp/upgrade-{mode}.json"),
        serde_json::to_vec(&report).unwrap(),
    )
    .map_err(|e| e.to_string())?;
    Ok(report)
}

pub(super) fn stage(mode: &str) -> Result<Value, String> {
    stage_owned(mode, None, None)
}
pub(super) fn stage_owned(
    mode: &str,
    owned: Option<&super::owned_handoff::Context>,
    published: Option<&elysiumd::package_candidate_bundle::Bundle<'_>>,
) -> Result<Value, String> {
    if owned.is_some() != published.is_some() {
        return Err("owned execution requires product bundle".into());
    }
    if published.is_none() {
        let mut config: Value = serde_json::from_slice(
            &fs::read(format!("{BUNDLE}/config.json")).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        if config["root"]["path"] != ROOT {
            return Err("unexpected upgrade root".into());
        }
        config["linux"]["cgroupsPath"] = json!(match owned {
            Some(c) => c.payload_path().map_err(|e| e.to_string())?,
            None => super::resources::candidate_cgroup_path().into(),
        });
        config["process"]["args"] = json!(["/probe", "--candidate-upgrade-payload", mode]);
        fs::write(
            format!("{BUNDLE}/config.json"),
            serde_json::to_vec_pretty(&config).unwrap(),
        )
        .map_err(|e| e.to_string())?;
    }
    let bundle_path = match published {
        Some(bundle) => bundle
            .path()
            .map_err(|e| e.to_string())?
            .to_str()
            .ok_or("bundle path not UTF-8")?,
        None => BUNDLE,
    };
    let controllers = super::resources::Controllers::enable_for_disposable_guest()?;
    let status = if let Some(bundle) = published {
        super::private_candidate::execute_published(
            bundle,
            &format!("{BUNDLE}/upgrade-{mode}-ujail.stdout"),
            &format!("{BUNDLE}/upgrade-{mode}-ujail.stderr"),
            |_| Ok(()),
        )?
    } else {
        let group = super::resources::CandidatePayload::new(owned)?;
        let mut child = Command::new("/sbin/ujail")
            .env_clear()
            .args([
                "-E",
                "-i",
                "-n",
                "elysium-candidate-upgrade",
                "-J",
                bundle_path,
            ])
            .stdin(Stdio::null())
            .stdout(
                fs::File::create(format!("{BUNDLE}/upgrade-{mode}-ujail.stdout"))
                    .map_err(|e| e.to_string())?,
            )
            .stderr(
                fs::File::create(format!("{BUNDLE}/upgrade-{mode}-ujail.stderr"))
                    .map_err(|e| e.to_string())?,
            )
            .spawn()
            .map_err(|e| e.to_string())?;
        let deadline = Instant::now() + Duration::from_secs(90);
        let status = loop {
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                break status;
            }
            if Instant::now() >= deadline {
                group.kill()?;
                let _ = child.kill();
                let _ = child.wait();
                return Err("upgrade candidate timeout".into());
            }
            thread::sleep(Duration::from_millis(20));
        };
        group.kill()?;
        group.remove()?;
        status
    };
    let controller_settings = controllers.finish()?;
    if !status.success() {
        return Err(format!("upgrade {mode} jail {status}"));
    }
    let payload: Value = serde_json::from_slice(
        &fs::read(format!("{ROOT}/tmp/upgrade-{mode}.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    Ok(json!({"payload":payload,"controllerSettings":controller_settings}))
}

fn links() -> Result<BTreeMap<String, String>, String> {
    let mut links = BTreeMap::new();
    for entry in fs::read_dir(format!("{ROOT}/etc/rc.d")).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with("elysiumd") {
            links.insert(
                name,
                fs::read_link(entry.path())
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }
    if !links.keys().any(|name| name.starts_with('S')) {
        return Err("fixture startup link missing".into());
    }
    Ok(links)
}

pub fn run() -> Result<Value, String> {
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu") {
        return Err("disposable guest marker required".into());
    }
    for (revision, expected) in FIXTURES {
        if hash(
            &fs::read(format!("{ROOT}/upgrade-fixture/{revision}.apk"))
                .map_err(|e| e.to_string())?,
        ) != expected
        {
            return Err("unapproved upgrade fixture before sandbox launch".into());
        }
    }
    let owned = super::owned_execution::enabled();
    if owned
        && (!super::durable::enabled()
            || std::env::var("ELYSIUM_UPGRADE_RECOVERY").as_deref() != Ok("1"))
    {
        return Err("owned lifecycle requires durable recovery baseline".into());
    }
    let mut coordinator = if owned {
        Some(
            elysiumd::package_coordinator::Coordinator::initialize(Path::new(
                "/root/package-candidate-store/journal",
            ))
            .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    let mut lock = Some(NativeApkLock::acquire().map_err(|e| e.to_string())?);
    let outer_before = super::candidate::hashes("/")?;
    let services_before = super::candidate::services()?;
    let modules_before =
        super::candidate::module_inventory(&fs::read("/proc/modules").map_err(|e| e.to_string())?)?;
    let before = CandidateState::capture(Path::new(ROOT)).map_err(|e| e.to_string())?;
    let install_plan: Plan = serde_json::from_value(json!({"action":"install","package":"elysiumd",
        "beforeFingerprint":hash(&serde_json::to_vec(&super::candidate::hashes(ROOT)?).unwrap()),
        "changes":[{"action":"install","package":"elysiumd","fromVersion":null,"toVersion":"0.1.0-r1"}]})).unwrap();
    let bootstrap = stage("bootstrap")?;
    // Official install repositories are no longer consumed by the local r1/r2
    // upgrade. Remove only their authenticated fixture copies BEFORE defining
    // the upgrade's complete baseline, rather than budgeting five unused copies.
    let fixture_repositories = prune_install_repositories()?;
    let old = CandidateState::capture(Path::new(ROOT)).map_err(|e| e.to_string())?;
    let install_assessment = before
        .assess_install(&old, &install_plan)
        .map_err(|e| e.to_string())?;
    let configuration =
        fs::read(format!("{ROOT}/etc/config/elysiumd")).map_err(|e| e.to_string())?;
    if !configuration.ends_with(b"# elysium-upgrade-preservation\n") {
        return Err("user configuration marker missing".into());
    }
    let startup = links()?;
    let mut plan: Plan = serde_json::from_value(json!({"action":"upgrade","package":"elysiumd",
        "beforeFingerprint":hash(&serde_json::to_vec(&super::candidate::hashes(ROOT)?).unwrap()),
        "changes":[{"action":"upgrade","package":"elysiumd","fromVersion":"0.1.0-r1","toVersion":"0.1.0-r2"}]})).unwrap();
    if owned {
        plan.before_fingerprint =
            elysiumd::package_preflight::local_preflight(elysiumd::package_preflight::Intent {
                action: elysiumd::package_preflight::Action::Install,
                package: "mwan3".into(),
            })
            .state_fingerprint
            .ok_or("outer lifecycle fingerprint unavailable")?;
    }
    let mut baseline = if std::env::var("ELYSIUM_UPGRADE_RECOVERY").as_deref() == Ok("1") {
        fs::write(
            format!("{ROOT}/plan.json"),
            serde_json::to_vec(&plan).unwrap(),
        )
        .map_err(|e| e.to_string())?;
        if owned {
            None
        } else {
            Some(super::persistence::baseline(Path::new(ROOT), &plan)?)
        }
    } else {
        None
    };
    let upgraded = if owned {
        let (result, saved, held) = super::owned_execution::lifecycle(
            coordinator.take().ok_or("owned coordinator missing")?,
            &plan,
            lock.take().ok_or("native preparation lock missing")?,
        )?;
        baseline = Some(saved);
        coordinator = Some(held);
        result
    } else if super::durable::enabled() && baseline.is_some() {
        super::private_candidate::run(&plan.digest(), "upgrade")?
    } else {
        stage("upgrade")?
    };
    let new = CandidateState::capture(Path::new(ROOT)).map_err(|e| e.to_string())?;
    let assessment = old.assess_upgrade(&new, &plan).map_err(|e| e.to_string())?;
    let configuration_after =
        fs::read(format!("{ROOT}/etc/config/elysiumd")).map_err(|e| e.to_string())?;
    let startup_after = links()?;
    let binary_after =
        hash(&fs::read(format!("{ROOT}/usr/sbin/elysiumd")).map_err(|e| e.to_string())?);
    let new_config =
        hash(&fs::read(format!("{ROOT}/etc/config/elysiumd.apk-new")).map_err(|e| e.to_string())?);
    let file_evidence = json!({"configurationBefore":hash(&configuration),"configurationAfter":hash(&configuration_after),
        "startupBefore":startup,"startupAfter":startup_after,"binaryAfter":binary_after,"expectedBinary":BINARY,"newConfiguration":new_config});
    fs::write(
        format!("{BUNDLE}/upgrade-file-evidence.json"),
        serde_json::to_vec_pretty(&file_evidence).unwrap(),
    )
    .map_err(|e| e.to_string())?;
    if configuration != configuration_after
        || startup != startup_after
        || binary_after != BINARY
        || new_config != "23b4d60ceeb6818f18c40f4f721f9fcc23c8b3fcf8654a436c154e05b11517a4"
    {
        return Err("upgrade changed preserved configuration/startup or unexpected binary".into());
    }
    if let Some(lock) = &lock {
        lock.validate().map_err(|e| e.to_string())?;
    }
    if owned && coordinator.as_ref().and_then(|c| c.current()).is_none() {
        return Err("coordinator not retained through assessment".into());
    }
    if outer_before != super::candidate::hashes("/")?
        || services_before != super::candidate::services()?
        || modules_before
            != super::candidate::module_inventory(
                &fs::read("/proc/modules").map_err(|e| e.to_string())?,
            )?
    {
        return Err("upgrade changed outer system state".into());
    }
    let persistent_recovery = baseline.map(|mut saved| {
        saved["recoveryDeferred"] = json!(true);
        saved["recoveryStarted"] = json!(false);
        saved
    });
    Ok(
        json!({"testOnly":true,"canExecute":false,"fixtureTrust":"hashPinnedLocalR1R2Only",
        "bootstrap":bootstrap,"fixtureRepositories":fixture_repositories,"installAssessment":install_assessment,"upgrade":upgraded,"plan":plan,
        "supervisorAssessment":assessment,"configurationPreserved":true,"configurationSha256":hash(&configuration),
        "startupLinksPreserved":true,"expectedBinaryVerified":true,"outerStateUnchanged":true,
        "newConfigurationFileVerified":true,"fileEvidence":file_evidence,
        "persistentRecovery":persistent_recovery,"candidateStorageAfter":super::storage::inspect()?,
        "outerServicesUnchanged":true,"outerModuleInventoryUnchanged":true,"serviceActivation":"deferredNotTested"}),
    )
}

fn prune_install_repositories() -> Result<Value, String> {
    use std::{
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu") {
        return Err("disposable repository cleanup required".into());
    }
    let plan: Plan =
        serde_json::from_slice(&fs::read(format!("{ROOT}/plan.json")).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    if plan.action != elysiumd::package_preflight::Action::Install
        || plan.package != "mwan3"
        || plan.changes.len() != 23
    {
        return Err("original install fixture plan required".into());
    }
    let specs = elysiumd::package_artifacts::candidate_input_specs(&plan).map_err(str::to_owned)?;
    let mut paths = Vec::new();
    let mut bytes = 0u64;
    for spec in specs
        .into_iter()
        .filter(|s| s.destination.ends_with(".adb"))
    {
        let path = Path::new(ROOT).join(spec.destination.trim_start_matches('/'));
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .map_err(|e| e.to_string())?;
        let meta = file.metadata().map_err(|e| e.to_string())?;
        if !meta.is_file() || meta.nlink() != 1 || meta.len() != spec.bytes || meta.uid() != 0 {
            return Err("fixture repository identity differs".into());
        }
        let mut content = Vec::new();
        file.take(spec.bytes + 1)
            .read_to_end(&mut content)
            .map_err(|e| e.to_string())?;
        if content.len() as u64 != spec.bytes || hash(&content) != spec.sha256 {
            return Err("fixture repository digest differs".into());
        }
        bytes += spec.bytes;
        paths.push(path);
    }
    if paths.len() != 5 {
        return Err("fixture repository count differs".into());
    }
    for path in &paths {
        fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    Ok(
        json!({"scope":"disposableUnusedInstallIndexesOnly","removedIndexes":paths.len(),"removedBytes":bytes,"beforeUpgradeBaseline":true,"canExecute":false}),
    )
}
