// Real frozen signed-index upgrade in a disposable baseline, never a product API.
use super::*;
use std::fs::File;
pub fn refuse(
    session: elysiumd::package_candidate_service::Session<'_>,
    source: &File,
    expected: &str,
    plan: &Plan,
) -> io::Result<Value> {
    let completed = session.run_product(source, expected)?;
    assert!(completed.report.kernel_quiescent);
    let output = completed.output.map_err(io::Error::other)?;
    assert_eq!(output.status.code(), Some(2));
    let supervisor: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(supervisor["workerSuccess"], false);
    assert_eq!(supervisor["workerExitCode"], 2);
    assert_eq!(supervisor["workerStdout"], "");
    let publication = path(&format!("product-execution-{}", plan.digest()));
    let hash = format!(
        "{:x}",
        Sha256::digest(fs::read(publication.join("config.json"))?)
    );
    let diagnostic = elysiumd::package_candidate_diagnostics::read(&publication, &hash)?;
    assert_eq!(
        diagnostic.phase,
        elysiumd::package_candidate_diagnostics::Phase::PayloadStopped
    );
    assert_eq!(
        diagnostic.outcome,
        Some(elysiumd::package_candidate_diagnostics::Outcome::Exit {
            code: Some(2),
            signal: None
        })
    );
    // ujail may emit launcher diagnostics even though the fixed worker emits
    // no success report. Preserve both bounded streams as raw evidence.
    assert!(diagnostic.stdout.len() <= elysiumd::package_candidate_diagnostics::STREAM_BYTES);
    assert!(diagnostic.stderr.len() <= elysiumd::package_candidate_diagnostics::STREAM_BYTES);
    assert!(
        String::from_utf8_lossy(&diagnostic.stderr)
            .contains("candidate APK solver differs from bound plan")
    );
    save(
        "upgrade-refusal-diagnostics.json",
        &json!({"phase":diagnostic.phase,"outcome":diagnostic.outcome,"stdout":String::from_utf8_lossy(&diagnostic.stdout),"stderr":String::from_utf8_lossy(&diagnostic.stderr),"planSha256":plan.digest(),"canExecute":false}),
    )?;
    detached()?;
    Ok(json!({"parent":completed.report,"supervisor":supervisor}))
}
pub fn finish_refusal(
    plan: &Plan,
    native_before: &str,
    prepared: &impl serde::Serialize,
    controllers: Vec<&str>,
    execution: Value,
) -> io::Result<()> {
    let mut service = elysiumd::package_candidate_service::RecoveryService::open(&path("config"))?;
    let id = format!("tx-{}", plan.digest());
    assert_eq!(service.inspect()?, vec![(id.clone(), State::Applying)]);
    assert!(service.reconstruct(&plan.digest()).is_err());
    assert_eq!(
        service.reconcile_workloads()?,
        vec![(id.clone(), State::RecoveryRequired)]
    );
    let p = paths();
    let store = elysiumd::package_transaction_store::Store::open(&p[0].join(id))?;
    let record = store.latest().clone();
    elysiumd::package_workload::Quiescent::observe(&record)?.verify(&record)?;
    let mut registry = Registry::open_candidate(&p[4], &p[5])?;
    let mut namespace = Namespace::enter()?;
    registry.with_candidate_plan(&plan.digest(), |image| {
        namespace.with_candidate_mount(image, &p[6], true, |root, _| {
            let before =
                elysiumd::package_candidate_state::CandidateState::capture(Path::new("/"))?;
            let after = elysiumd::package_candidate_state::CandidateState::capture(root)?;
            assert!(before.same_state(&after));
            assert_eq!(fs::read(root.join("sbin/rpcd"))?, fs::read("/sbin/rpcd")?);
            Ok(())
        })
    })?;
    drop(registry);
    detached()?;
    let run = format!(
        "/sys/fs/cgroup/elysium-packages/run-{}",
        record.workload.as_ref().unwrap().run_id
    );
    fs::write(
        format!("{run}/cgroup.subtree_control"),
        b"-cpu -memory -pids",
    )?;
    fs::write(
        "/sys/fs/cgroup/elysium-packages/cgroup.subtree_control",
        b"-cpu -memory -pids",
    )?;
    for controller in controllers.iter().rev() {
        fs::write(
            "/sys/fs/cgroup/cgroup.subtree_control",
            format!("-{controller}"),
        )?;
    }
    drop(store);
    drop(service);
    assert_eq!(native_before, native()?);
    drop(NativeApkLock::acquire()?);
    save(
        "seed-proof.json",
        &json!({"status":"PASS","scope":"configuredOwnedUpgradeRefusalOnly","plan":plan,"planSha256":plan.digest(),"nativeSha256":native_before,"bootId":fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim(),"prepared":prepared,"record":record,"supervisor":execution["supervisor"],"execution":execution,"checks":{"configurationLockRetained":true,"externalJournalLockRetained":true,"nativeLockRetained":true,"sameConfiguredPreparation":true,"originalApplyingScope":true,"openDoesNotReconcile":true,"earlyRecoveryRefused":true,"loopsDetached":true,"packageStateUnchanged":true,"solverMismatchBeforeNativeWrite":true,"candidateApkUnchanged":true,"nativeFailurePreserved":true,"sameKernelOwnedReconciliation":true},"canExecute":false,"transactionFinalized":false}),
    )
}
pub fn execute(
    session: elysiumd::package_candidate_service::Session<'_>,
    source: &File,
    expected: &str,
    plan: &Plan,
    activate: bool,
) -> io::Result<(
    elysiumd::package_candidate_parent::Completed,
    Option<elysiumd::package_activation::RpcdRelease>,
)> {
    let mut observer = super::faults::child(&[
        "monitor-fault",
        "upgrade-observe",
        &std::process::id().to_string(),
        &plan.digest(),
        expected,
    ])?;
    let result = if activate && super::activation::accounting() {
        session
            .run_rpcd_accounting_upgrade(source, expected)
            .map(|(completed, release)| (completed, Some(release)))
    } else if activate {
        session
            .run_rpcd_upgrade(source, expected)
            .map(|(completed, release)| (completed, Some(release)))
    } else {
        session
            .run_product(source, expected)
            .map(|completed| (completed, None))
    };
    let diagnostic = match &result {
        Ok((completed, _)) => match &completed.output {
            Ok(output) => {
                json!({"parent":completed.report,"success":output.status.success(),"code":output.status.code(),"stdout":String::from_utf8_lossy(&output.stdout),"stderr":String::from_utf8_lossy(&output.stderr)})
            }
            Err(error) => json!({"parent":completed.report,"captureError":error.to_string()}),
        },
        Err(error) => json!({"error":error.to_string()}),
    };
    save("upgrade-parent-output.json", &diagnostic)?;
    assert!(
        observer.wait()?.success(),
        "actual upgrade process not observed: {diagnostic}"
    );
    result
}
pub fn run(refusal: bool) -> io::Result<()> {
    run_configured(refusal, None, false)
}
pub fn run_activation() -> io::Result<()> {
    run_configured(false, None, true)
}
pub fn run_fault(fault: &str) -> io::Result<()> {
    if !matches!(fault, "worker" | "supervisor" | "coordinator") {
        return Err(io::Error::other("unknown disposable upgrade interruption"));
    }
    run_configured(false, Some(fault), false)
}
fn run_configured(refusal: bool, fault: Option<&str>, activate: bool) -> io::Result<()> {
    guard()?;
    let config_path = Path::new("/etc/config/rpcd");
    let original_config = fs::read(config_path)?;
    let metadata = fs::metadata(config_path)?;
    let mut custom_config = original_config.clone();
    custom_config.extend_from_slice(b"\n# elysium-signed-upgrade-preservation\n");
    let old_binary = format!("{:x}", Sha256::digest(fs::read("/sbin/rpcd")?));
    fs::write(config_path, &custom_config)?;
    let result = if let Some(fault) = fault {
        interrupted(fault)
    } else {
        run_inner(&custom_config, &old_binary, refusal, activate)
    };
    if result.is_err() && path("artifacts/base.adb").exists() {
        // Disposable-test diagnostics only; never alter the product trust gate.
        let mut command = std::process::Command::new("/usr/bin/apk");
        command.args([
            "--no-network",
            "--no-cache",
            "--no-progress",
            "--repositories-file",
            "/dev/null",
            "--keys-dir",
            "/etc/apk/keys",
        ]);
        for repo in ["target", "kmods", "base", "packages", "routing"] {
            command
                .arg("--repository")
                .arg(path(&format!("artifacts/{repo}.adb")));
        }
        let output = command
            .args([
                "fetch",
                "--stdout",
                "--match",
                "package",
                "--from",
                "repositories",
                "--",
                "rpcd-2026.07.19~e37ed9d8-r1",
            ])
            .stdout(std::process::Stdio::null())
            .output()?;
        save(
            "upgrade-trust-diagnostic.json",
            &json!({"exitCode":output.status.code(),"stderr":String::from_utf8_lossy(&output.stderr),"canExecute":false}),
        )?;
    }
    fs::write(config_path, &original_config)?;
    File::options().write(true).open(config_path)?.set_times(
        std::fs::FileTimes::new()
            .set_accessed(metadata.accessed()?)
            .set_modified(metadata.modified()?),
    )?;
    assert_eq!(fs::read(config_path)?, original_config);
    assert_eq!(
        format!("{:x}", Sha256::digest(fs::read("/sbin/rpcd")?)),
        old_binary
    );
    result?;
    let mut proof: Value = serde_json::from_slice(&fs::read(path("seed-proof.json"))?)?;
    proof["checks"]["sourceConfigurationRestored"] = json!(true);
    proof["sourceConfigSha256"] = json!(format!("{:x}", Sha256::digest(&custom_config)));
    save("seed-proof.json", &proof)?;
    println!("{proof}");
    Ok(())
}
fn frozen_plan() -> io::Result<Plan> {
    let preview =
        elysiumd::package_preflight::local_preflight(elysiumd::package_preflight::Intent {
            action: elysiumd::package_preflight::Action::Upgrade,
            package: "rpcd".into(),
        });
    assert!(!preview.can_execute && preview.dependency_status == "solved");
    let plan: Plan = serde_json::from_value(json!({"action":"upgrade","package":"rpcd",
        "beforeFingerprint":preview.state_fingerprint,"changes":preview.changes}))?;
    plan.validate().map_err(io::Error::other)?;
    let target = plan.changes.iter().find(|c| c.package == "rpcd").unwrap();
    assert_eq!(
        target.from_version.as_deref(),
        Some("2026.06.04~28faf640-r1")
    );
    assert_eq!(target.to_version.as_deref(), Some("2026.07.19~e37ed9d8-r1"));
    assert_eq!(
        target.action,
        elysiumd::package_transaction::ChangeAction::Upgrade
    );
    Ok(plan)
}
fn run_inner(
    custom_config: &[u8],
    old_binary: &str,
    refusal: bool,
    activate: bool,
) -> io::Result<()> {
    let mut plan = frozen_plan()?;
    if refusal {
        plan.changes
            .iter_mut()
            .find(|c| c.package == "rpcd")
            .unwrap()
            .from_version = Some("2026.06.04~28faf640-r0".into());
    }
    save("upgrade-plan.json", &json!(plan))?;
    seed_inner(
        &path("upgrade-plan.json"),
        true,
        false,
        if refusal {
            Some("upgrade-solver-refusal")
        } else {
            None
        },
        activate,
    )?;
    if refusal {
        return Ok(());
    }
    if super::activation::accounting() {
        let mut proof: Value = serde_json::from_slice(&fs::read(path("seed-proof.json"))?)?;
        assert_eq!(
            super::activation::installed_rpcd()?,
            if super::activation::failing_health() {
                "2026.06.04~28faf640-r1"
            } else {
                "2026.07.19~e37ed9d8-r1"
            }
        );
        proof["checks"]["activeApkCommitted"] = json!(!super::activation::failing_health());
        proof["nativeSha256AfterActivation"] = json!(native()?);
        return save("seed-proof.json", &proof);
    }
    // A release may retain identical executable bytes. Verify the actual
    // signed-index-authenticated payload identity instead of requiring change.
    let artifact = package_artifacts::artifacts_for(&plan)
        .map_err(io::Error::other)?
        .into_iter()
        .find(|a| a.name == "rpcd")
        .unwrap();
    let payload = path("artifacts").join(&artifact.filename);
    let bytes = fs::read(&payload)?;
    assert_eq!(bytes.len() as u64, artifact.bytes);
    assert_eq!(format!("{:x}", Sha256::digest(bytes)), artifact.sha256);
    let metadata = elysiumd::package_command::capture(
        std::process::Command::new("/usr/bin/apk")
            .args([
                "--no-network",
                "--no-cache",
                "--repositories-file",
                "/dev/null",
                "adbdump",
                "--format",
                "json",
            ])
            .arg(&payload),
        256 * 1024,
        std::time::Duration::from_secs(10),
        false,
    )
    .map_err(io::Error::other)?;
    assert!(metadata.status.success() && metadata.stderr.is_empty());
    let metadata: Value = serde_json::from_slice(&metadata.stdout)?;
    assert_eq!(metadata["info"]["name"], artifact.name);
    assert_eq!(metadata["info"]["version"], artifact.version);
    let directory = metadata["paths"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == "sbin")
        .unwrap();
    let file = directory["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == "rpcd")
        .unwrap();
    let expected_binary = file["hash"].as_str().unwrap();
    assert!(elysiumd::package_transaction::fingerprint(expected_binary));
    let p = paths();
    let store = elysiumd::package_transaction_store::Store::open(
        &p[0].join(format!("tx-{}", plan.digest())),
    )?;
    let record = store.latest();
    elysiumd::package_workload::Quiescent::observe(record)?.verify(record)?;
    let observed: Value = serde_json::from_slice(&fs::read(path("upgrade-observed.json"))?)?;
    assert_eq!(observed["planSha256"], plan.digest());
    assert_eq!(observed["runId"], record.workload.as_ref().unwrap().run_id);
    let mut registry = Registry::open_candidate(&p[4], &p[5])?;
    let mut namespace = Namespace::enter()?;
    let check = registry.with_candidate_plan(&plan.digest(), |image| namespace.with_candidate_mount(image, &p[6], true, |root, mounted| {
        let before = elysiumd::package_candidate_state::CandidateState::capture(Path::new("/"))?;
        let after = elysiumd::package_candidate_state::CandidateState::capture(root)?;
        let assessment = before.assess_upgrade(&after, &plan)?;
        assert_eq!(fs::read(root.join("etc/config/rpcd"))?, custom_config);
        let upgraded_binary = format!("{:x}", Sha256::digest(fs::read(root.join("sbin/rpcd"))?));
        assert_eq!(upgraded_binary, expected_binary);
        for report in ["candidate-report.json", "upgrade-upgrade.json"] { assert!(!root.join("tmp").join(report).exists()); }
        Ok(json!({"assessment":assessment,"mount":mounted,"customConfigurationPreserved":true,"oldBinarySha256":old_binary,"newBinarySha256":upgraded_binary,"frozenPayloadBinarySha256":expected_binary,"binaryMatchesFrozenPayload":true,"binaryChanged":upgraded_binary != old_binary,"candidateReportsAbsent":true,"canExecute":false}))
    }))?;
    drop(registry);
    drop(store);
    detached()?;
    let mut proof: Value = serde_json::from_slice(&fs::read(path("seed-proof.json"))?)?;
    proof["observed"] = observed;
    proof["independentUpgrade"] = check;
    proof["checks"]["actualProductPid1"] = json!(true);
    proof["checks"]["originalSealedEntries"] = json!(true);
    proof["checks"]["customConfigurationPreserved"] = json!(true);
    proof["checks"]["independentUpgradeStateVerified"] = json!(true);
    save("seed-proof.json", &proof)
}

fn interrupted(fault: &str) -> io::Result<()> {
    let plan = frozen_plan()?;
    save("upgrade-plan.json", &json!(plan))?;
    super::faults::run(fault, &path("upgrade-plan.json"))?;
    let mut proof: Value = serde_json::from_slice(&fs::read(path("seed-proof.json"))?)?;
    assert_eq!(proof["injection"]["actualUpgradeCommand"], true);
    let p = paths();
    let store = elysiumd::package_transaction_store::Store::open(
        &p[0].join(format!("tx-{}", plan.digest())),
    )?;
    let record = store.latest();
    assert_eq!(record.state, State::RecoveryRequired);
    assert_eq!(record.plan, plan);
    let quiescent = elysiumd::package_workload::Quiescent::observe(record)?;
    quiescent.verify(record)?;
    let candidate = inspect_interrupted_candidate(&plan)?;
    quiescent.verify(record)?;
    drop(store);
    detached()?;
    proof["scope"] = json!("configuredOwnedUpgradeInterruptionOnly");
    proof["plan"] = json!(plan);
    proof["candidate"] = candidate;
    proof["checks"]["actualUpgradeInterrupted"] = json!(true);
    proof["checks"]["failedCandidateReadonly"] = json!(true);
    proof["checks"]["earlyRecoveryRefused"] = json!(true);
    save("seed-proof.json", &proof)
}
fn inspect_interrupted_candidate(plan: &Plan) -> io::Result<Value> {
    let p = paths();
    let mut registry = Registry::open_candidate(&p[4], &p[5])?;
    let mut namespace = Namespace::enter()?;
    let result = registry.with_candidate_plan(&plan.digest(), |image| {
        namespace.with_candidate_mount(image, &p[6], true, |root, mount| {
            let tree = package_candidate_tree::observe(root, plan.digest()).map_err(io::Error::other)?;
            let write = fs::write(root.join("elysium-upgrade-readonly-probe"), b"must fail").unwrap_err();
            assert_eq!(write.raw_os_error(), Some(libc::EROFS));
            assert!(!root.join("elysium-upgrade-readonly-probe").exists());
            let mut states = serde_json::Map::new();
            for name in ["lib/apk/db/installed", "lib/apk/db/scripts.tar.gz", "lib/apk/db/triggers", "etc/apk/world"] {
                let value = match fs::read(root.join(name)) {
                    Ok(bytes) => json!({"sha256":format!("{:x}", Sha256::digest(&bytes)),"bytes":bytes.len()}),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => json!({"missing":true}),
                    Err(error) => return Err(error),
                };
                states.insert(name.into(), value);
            }
            Ok(json!({"readonly":true,"writeRejected":true,"tree":tree,"states":states,"mount":mount,"canExecute":false}))
        })
    })?;
    drop(registry);
    detached()?;
    Ok(result)
}
pub fn verify_retained(seed: &Value) -> io::Result<Value> {
    let plan: Plan = serde_json::from_value(seed["plan"].clone())?;
    plan.validate().map_err(io::Error::other)?;
    assert_eq!(plan.digest(), seed["planSha256"].as_str().unwrap());
    let result = inspect_interrupted_candidate(&plan)?;
    assert_eq!(result["tree"], seed["candidate"]["tree"]);
    assert_eq!(result["states"], seed["candidate"]["states"]);
    Ok(result)
}
