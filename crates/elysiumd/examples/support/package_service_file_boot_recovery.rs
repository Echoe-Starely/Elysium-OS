// Disposable OpenWrt boot and dependent-service probes.
use super::*;
use elysiumd::package_transaction_store::Store;

const SEED: &str = "ordinary-boot-seed.json";
const RECOVERED: &str = "ordinary-boot-recovered.json";
const DEPENDENT: &str = "ordinary-boot-dependent.json";

fn boot_id() -> io::Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .into())
}

fn publication_root() -> PathBuf {
    path("boot-file-publications")
}

fn read_proof(file: &str) -> io::Result<Value> {
    Ok(serde_json::from_slice(&fs::read(path(file))?)?)
}

pub(super) fn seed(
    session: elysiumd::package_candidate_service::Session<'_>,
    runtime: &File,
    digest: &str,
    rollback: bool,
    mut proof: Value,
    consumer: &mut Consumer,
) -> io::Result<Value> {
    let id = proof["planId"].as_str().unwrap();
    let root = publication_root();
    let journal = root.join(id);
    for dir in [&root, &journal] {
        fs::DirBuilder::new().mode(0o700).create(dir)?;
    }
    let Consumer::Business(business) = consumer else {
        unreachable!()
    };
    if rollback {
        business.interrupt_before_terminal();
    } else {
        business.interrupt_commit();
    }
    let result =
        session.finalize_boot_managed_active_joint_upgrade(runtime, digest, &root, business);
    business.reset_limit()?;
    let error = result
        .err()
        .expect("the boot fixture must leave unfinished file recovery");
    if rollback {
        assert!(
            error.to_string().contains("before terminal decision"),
            "{error}"
        );
    } else {
        assert_eq!(error.raw_os_error(), Some(libc::EFBIG), "{error}");
    }
    consumer.stop()?;
    detached()?;
    assert_eq!(finalization::file_phase(&journal)?, "applied");
    assert_eq!(finalization::remaining_images()?, 6);
    let manifest: Value = serde_json::from_slice(&fs::read(journal.join("manifest.json"))?)?;
    assert!(manifest["boot_volumes"].is_object());
    proof["bootId"] = boot_id()?.into();
    proof["rollback"] = rollback.into();
    proof["interruption"] = error.to_string().into();
    proof["file"] = serde_json::to_value(observe(Path::new(ORIGINAL))?)?;
    proof["accounting"] = observe_accounting_at(Path::new("/"), true)?;
    proof["business"] = consumer.business_proof()?;
    proof["volumes"] = manifest["boot_volumes"].clone();
    proof["targetDevice"] = fs::metadata(ORIGINAL)?.dev().into();
    proof["journalDevice"] = fs::metadata(journal)?.dev().into();
    Ok(proof)
}

pub(super) fn save_seed(mut proof: Value) -> io::Result<()> {
    let id = proof["planId"].as_str().unwrap();
    let mut coordinator = Coordinator::open(&path("journal"))?;
    let same_boot = coordinator.resume_active_files_at_boot(
        &publication_root(),
        PACKAGE,
        &mut Consumer::open(true, false, false)?,
    );
    assert!(
        same_boot
            .err()
            .unwrap()
            .to_string()
            .contains("has not rebooted")
    );
    let store = Store::open(&path("journal").join(id))?;
    let expected = if proof["rollback"] == true {
        State::Applying
    } else {
        State::Succeeded
    };
    assert_eq!(store.latest().state, expected);
    assert!(
        !path("journal")
            .join(id)
            .join("file-publication-complete.json")
            .exists()
    );
    proof["record"] = serde_json::to_value(store.latest())?;
    proof["sameBootRefused"] = true.into();
    save(SEED, &proof)
}

pub(crate) fn recover() -> io::Result<()> {
    guard()?;
    provision()?;
    let current_boot = boot_id()?;
    let mut coordinator = Coordinator::open(&path("journal"))?;
    let mut consumer = Consumer::open(true, false, false)?;
    // No supplied transaction ID and no dependence on the test receipt for selection.
    let result = coordinator
        .resume_active_files_at_boot(&publication_root(), PACKAGE, &mut consumer)?
        .ok_or_else(|| io::Error::other("boot fixture did not discover unfinished publication"))?;
    let seed = read_proof(SEED)?;
    assert_ne!(seed["bootId"], current_boot);
    assert_eq!(seed["planId"], result.publication.plan_id);
    let rollback = seed["rollback"] == true;
    if rollback {
        assert_eq!(result.record.state, State::RolledBack);
        assert_eq!(result.publication.phase, Phase::Restored);
        assert_eq!(result.record.revision, 5);
    } else {
        assert_eq!(result.record.state, State::Succeeded);
        assert_eq!(result.publication.phase, Phase::Committed);
        assert_eq!(serde_json::to_value(&result.record)?, seed["record"]);
    }
    let file = serde_json::to_value(observe(Path::new(ORIGINAL))?)?;
    let accounting = observe_accounting_at(Path::new("/"), true)?;
    assert_eq!(file, seed[if rollback { "before" } else { "file" }]);
    assert_eq!(
        accounting,
        seed[if rollback {
            "accountingBefore"
        } else {
            "accounting"
        }]
    );
    assert_eq!(finalization::remaining_images()?, 0);
    let marker = read_proof(&format!(
        "journal/{}/file-publication-complete.json",
        result.publication.plan_id
    ))?;
    assert_eq!(
        marker["completion"]["terminal_sha256"],
        result.record.digest()
    );
    let checks = consumer.business_proof()?;
    consumer.stop()?;
    assert!(
        coordinator
            .resume_active_files_at_boot(&publication_root(), PACKAGE, &mut consumer)?
            .is_none()
    );
    save(
        RECOVERED,
        &json!({"status":"PASS","pid":std::process::id(),"bootId":current_boot,"result":result,
        "file":file,"accounting":accounting,"marker":marker,"remainingImages":0,"secondBootScanNoop":true,"business":checks,
        "targetDevice":fs::metadata(ORIGINAL)?.dev(),"journalDevice":fs::metadata(publication_root())?.dev()}),
    )
}

pub(crate) fn start_dependent() -> io::Result<()> {
    guard()?;
    let recovered = read_proof(RECOVERED)?;
    assert_eq!(recovered["status"], "PASS");
    let current_boot = boot_id()?;
    assert_eq!(recovered["bootId"], current_boot);
    let file = serde_json::to_value(observe(Path::new(ORIGINAL))?)?;
    assert_eq!(file, recovered["file"]);
    assert_eq!(
        observe_accounting_at(Path::new("/"), true)?,
        recovered["accounting"]
    );
    let release = if recovered["result"]["record"]["state"] == "rolledBack" {
        "original"
    } else {
        recovered["result"]["publication"]["release"]["artifactSha256"]
            .as_str()
            .unwrap()
    };
    let mut consumer = Consumer::open(true, false, false)?;
    consumer.start(release)?;
    consumer.check_health(release)?;
    consumer.stop()?;
    save(
        DEPENDENT,
        &json!({"status":"PASS","pid":std::process::id(),"bootId":current_boot,"business":consumer.business_proof()?,"afterRecovery":true}),
    )
}
