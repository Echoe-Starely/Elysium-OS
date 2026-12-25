// Real filesystem failures in the disposable guest, without runtime failpoints.
use super::*;
use elysiumd::package_transaction_store::Store;

pub(super) fn remaining_images() -> io::Result<usize> {
    let mut count = 0;
    for parent in ["/usr/lib", "/lib/apk/db", "/etc/apk", "/lib/apk/packages"] {
        for entry in fs::read_dir(parent)? {
            if entry?
                .file_name()
                .to_string_lossy()
                .starts_with(".elysium-payload-")
            {
                count += 1;
            }
        }
    }
    Ok(count)
}
pub(super) fn file_phase(journal: &Path) -> io::Result<Value> {
    let bytes = fs::read(journal.join("state.json"))?;
    assert_eq!(bytes.len(), 4096);
    assert_eq!(&bytes[..8], b"ELYFP001");
    let length = u64::from_le_bytes(bytes[8..16].try_into().unwrap()) as usize;
    let state: Value = serde_json::from_slice(&bytes[48..48 + length])?;
    Ok(state["phase"].clone())
}
pub(super) fn seed(
    session: elysiumd::package_candidate_service::Session<'_>,
    runtime: &File,
    digest: &str,
    mode: Mode,
    mut proof: Value,
    consumer: &mut Consumer,
) -> io::Result<Value> {
    let interrupted = mode == Mode::FinalizeInterrupted;
    if interrupted && let Consumer::Business(c) = consumer {
        c.interrupt_commit();
    }
    let attempted = session.finalize_bound_active_joint_upgrade(
        runtime,
        digest,
        &path("ordinary-rollback-log"),
        consumer,
    );
    if let Consumer::Business(c) = consumer {
        c.reset_limit()?;
    }
    match attempted {
        Ok((completed, finalized)) => {
            assert!(!interrupted);
            assert_eq!(
                finalized.record.state,
                if mode == Mode::FinalizeFailure {
                    State::RolledBack
                } else {
                    State::Succeeded
                }
            );
            assert_eq!(
                finalized.publication.phase,
                if mode == Mode::FinalizeFailure {
                    Phase::Restored
                } else {
                    Phase::Committed
                }
            );
            assert_eq!(
                finalized.rollback_cause.is_some(),
                mode == Mode::FinalizeFailure
            );
            proof["parent"] = serde_json::to_value(completed.report)?;
            proof["finalized"] = serde_json::to_value(finalized)?;
        }
        Err(error) => {
            assert!(interrupted, "unexpected finalization failure: {error}");
            assert_eq!(error.raw_os_error(), Some(libc::EFBIG));
            proof["interruption"] = error.to_string().into();
        }
    }
    consumer.stop()?;
    detached()?;
    proof["pid"] = std::process::id().into();
    proof["bootId"] = fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .into();
    proof["interrupted"] = interrupted.into();
    proof["business"] = consumer.business_proof()?;
    proof["file"] = serde_json::to_value(observe(Path::new(ORIGINAL))?)?;
    proof["accounting"] = observe_accounting_at(Path::new("/"), true)?;
    proof["filePhase"] = file_phase(&path("ordinary-rollback-log"))?;
    proof["remainingImages"] = remaining_images()?.into();
    Ok(proof)
}
pub(super) fn save_seed(mut proof: Value) -> io::Result<()> {
    let id = proof["planId"].as_str().unwrap().to_owned();
    let store = Store::open(&path("journal").join(&id))?;
    let record = store.latest().clone();
    drop(store);
    assert!(matches!(record.state, State::Succeeded | State::RolledBack));
    let marker = path("journal")
        .join(&id)
        .join("file-publication-complete.json");
    if proof["interrupted"] == true {
        assert_eq!(record.state, State::Succeeded);
        assert_eq!(proof["filePhase"], "applied");
        assert_eq!(proof["remainingImages"], 6);
        assert!(!marker.exists());
        assert!(fs::metadata(path("journal").join(&id).join("004.json"))?.len() < 3072);
        let mut coordinator = Coordinator::open(&path("journal"))?;
        let mut other = record.plan.clone();
        other.before_fingerprint = "9".repeat(64);
        let error = coordinator.prepare(other).err().unwrap();
        assert!(error.to_string().contains("unfinished file completion"));
        proof["newWorkBlocked"] = true.into();
    } else {
        assert!(marker.exists());
        assert_eq!(proof["remainingImages"], 0);
    }
    proof["record"] = serde_json::to_value(record)?;
    save("ordinary-finalization-seed.json", &proof)
}
pub(crate) fn finish() -> io::Result<()> {
    guard()?;
    let seed: Value = serde_json::from_slice(&fs::read(path("ordinary-finalization-seed.json"))?)?;
    assert_ne!(seed["pid"], std::process::id());
    assert_eq!(
        seed["bootId"],
        fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim()
    );
    let id = seed["planId"].as_str().unwrap();
    let mut coordinator = Coordinator::open(&path("journal"))?;
    let state = if seed["record"]["state"] == "succeeded" {
        State::Succeeded
    } else {
        State::RolledBack
    };
    assert_eq!(
        coordinator.reconcile_kernel_workloads()?,
        vec![(id.to_owned(), state)]
    );
    let mut consumer = Consumer::open(true, false, false)?;
    let first = coordinator.finish_active_file_publication(
        id,
        &path("ordinary-rollback-log"),
        &mut consumer,
    )?;
    let repeated = coordinator.finish_active_file_publication(
        id,
        &path("ordinary-rollback-log"),
        &mut consumer,
    )?;
    assert_eq!(first.record, repeated.record);
    assert_eq!(serde_json::to_value(&first.record)?, seed["record"]);
    assert_eq!(first.record.state, state);
    assert_eq!(
        first.publication.phase,
        if state == State::Succeeded {
            Phase::Committed
        } else {
            Phase::Restored
        }
    );
    assert!(
        coordinator
            .restore_active_file_publication(id, &path("ordinary-rollback-log"), &mut consumer)
            .is_err()
    );
    assert_eq!(remaining_images()?, 0);
    assert_eq!(
        serde_json::to_value(observe(Path::new(ORIGINAL))?)?,
        seed["file"]
    );
    assert_eq!(
        observe_accounting_at(Path::new("/"), true)?,
        seed["accounting"]
    );
    let marker = fs::read(
        path("journal")
            .join(id)
            .join("file-publication-complete.json"),
    )?;
    let marker: Value = serde_json::from_slice(&marker)?;
    assert_eq!(
        marker["completion"]["terminal_sha256"],
        first.record.digest()
    );
    assert_eq!(
        marker["completion"]["manifest_sha256"],
        first.publication.manifest_sha256
    );
    if state == State::RolledBack {
        assert_eq!(seed["before"], seed["file"]);
        assert_eq!(seed["accountingBefore"], seed["accounting"]);
    }
    consumer.stop()?;
    save(
        "ordinary-finalization-proof.json",
        &json!({"status":"PASS","pid":std::process::id(),"seed":seed,
        "first":first,"repeated":repeated,"marker":marker,"remainingImages":0,"business":consumer.business_proof()?}),
    )
}
