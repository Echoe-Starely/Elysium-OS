// Disposable service adapter for refusal before runtime publication or APK exec.
// The production binary has no fixture switch or caller-selected inode budget.
use super::*;
use elysiumd::package_preflight;
use std::{fs::File, io::Write};

const DIRECTORY: &str = "/etc/apk/commit_hooks.d";
const PREFIX: &str = "elysium-disposable-runtime-inode-";
const COUNT: usize = 13;
const BODY: &[u8] = b"#!/bin/sh\n[ -f /plan.json ] && [ -f /candidate-apk-runner ] || exit 0\nprintf RUNTIME-INODE-HOOK-RAN > /tmp/runtime-inode-hook-ran\nexit 0\n";

fn hook(index: usize) -> std::path::PathBuf {
    Path::new(DIRECTORY).join(format!("{PREFIX}{index:02}"))
}
fn preflight() -> io::Result<package_preflight::Preflight> {
    let result = package_preflight::local_preflight(package_preflight::Intent {
        action: package_preflight::Action::Install,
        package: "mwan3".into(),
    });
    if result.can_execute || result.dependency_status != "solved" {
        return Err(io::Error::other("runtime inode fixture preflight differs"));
    }
    Ok(result)
}

pub fn run(plan_path: &Path) -> io::Result<()> {
    guard()?;
    let mut plan: Plan = serde_json::from_slice(&fs::read(plan_path)?)?;
    let original = preflight()?;
    assert_eq!(
        original.state_fingerprint.as_ref(),
        Some(&plan.before_fingerprint)
    );
    assert_eq!(
        serde_json::to_value(&original.changes)?,
        serde_json::to_value(&plan.changes)?
    );
    for name in [DIRECTORY, "/lib/apk/commit_hooks.d"] {
        match fs::symlink_metadata(name) {
            Ok(meta) => {
                assert!(meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o022 == 0);
                assert!(fs::read_dir(name)?.next().is_none());
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
    }
    let created = !Path::new(DIRECTORY).exists();
    if created {
        fs::create_dir(DIRECTORY)?;
    }
    let mut owned = Vec::new();
    let result = (|| {
        for index in 0..COUNT {
            let name = hook(index);
            let mut file = File::options().write(true).create_new(true).open(&name)?;
            owned.push(name);
            file.write_all(BODY)?;
            file.set_permissions(fs::Permissions::from_mode(0o700))?;
            file.sync_all()?;
        }
        let observed = preflight()?;
        assert_eq!(
            serde_json::to_value(&observed.changes)?,
            serde_json::to_value(&plan.changes)?
        );
        plan.before_fingerprint = observed.state_fingerprint.unwrap();
        assert_ne!(
            Some(&plan.before_fingerprint),
            original.state_fingerprint.as_ref()
        );
        save("runtime-inode-plan.json", &serde_json::to_value(&plan)?)?;
        seed(
            &path("runtime-inode-plan.json"),
            true,
            false,
            Some("runtime-inode-refusal"),
        )
    })();
    // Only the exact files exclusively created above may be removed. A changed
    // fixture is retained for diagnosis instead of unlinking an unexpected file.
    for name in owned {
        assert_eq!(fs::read(&name)?, BODY);
        fs::remove_file(name)?;
    }
    if created {
        fs::remove_dir(DIRECTORY)?;
    }
    assert_eq!(preflight()?.state_fingerprint, original.state_fingerprint);
    result?;
    let mut proof: Value = serde_json::from_slice(&fs::read(path("seed-proof.json"))?)?;
    proof["checks"]["sourceHooksRestored"] = json!(true);
    proof["sourceFingerprint"] = json!(original.state_fingerprint);
    save("seed-proof.json", &proof)?;
    println!("{proof}");
    Ok(())
}

pub fn execute(
    session: elysiumd::package_candidate_service::Session<'_>,
    source: &File,
    expected: &str,
    plan: &Plan,
) -> io::Result<Value> {
    let completed = session.run_product(source, expected)?;
    let output = completed.output.map_err(io::Error::other)?;
    // Keep bounded raw parent evidence before checking the expected refusal.
    save(
        "runtime-inode-parent-output.json",
        &json!({
            "parent":completed.report,"code":output.status.code(),
            "stdout":String::from_utf8_lossy(&output.stdout),
            "stderr":String::from_utf8_lossy(&output.stderr),"canExecute":false
        }),
    )?;
    assert!(completed.report.kernel_quiescent);
    let launch = completed.report.launch.as_ref().unwrap();
    assert_eq!(launch.runtime_sha256, expected);
    assert_eq!(launch.plan_sha256, plan.digest());
    assert!(launch.runtime_inode > 0 && launch.runtime_device > 0);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).trim(),
        "elysiumd candidate entry refused: worker failed after cleanup"
    );
    let supervisor: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(supervisor["scope"], "fixedCandidateSupervisorOnly");
    assert_eq!(supervisor["planSha256"], plan.digest());
    assert_eq!(supervisor["workerSuccess"], false);
    assert_eq!(supervisor["workerExitCode"], 2);
    assert_eq!(supervisor["workerStdout"], "");
    let stderr = supervisor["workerStderr"].as_str().unwrap();
    assert!(stderr.contains("candidate runtime inode budget exceeded") && stderr.len() < 1024);
    assert!(!stderr.contains("RUNTIME-INODE-HOOK-RAN"));
    assert_eq!(supervisor["kernelQuiescent"], true);
    assert!(!path(&format!("product-execution-{}", plan.digest())).exists());
    detached()?;
    Ok(json!({"parent":completed.report,"supervisor":supervisor,
        "fixture":{"sourceHooks":COUNT,"baseAndMwan3Aliases":52,"expectedRuntimeInodes":65,"capacity":64},
        "publicationAbsent":true,"canExecute":false,"transactionFinalized":false}))
}

fn native_at(root: &Path) -> io::Result<String> {
    let mut digest = Sha256::new();
    for name in [
        "/etc/openwrt_release",
        "/lib/apk/db/installed",
        "/lib/apk/db/scripts.tar.gz",
        "/lib/apk/db/triggers",
        "/etc/apk/world",
    ] {
        let bytes = fs::read(root.join(name.trim_start_matches('/')))?;
        digest.update(name.as_bytes());
        digest.update((bytes.len() as u64).to_le_bytes());
        digest.update(bytes);
    }
    Ok(format!("{:x}", digest.finalize()))
}

// Reopen the original candidate via its registry after reboot. Expected fields
// from the seed are cross-checked against the original durable journal, and do
// not grant execution or select an arbitrary image/path.
pub fn verify_retained(seed: &Value) -> io::Result<Value> {
    guard()?;
    let plan = seed["planSha256"].as_str().unwrap();
    assert!(
        plan.len() == 64
            && plan
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    let p = paths();
    let store = elysiumd::package_transaction_store::Store::open(&p[0].join(format!("tx-{plan}")))?;
    let record = store.latest();
    assert_eq!(record.state, State::RecoveryRequired);
    assert_eq!(record.plan.digest(), plan);
    assert_eq!(
        serde_json::to_value(&record.workload)?,
        seed["record"]["workload"]
    );
    let binding = record.backup.as_ref().unwrap();
    let mut registry = Registry::open_candidate(&p[4], &p[5])?;
    let mut namespace = Namespace::enter()?;
    let observed = registry.with_candidate_plan(plan, |image| {
        namespace.with_candidate_mount(image, &p[6], true, |root, mount| {
            // Open an existing file without truncate/write, so an unexpectedly
            // writable view fails the test without modifying preserved bytes.
            let error = File::options()
                .write(true)
                .open(root.join("etc/apk/world"))
                .err();
            assert_eq!(error.and_then(|e| e.raw_os_error()), Some(libc::EROFS));
            let tree =
                package_candidate_tree::observe(root, plan.to_owned()).map_err(io::Error::other)?;
            assert_eq!(tree.manifest_sha256, binding.manifest_sha256);
            assert_eq!(tree.plan_sha256, plan);
            assert_eq!(
                tree.manifest_sha256,
                seed["candidate"]["observation"]["manifestSha256"]
            );
            assert_eq!(native_at(root)?, seed["nativeSha256"].as_str().unwrap());
            for index in 0..COUNT {
                assert_eq!(
                    fs::read(root.join(hook(index).strip_prefix("/").unwrap()))?,
                    BODY
                );
            }
            for name in [
                "tmp/runtime-inode-hook-ran",
                "tmp/candidate-report.json",
                "tmp/apk-outcome.json",
                "tmp/apk-stderr.log",
            ] {
                assert!(!root.join(name).exists());
            }
            let name = std::ffi::CString::new(root.as_os_str().as_encoded_bytes()).unwrap();
            let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
            if unsafe { libc::statvfs(name.as_ptr(), &mut stat) } != 0 {
                return Err(io::Error::last_os_error());
            }
            assert_ne!(stat.f_flag & libc::ST_RDONLY, 0);
            Ok(
                json!({"readonly":true,"writeRejected":true,"writeErrno":libc::EROFS,
                "tree":tree,"sourceHooks":COUNT,"nativeSha256":seed["nativeSha256"],
                "hookMarkersAbsent":true,"candidateReportsAbsent":true,"mount":mount,
                "recordState":record.state,"workload":record.workload,"canExecute":false}),
            )
        })
    })?;
    drop(registry);
    drop(store);
    detached()?;
    assert!(fs::read_dir(&p[6])?.next().is_none());
    assert!(!path(&format!("product-execution-{plan}")).exists());
    Ok(observed)
}

pub fn finish(
    plan: &Plan,
    native_before: &str,
    prepared: &impl serde::Serialize,
    controllers: Vec<&str>,
    execution: Value,
) -> io::Result<()> {
    let id = format!("tx-{}", plan.digest());
    let mut service = elysiumd::package_candidate_service::RecoveryService::open(&path("config"))?;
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
    assert_eq!(
        record.workload.as_ref().unwrap().run_id,
        execution["parent"]["workload"]["runId"].as_str().unwrap()
    );
    let mut registry = Registry::open_candidate(&p[4], &p[5])?;
    let mut namespace = Namespace::enter()?;
    let candidate = registry.with_candidate_plan(&plan.digest(), |image| {
        namespace.with_candidate_mount(image, &p[6], true, |root, mount| {
            let observed =
                package_candidate_tree::observe(root, plan.digest()).map_err(io::Error::other)?;
            let binding = record.backup.as_ref().unwrap();
            assert_eq!(observed.manifest_sha256, binding.manifest_sha256);
            assert_eq!(observed.plan_sha256, binding.plan_sha256);
            assert_eq!(native_at(root)?, native_before);
            for index in 0..COUNT {
                assert_eq!(
                    fs::read(root.join(hook(index).strip_prefix("/").unwrap()))?,
                    BODY
                );
            }
            for name in [
                "tmp/runtime-inode-hook-ran",
                "tmp/candidate-report.json",
                "tmp/apk-outcome.json",
                "tmp/apk-stderr.log",
            ] {
                assert!(!root.join(name).exists());
            }
            let name = std::ffi::CString::new(root.as_os_str().as_encoded_bytes()).unwrap();
            let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
            if unsafe { libc::statvfs(name.as_ptr(), &mut stat) } != 0 {
                return Err(io::Error::last_os_error());
            }
            assert_ne!(stat.f_flag & libc::ST_RDONLY, 0);
            Ok(
                json!({"readonly":true,"baselineUnchanged":true,"observation":observed,
                "nativeSha256":native_before,"sourceHooks":COUNT,"hookMarkersAbsent":true,
                "candidateReportsAbsent":true,"mount":mount,"canExecute":false}),
            )
        })
    })?;
    drop(registry);
    detached()?;
    assert!(fs::read_dir(&p[3])?.next().is_none());
    assert!(fs::read_dir(&p[6])?.next().is_none());
    assert!(!path(&format!("product-execution-{}", plan.digest())).exists());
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
    assert!(!Path::new("/tmp/runtime-inode-hook-ran").exists());
    let proof = json!({"status":"PASS","scope":"configuredOwnedRuntimeInodeRefusalOnly",
        "planSha256":plan.digest(),"nativeSha256":native_before,
        "bootId":fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim(),
        "prepared":prepared,"execution":execution,"candidate":candidate,"record":record,
        "checks":{"originalLocksHeld":true,"sealedProductSupervisor":true,"budgetRefusedBeforePublication":true,
            "workerFailurePreserved":true,"ownedKernelQuiescence":true,"openDoesNotReconcile":true,
            "earlyRecoveryRefused":true,"sameKernelOwnedReconciliation":true,"recoveryRequiredRetained":true,
            "failedCandidateReadonly":true,"fullCandidateBaselineUnchanged":true,"nativeApkStateUnchanged":true,
            "hookBodiesRetained":true,"hookNotExecuted":true,"candidateReportsAbsent":true,
            "bothCoveredRootsRestored":true,"loopsDetached":true,"nativeLockReleasedAfterCleanup":true,
            "packageStateUnchanged":true},"canExecute":false,"transactionFinalized":false});
    save("seed-proof.json", &proof)
}
