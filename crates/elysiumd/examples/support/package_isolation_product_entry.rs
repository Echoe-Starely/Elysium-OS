//! Disposable fixed-entry integration adapter; never used by product dispatch.
use elysiumd::{package_coordinator::Preparation, package_transaction::Plan};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
const ROOT: &str = "/tmp/elysium-package-candidate/rootfs";
pub fn enabled() -> bool {
    std::env::var("ELYSIUM_FIXED_PRODUCT_ENTRY").as_deref() == Ok("1")
}

// Observe real process images from the outer namespace, without callbacks in
// either product entry or changes to the payload. Processes may disappear at any read.
fn observe(plan: String, expected: String, stop: Arc<AtomicBool>) -> Value {
    let mut seen = json!({});
    while !stop.load(Ordering::Acquire) {
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(arguments) = fs::read(path.join("cmdline")) else {
                    continue;
                };
                let args: Vec<_> = arguments.split(|b| *b == 0).collect();
                let role = if args.get(1) == Some(&b"--package-candidate-supervisor".as_slice())
                    && args.get(2) == Some(&plan.as_bytes())
                {
                    "supervisor"
                } else if args.get(1) == Some(&b"--package-candidate-worker".as_slice())
                    && args.get(2) == Some(&plan.as_bytes())
                {
                    "worker"
                } else if args.first() == Some(&b"/candidate-apk-runner".as_slice())
                    && args.get(1) == Some(&b"--package-candidate-apk".as_slice())
                {
                    "payload"
                } else {
                    continue;
                };
                if seen.get(role).is_some() {
                    continue;
                }
                let observed = (|| -> io::Result<Value> {
                    let mut bytes = Vec::new();
                    let executable = fs::File::open(path.join("exe"))?;
                    let metadata = executable.metadata()?;
                    (&executable)
                        .take(8 * 1024 * 1024 + 1)
                        .read_to_end(&mut bytes)?;
                    if format!("{:x}", Sha256::digest(&bytes)) != expected {
                        return Err(io::Error::other("observed entry executable differs"));
                    }
                    let status = fs::read_to_string(path.join("status"))?;
                    let cgroup = fs::read_to_string(path.join("cgroup"))?;
                    let pid1 = status
                        .lines()
                        .find(|l| l.starts_with("NSpid:"))
                        .is_some_and(|l| l.split_whitespace().last() == Some("1"));
                    let environment_empty = if role != "payload" {
                        Some(fs::read(path.join("environ"))?.is_empty())
                    } else {
                        None
                    };
                    Ok(json!({"runtimeSha256":expected,"cgroup":cgroup,"pid1":pid1,
                        "device":metadata.dev(),"inode":metadata.ino(),"links":metadata.nlink(),
                        "seals":unsafe {libc::fcntl(executable.as_raw_fd(),libc::F_GET_SEALS)},
                        "environmentEmpty":environment_empty}))
                })();
                if let Ok(value) = observed {
                    seen[role] = value;
                }
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    seen
}

pub fn run(preparation: Preparation<'_>, plan: &Plan) -> Result<Value, String> {
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu")
        || std::env::var("ELYSIUM_CANDIDATE_FAULT").is_ok_and(|v| v != "none")
        || !matches!(
            plan.action,
            elysiumd::package_preflight::Action::Install
                | elysiumd::package_preflight::Action::Remove
        )
    {
        return Err("fixed entry integration requires a normal disposable install/removal".into());
    }
    super::private_candidate::detach_view(&plan.digest())?;
    let covered = fs::metadata(ROOT).map_err(|e| e.to_string())?;
    let parent_ns = fs::metadata("/proc/self/ns/mnt")
        .map_err(|e| e.to_string())?
        .ino();
    let (_, expected) = super::candidate_execution::runtime_source().map_err(|e| e.to_string())?;
    let resources = super::private_candidate::service_resources(plan).map_err(|e| e.to_string())?;
    // Trusted disposable fixture only: the service must not reopen this path.
    let original = "/tmp/package-startup-elysiumd";
    let saved = "/tmp/package-startup-elysiumd-before-sealed-launch";
    if fs::symlink_metadata(saved).is_ok() {
        return Err("source replacement fixture already exists".into());
    }
    fs::rename(original, saved).map_err(|e| e.to_string())?;
    if let Err(error) = fs::write(original, b"deliberately replaced after service capture") {
        fs::rename(saved, original).map_err(|e| e.to_string())?;
        return Err(error.to_string());
    }
    let stop = Arc::new(AtomicBool::new(false));
    let observer_stop = stop.clone();
    let observer_plan = plan.digest();
    let monitor = thread::spawn(move || observe(observer_plan, expected, observer_stop));
    let completed = elysiumd::package_candidate_parent::run_product(preparation, resources);
    stop.store(true, Ordering::Release);
    let observed = monitor.join();
    fs::remove_file(original).map_err(|e| e.to_string())?;
    fs::rename(saved, original).map_err(|e| e.to_string())?;
    let observed = observed.map_err(|_| "entry process observer panicked")?;
    let completed = completed.map_err(|e| e.to_string())?;
    let output = completed.output.map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "fixed product supervisor failed: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let supervisor: Value = serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())?;
    let worker: Value = serde_json::from_str(
        supervisor["workerStdout"]
            .as_str()
            .ok_or("missing worker diagnostics")?,
    )
    .map_err(|e| e.to_string())?;
    let run = format!("/elysium-packages/run-{}", completed.report.workload.run_id);
    let launch = completed
        .report
        .launch
        .as_ref()
        .ok_or("sealed service launch absent")?;
    for role in ["supervisor", "worker", "payload"] {
        let cgroup = observed[role]["cgroup"]
            .as_str()
            .ok_or("product entry process image not observed")?;
        if (role == "supervisor" && cgroup.contains(&run))
            || (role != "supervisor" && cgroup.trim() != format!("0::{run}/{role}"))
            || (role == "payload" && observed[role]["pid1"] != true)
        {
            return Err(format!("product {role} process placement differs"));
        }
    }
    for role in ["supervisor", "worker"] {
        if observed[role]["links"] != 0
            || observed[role]["seals"] != 15
            || observed[role]["device"] != launch.runtime_device
            || observed[role]["inode"] != launch.runtime_inode
            || observed[role]["environmentEmpty"] != true
        {
            return Err(format!(
                "product {role} did not run original sealed ELF with empty environment"
            ));
        }
    }
    let publication = worker["publication"]
        .as_str()
        .ok_or("missing publication")?;
    let config = fs::read(Path::new(publication).join("config.json")).map_err(|e| e.to_string())?;
    let digest = format!("{:x}", Sha256::digest(&config));
    let diagnostics =
        elysiumd::package_candidate_diagnostics::read(Path::new(publication), &digest)
            .map_err(|e| e.to_string())?;
    let remove = plan.action == elysiumd::package_preflight::Action::Remove;
    fs::write(format!("/root/package-entry-{}.json", if remove {"remove"} else {"install"}),
        serde_json::to_vec(&json!({"publication":publication,"planSha256":plan.digest(),"configurationSha256":digest})).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    for (name, bytes) in if remove {
        [
            ("removal-ujail.stdout", &diagnostics.stdout),
            ("removal-ujail.stderr", &diagnostics.stderr),
        ]
    } else {
        [
            ("stdout.log", &diagnostics.stdout),
            ("stderr.log", &diagnostics.stderr),
        ]
    } {
        fs::write(Path::new(ROOT).parent().unwrap().join(name), bytes)
            .map_err(|e| e.to_string())?;
    }
    let mut report = json!({"rawStatus":0,"diagnosticTrace":false,"productPid1Verified":true,
        "fixedProductEntry":{"supervisor":supervisor,"worker":worker,"observed":observed,
            "sourcePathReplacedBeforeLaunch":true,"sourcePathRestored":true},
        "privateExecution":{"scope":"disposableLockedCandidateExecutionOnly","planSha256":plan.digest(),
            "mountedRoot":worker["candidateMount"],"recoveryMount":worker["recoveryMount"],
            "candidateBaseline":worker["candidateBaseline"],"productMaterials":worker["result"]["materials"],
            "coordinatorHeld":true,"freshStateVerified":true,"candidateRegistryHeld":true,
            "preparationHeldByParent":true,"sealedPlanVerified":true,"productPayloadExecutionVerified":true,
            "productParent":completed.report,"persistentOwnershipVerified":true,
            "guardian":supervisor["guardian"],"fixedProductEntry":true,
            "supervisorCleanup":{"scope":"persistedFrozenEmptyWorkload","allGroupsRemoved":false,"kernelQuiescent":true,"canExecute":false},
            "canExecute":false}});
    report[if remove {
        "productRemoval"
    } else {
        "productInstall"
    }] = worker["result"]["execution"].clone();
    // Keep the raw entry evidence with the lifecycle receipt for host-side gates.
    report["privateExecution"]["fixedEntryEvidence"] = report["fixedProductEntry"].clone();
    fs::write(
        "/tmp/fixed-product-entry.json",
        serde_json::to_vec(&report).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    super::private_candidate::finish_report(&plan.digest(), true, covered, parent_ns, false, report)
}

pub fn diagnostics(mode: &str) -> io::Result<Option<Value>> {
    let pointer = format!("/root/package-entry-{mode}.json");
    let bytes = match fs::read(pointer) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let pointer: Value = serde_json::from_slice(&bytes)?;
    let plan = pointer["planSha256"]
        .as_str()
        .ok_or_else(|| io::Error::other("entry diagnostic plan missing"))?;
    let expected = format!("/root/package-execution-backing/product-execution-{plan}");
    if !elysiumd::package_transaction::fingerprint(plan) || pointer["publication"] != expected {
        return Err(io::Error::other("entry diagnostic path differs"));
    }
    let hash = pointer["configurationSha256"]
        .as_str()
        .ok_or_else(|| io::Error::other("entry diagnostic hash missing"))?;
    let report = elysiumd::package_candidate_diagnostics::read(Path::new(&expected), hash)?;
    let bytes = fs::read(Path::new(&expected).join("diagnostics.bin"))?;
    Ok(Some(
        json!({"scope":"disposableCandidateDiagnosticsOnly","canExecute":false,
        "reports":{"bundle":{"configurationSha256":hash,"diagnosticsSha256":format!("{:x}",Sha256::digest(bytes)),
            "phase":report.phase,"outcome":report.outcome,"stdoutBytes":report.stdout.len(),"stderrBytes":report.stderr.len()}}}),
    ))
}
