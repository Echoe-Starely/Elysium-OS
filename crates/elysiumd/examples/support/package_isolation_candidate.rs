//! Real, signed frozen packages in a disposable candidate root. No activation.
use elysiumd::{
    package_artifacts,
    package_candidate_state::CandidateState,
    package_inventory::{PackageManager, parse_database},
    package_native_lock::NativeApkLock,
    package_preflight::{self, Action, Intent},
    package_transaction::{ChangeAction, Plan},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const BUNDLE: &str = "/tmp/elysium-package-candidate";
const CACHE: &str = "/root/package-candidate-cache";
const STAGE: &str = "/root/package-candidate-verified";
const STATE: [&str; 5] = [
    "lib/apk/db/installed",
    "lib/apk/db/scripts.tar.gz",
    "lib/apk/db/triggers",
    "etc/apk/world",
    "etc/config/network",
];

pub(super) fn hashes(root: &str) -> Result<Value, String> {
    let mut map = serde_json::Map::new();
    for path in STATE {
        map.insert(
            path.to_owned(),
            json!(format!(
                "{:x}",
                Sha256::digest(
                    fs::read(Path::new(root).join(path))
                        .map_err(|e| format!("read state {root}/{path}: {e}"))?
                )
            )),
        );
    }
    Ok(Value::Object(map))
}

pub(super) fn services() -> Result<Value, String> {
    let output = Command::new("/bin/ubus")
        .args(["call", "service", "list"])
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err("outer service snapshot unavailable".to_owned());
    }
    serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())
}

pub(super) fn module_inventory(
    bytes: &[u8],
) -> Result<std::collections::BTreeMap<String, Vec<String>>, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    let mut modules = std::collections::BTreeMap::new();
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 6
            || fields[1].parse::<u64>().is_err()
            || fields[2].parse::<i64>().is_err()
        {
            return Err("unsupported module inventory".to_owned());
        }
        // /proc/modules field 3 is a transient use count, not module identity.
        // Preserve size, dependency names, state, load address and optional taints.
        let identity = fields
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != 0 && *i != 2)
            .map(|(_, field)| (*field).to_owned())
            .collect();
        if modules.insert(fields[0].to_owned(), identity).is_some() {
            return Err("duplicate module inventory".to_owned());
        }
    }
    Ok(modules)
}

fn installed() -> Result<Vec<elysiumd::package_inventory::InstalledPackage>, String> {
    let text = fs::read_to_string("/lib/apk/db/installed").map_err(|e| e.to_string())?;
    // APK 3.0.5 database.c: f/s/x mean broken files/scripts/xattrs; S is
    // the legacy digest format and is not a broken-state marker.
    if text
        .lines()
        .filter_map(|line| line.strip_prefix("f:"))
        .any(|flags| flags.chars().any(|flag| flag != 'S'))
    {
        return Err("candidate database has broken or unknown flags".to_owned());
    }
    parse_database(PackageManager::Apk, &text).map_err(str::to_owned)
}

fn validate_preparation(
    scope: &mut Option<elysiumd::package_coordinator::Preparation<'_>>,
    native: &Option<NativeApkLock>,
) -> Result<(), String> {
    if let Some(scope) = scope {
        scope.validate().map_err(|e| e.to_string())
    } else {
        native
            .as_ref()
            .ok_or("preparation lock missing")?
            .validate()
            .map_err(|e| e.to_string())
    }
}

pub fn run() -> Result<Value, String> {
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu") {
        return Err("disposable guest marker required".to_owned());
    }
    let fault = std::env::var("ELYSIUM_CANDIDATE_FAULT").unwrap_or_else(|_| "none".into());
    if ![
        "none",
        "postCommit",
        "postCommitWorkerKill",
        "storageFull",
        "storageInodes",
    ]
    .contains(&fault.as_str())
    {
        return Err("unsupported candidate fault".into());
    }
    let worker_kill = fault == "postCommitWorkerKill";
    if worker_kill
        && (!super::durable::enabled()
            || std::env::var("ELYSIUM_CANDIDATE_RECOVER").as_deref() != Ok("1"))
    {
        return Err("worker interruption requires durable failed-install recovery".into());
    }
    let inject_failure = fault != "none";
    let storage_full = matches!(fault.as_str(), "storageFull" | "storageInodes");
    let storage_mode = if fault == "storageInodes" {
        "inodes"
    } else {
        "bytes"
    };
    let install_recovery = std::env::var("ELYSIUM_INSTALL_BASELINE").as_deref() == Ok("1");
    let fresh_preparation = install_recovery
        || (super::durable::enabled()
            && std::env::var("ELYSIUM_CANDIDATE_RECOVER").as_deref() == Ok("1"));
    let before = hashes("/")?;
    let services_before = services()?;
    let modules_before = fs::read("/proc/modules").map_err(|e| e.to_string())?;
    let mut coordinator = if fresh_preparation {
        Some(
            elysiumd::package_coordinator::Coordinator::initialize(Path::new(
                "/root/package-candidate-store/journal",
            ))
            .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    let native_lock = if fresh_preparation {
        None
    } else {
        Some(NativeApkLock::acquire().map_err(|e| format!("native APK lock: {e}"))?)
    };
    let preflight = package_preflight::local_preflight(Intent {
        action: Action::Install,
        package: "mwan3".to_owned(),
    });
    // The frozen mwan3 closure includes kernel-module packages, so the product
    // gate must continue refusing it. Like the existing artifact probe, this
    // disposable-only test constructs a bookkeeping plan, never an execution token.
    if preflight.can_execute
        || preflight.catalog_status != "verifiedFrozenIndexes"
        || preflight.dependency_status != "solved"
        || preflight.blockers
            != [
                "executionDisabled",
                "recoveryUnavailable",
                "coreSystemChange",
            ]
        || Plan::from_preflight(&preflight).is_ok()
    {
        return Err(format!(
            "unexpected protected preflight: {}",
            serde_json::to_string(&preflight).unwrap()
        ));
    }
    let plan: Plan = serde_json::from_value(json!({"action":"install","package":"mwan3",
        "beforeFingerprint":preflight.state_fingerprint,"changes":preflight.changes}))
    .map_err(|e| e.to_string())?;
    plan.validate().map_err(str::to_owned)?;
    if plan.changes.len() != 23 {
        return Err("frozen closure changed".to_owned());
    }
    let preparation_refusals = if fresh_preparation {
        Some(preparation_failure_retention(&plan)?)
    } else {
        None
    };
    let mut preparation = coordinator
        .as_mut()
        .map(|c| c.prepare(plan.clone()))
        .transpose()
        .map_err(|e| e.to_string())?;
    if NativeApkLock::acquire().err().map(|e| e.kind()) != Some(std::io::ErrorKind::WouldBlock) {
        return Err("second preparation acquired native APK lock".to_owned());
    }
    let competitor = Command::new("/usr/bin/apk")
        .args([
            "--no-network",
            "--no-cache",
            "--repositories-file",
            "/dev/null",
            "add",
            "--",
            "busybox",
        ])
        .output()
        .map_err(|e| e.to_string())?;
    let competitor_error = String::from_utf8(competitor.stderr).map_err(|e| e.to_string())?;
    if competitor.status.success() || !competitor_error.contains("Unable to lock database") {
        return Err(format!(
            "native APK did not report lock contention: {competitor_error}"
        ));
    }
    validate_preparation(&mut preparation, &native_lock)?;
    let trusted_before = CandidateState::capture(Path::new("/")).map_err(|e| e.to_string())?;
    let mut prepared = package_artifacts::prepare(&plan, Path::new(CACHE), Path::new(STAGE))
        .map_err(|e| format!("candidate trust: {e}"))?;
    let policy = prepared
        .assess_recovery()
        .map_err(|e| format!("candidate recovery policy: {e}"))?;
    let root = format!("{BUNDLE}/rootfs");
    fs::create_dir(BUNDLE).map_err(|e| e.to_string())?;
    fs::set_permissions(BUNDLE, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    fs::create_dir(&root).map_err(|e| e.to_string())?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    let storage_before = super::storage::create()?;
    // The capture parent must itself be service-private; /root is not a
    // private directory on every frozen image. Never relax product checks.
    let runtime_parent_mode = fs::metadata("/root")
        .map_err(|e| e.to_string())?
        .permissions()
        .mode()
        & 0o7777;
    let runtime_stage = if super::durable::enabled() {
        "/root/package-execution-backing/runtime-stage"
    } else {
        "/root/package-runtime-stage"
    };
    fs::create_dir(runtime_stage).map_err(|e| e.to_string())?;
    fs::set_permissions(runtime_stage, fs::Permissions::from_mode(0o700))
        .map_err(|e| e.to_string())?;
    let runtime_capture_on_backing = super::durable::enabled()
        && fs::metadata(runtime_stage)
            .map_err(|e| e.to_string())?
            .dev()
            == fs::metadata("/root/package-execution-backing")
                .map_err(|e| e.to_string())?
                .dev()
        && fs::metadata(runtime_stage)
            .map_err(|e| e.to_string())?
            .dev()
            != fs::metadata("/").map_err(|e| e.to_string())?.dev()
        && fs::metadata(runtime_stage)
            .map_err(|e| e.to_string())?
            .dev()
            != fs::metadata(&root).map_err(|e| e.to_string())?.dev();
    if super::durable::enabled() && !runtime_capture_on_backing {
        return Err("runtime capture backing volume differs".into());
    }
    let original_report_plan = prepared.report.plan_sha256.clone();
    prepared.report.plan_sha256 = "0".repeat(64);
    let assembled = preparation
        .as_mut()
        .map(|scope| {
            elysiumd::package_candidate_prepare::build_install(
                scope,
                &prepared,
                &Path::new(runtime_stage).join("original"),
                Path::new(&root),
            )
        })
        .transpose()
        .map_err(|e| format!("product candidate preparation: {e}"))?;
    let product_preparation = assembled
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(|e| e.to_string())?;
    let (product_tree, product_staging) = match assembled {
        Some(assembled) => (assembled.tree, assembled.inputs),
        None => (
            prepared
                .build_candidate_tree(&Path::new(runtime_stage).join("original"), Path::new(&root))
                .map_err(|e| format!("product runtime tree: {e}"))?,
            prepared
                .stage_candidate(Path::new(&root))
                .map_err(|e| format!("candidate product staging: {e}"))?,
        ),
    };
    prepared.report.plan_sha256 = original_report_plan;
    let tree_replay_refused = prepared
        .build_candidate_tree(&Path::new(runtime_stage).join("replay"), Path::new(&root))
        .is_err();
    if !tree_replay_refused || Path::new(runtime_stage).join("replay").exists() {
        return Err("runtime construction replay accepted".into());
    }
    fs::copy(
        std::env::current_exe().map_err(|e| e.to_string())?,
        format!("{root}/probe"),
    )
    .map_err(|e| e.to_string())?;
    let public_report_not_authority = product_staging.plan_sha256 == plan.digest();
    let publication_replay_refused = prepared.stage_candidate(Path::new(&root)).is_err();
    if !public_report_not_authority
        || !publication_replay_refused
        || Path::new(&format!("{root}/packages/staging-reserve.bin")).exists()
    {
        return Err("candidate publication replay or extra input accepted".into());
    }
    if fresh_preparation && super::owned_execution::enabled() {
        // Deliberately not an ELF: the admitted read-only runtime mount, not
        // this writable candidate placeholder, must supply executable bytes.
        fs::write(
            format!("{root}/candidate-apk-runner"),
            b"runtime supplied by trusted launcher\n",
        )
        .map_err(|e| e.to_string())?;
        fs::set_permissions(
            format!("{root}/candidate-apk-runner"),
            fs::Permissions::from_mode(0o500),
        )
        .map_err(|e| e.to_string())?;
    }
    if hashes(&root)? != before {
        return Err("candidate initial state mismatch".to_owned());
    }
    if !trusted_before
        .same_state(&CandidateState::capture(Path::new(&root)).map_err(|e| e.to_string())?)
    {
        return Err("supervisor candidate copy state mismatch".to_owned());
    }
    validate_preparation(&mut preparation, &native_lock)?;

    if install_recovery
        && (inject_failure
            || !super::durable::enabled()
            || std::env::var("ELYSIUM_RESERVED_WORKSPACE").as_deref() != Ok("1"))
    {
        return Err(
            "successful private install requires registered durable baseline without fault".into(),
        );
    }
    let recover =
        install_recovery || std::env::var("ELYSIUM_CANDIDATE_RECOVER").as_deref() == Ok("1");
    if storage_full && !recover {
        return Err("storage-full fault requires persistent recovery".into());
    }
    if recover && !inject_failure && !install_recovery {
        return Err("candidate recovery validation requires injected failure".into());
    }
    let mut baseline = if let Some(scope) = preparation.as_mut() {
        Some(super::persistence::baseline_prepared(
            Path::new(&root),
            &plan,
            scope,
        )?)
    } else if recover {
        Some(super::persistence::baseline(Path::new(&root), &plan)?)
    } else {
        None
    };
    if super::coordinator_crash::enabled() {
        super::coordinator_crash::save_baseline(
            baseline.as_ref().ok_or("abandonment baseline missing")?,
        )?;
    }
    if inject_failure && !super::owned_execution::enabled() {
        inject_failure_hook(
            &root,
            recover,
            storage_full.then_some(storage_mode),
            worker_kill,
        )?;
    }
    let mut config = super::native::profile(&root, "");
    // User namespaces cannot always create these character devices. Bind only
    // the fixed inert/random devices needed by libc and shell redirections.
    for name in ["null", "zero", "random", "urandom"] {
        let device = format!("/dev/{name}");
        config["mounts"].as_array_mut().unwrap().push(json!({"destination":device,"source":device,"type":"bind","options":["bind","rw","nosuid","noexec"]}));
    }
    // APK 3.0.5 stores scripts in sealed memfds before exec (package.c).
    config["linux"]["seccomp"]["syscalls"][0]["names"]
        .as_array_mut()
        .unwrap()
        .extend([json!("memfd_create"), json!("sendfile")]);
    config["process"]["args"] = json!(["/probe", "--candidate-payload"]);
    // OpenWrt procd shell helpers use descriptor 1000 for enable/disable too.
    config["process"]["rlimits"][0]["soft"] = json!(1024);
    config["process"]["rlimits"][0]["hard"] = json!(1024);
    config["process"]["env"] = json!([
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
        "LC_ALL=C",
        "IPKG_INSTROOT=/"
    ]);
    if storage_full {
        config["process"]["env"]
            .as_array_mut()
            .unwrap()
            .push(json!("ELYSIUM_CANDIDATE_STORAGE_FULL=1"));
    }
    let persist = std::env::var("ELYSIUM_CANDIDATE_PERSIST").as_deref() == Ok("1");
    if persist {
        if inject_failure {
            return Err("persistence validation requires successful candidate".into());
        }
        config["process"]["env"]
            .as_array_mut()
            .unwrap()
            .push(json!("ELYSIUM_CANDIDATE_PERSIST=1"));
    }
    // APK file ownership changes remain confined to copied trees; no mount,
    // network administration, module loading or host service capabilities.
    let caps = json!([
        "CAP_CHOWN",
        "CAP_DAC_OVERRIDE",
        "CAP_FOWNER",
        "CAP_FSETID",
        "CAP_SETUID",
        "CAP_SETGID"
    ]);
    for set in ["bounding", "effective", "permitted"] {
        config["process"]["capabilities"][set] = caps.clone();
    }
    config["linux"]["uidMappings"][0]["size"] = json!(65536);
    config["linux"]["gidMappings"][0]["size"] = json!(65536);
    config["linux"]["cgroupsPath"] = json!("/elysium-package-probe-candidate");
    config["linux"]["resources"]["unified"]["memory.max"] = json!("268435456");
    config["linux"]["resources"]["unified"]["pids.max"] = json!("64");
    config["linux"]["resources"]["unified"]["cpu.max"] = json!("100000 100000");
    config["process"]["rlimits"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"RLIMIT_FSIZE","soft":16777216,"hard":16777216}));
    fs::write(
        format!("{BUNDLE}/config.json"),
        serde_json::to_vec_pretty(&config).unwrap(),
    )
    .map_err(|e| e.to_string())?;
    let execution = if let Some(scope) = preparation {
        let result = if super::owned_execution::enabled() {
            let root = super::owned_execution::Root::create()?;
            let mut report = super::private_candidate::run_preparation(scope, &plan)?;
            let record = coordinator
                .as_ref()
                .and_then(|c| c.current())
                .ok_or("owned execution history missing")?;
            let restored = root.finish(record)?;
            report["controllerSettings"] = restored.clone();
            report["privateExecution"]["supervisorControllers"] = restored;
            report["privateExecution"]["persistedWorkload"] =
                serde_json::to_value(&record.workload).map_err(|e| e.to_string())?;
            report
        } else {
            scope
                .with_isolated_candidate(
                    Path::new("/root/package-candidate-store/backup"),
                    Path::new("/root/package-candidate-store/service-baseline"),
                    |bound| {
                        super::private_candidate::run_prepared(bound).map_err(std::io::Error::other)
                    },
                )
                .map_err(|e| e.to_string())?
        };
        baseline.as_mut().ok_or("missing prepared baseline")?["journalState"] = json!("applying");
        result
    } else if super::durable::enabled() && baseline.is_some() {
        super::private_candidate::run(&plan.digest(), "install")?
    } else {
        execute()?
    };
    use std::os::unix::process::ExitStatusExt;
    let status = if worker_kill {
        None
    } else {
        Some(std::process::ExitStatus::from_raw(
            i32::try_from(
                execution["rawStatus"]
                    .as_i64()
                    .ok_or("candidate wait status missing")?,
            )
            .map_err(|_| "invalid candidate wait status")?,
        ))
    };
    let restored = execution["controllerSettings"].clone();
    if !inject_failure && status.as_ref().is_some_and(|status| !status.success()) {
        let diagnostics = fs::read(format!("{BUNDLE}/stderr.log")).map_err(|e| e.to_string())?;
        return Err(format!(
            "candidate payload failed before plan assessment: {}",
            String::from_utf8_lossy(&diagnostics[..diagnostics.len().min(4096)])
        ));
    }
    let trace = execution["diagnosticTrace"]
        .as_bool()
        .ok_or("candidate trace mode missing")?;

    let after = hashes("/")?;
    if after != before {
        return Err("outer system changed".to_owned());
    }
    let services_after = services()?;
    let modules_after = fs::read("/proc/modules").map_err(|e| e.to_string())?;
    fs::write(
        format!("{BUNDLE}/outer-state.json"),
        serde_json::to_vec_pretty(&json!({
            "servicesBefore": services_before, "servicesAfter": services_after,
            "modulesBefore": String::from_utf8_lossy(&modules_before),
            "modulesAfter": String::from_utf8_lossy(&modules_after)
        }))
        .unwrap(),
    )
    .map_err(|e| e.to_string())?;
    if services_after != services_before
        || module_inventory(&modules_after)? != module_inventory(&modules_before)?
    {
        return Err("outer service or kernel module state changed".to_owned());
    }
    if let Some(lock) = &native_lock {
        lock.validate().map_err(|e| e.to_string())?;
    }
    drop(native_lock);
    let reacquired = NativeApkLock::acquire().map_err(|e| format!("native lock release: {e}"))?;
    reacquired.validate().map_err(|e| e.to_string())?;
    drop(reacquired);
    // The workload is stopped; owned history retains frozen groups. Read state from outside
    // the jail with no-follow descriptors; never accept a child report as proof.
    let storage_after = if worker_kill {
        super::durable::inspect(true)?
    } else {
        super::storage::inspect()?
    };
    let trusted_after = CandidateState::capture(Path::new(&root))
        .map_err(|e| format!("supervisor candidate state: {e}"))?;
    let supervisor_assessment = trusted_before
        .assess_install(&trusted_after, &plan)
        .map_err(|e| format!("supervisor candidate plan: {e}"))?;
    let payload: Value = if inject_failure {
        let (outcome, diagnostics) = if worker_kill {
            if execution[if super::supervisor_crash::enabled() {
                "supervisorSignal"
            } else {
                "workerSignal"
            }] != libc::SIGKILL
                || execution["privateExecution"]["reopenedReadonly"] != true
                || fs::read(format!("{root}/tmp/apk-hook-blocked")).map_err(|e| e.to_string())?
                    != b"waiting-for-worker-kill\n"
                || Path::new(&format!("{root}/tmp/apk-outcome.json")).exists()
            {
                return Err("APK hook interruption evidence missing".into());
            }
            (json!({"exitCode":null}), String::new())
        } else if storage_full {
            super::storage::verify_full(storage_mode)?;
            let log =
                fs::read_to_string(format!("{BUNDLE}/stdout.log")).map_err(|e| e.to_string())?;
            let reports: Vec<Value> = log
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .filter(|value| value["kind"] == "candidateStorageFailure")
                .collect();
            if reports.len() != 1 {
                return Err("storage-full APK evidence missing".into());
            }
            let report = &reports[0];
            let diagnostics = report["stderr"]
                .as_str()
                .ok_or("missing bounded diagnostics")?
                .to_owned();
            fs::write(format!("{BUNDLE}/apk-stderr.log"), &diagnostics)
                .map_err(|e| e.to_string())?;
            fs::write(
                format!("{BUNDLE}/apk-stdout.log"),
                report["stdout"].as_str().ok_or("missing APK stdout")?,
            )
            .map_err(|e| e.to_string())?;
            let outcome = json!({"exitCode":report["exitCode"]});
            fs::write(
                format!("{BUNDLE}/apk-outcome.json"),
                serde_json::to_vec(&outcome).unwrap(),
            )
            .map_err(|e| e.to_string())?;
            (outcome, diagnostics)
        } else {
            let outcome: Value = serde_json::from_slice(
                &fs::read(format!("{root}/tmp/apk-outcome.json")).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            let diagnostics = fs::read_to_string(format!("{root}/tmp/apk-stderr.log"))
                .map_err(|e| e.to_string())?;
            (outcome, diagnostics)
        };
        let marker = fs::read_to_string(format!("{root}/tmp/injected-failure"))
            .map_err(|e| e.to_string())?;
        let database = fs::read_to_string(format!("{root}/lib/apk/db/installed"))
            .map_err(|e| e.to_string())?;
        let packages = parse_database(PackageManager::Apk, &database).map_err(str::to_owned)?;
        if (!worker_kill && outcome["exitCode"] != 0)
            || marker != "injected-post-commit\n"
            || (!worker_kill && !diagnostics.contains("ELYSIUM_INJECTED_POST_COMMIT_FAILURE"))
            || packages.len() != 205
            || hashes(&root)? == before
            || Path::new(&format!("{root}/tmp/candidate-report.json")).exists()
        {
            return Err(
                "fault did not exercise zero-exit rejection after candidate mutation".to_owned(),
            );
        }
        // Preserve diagnostics outside the rejected tree, then discard only this
        // test-owned root after its entire workload group has been removed.
        if recover
            && (fs::read(format!("{root}/tmp/candidate-generated-state"))
                .map_err(|e| e.to_string())?
                != b"damaged\n"
                || fs::read(format!("{root}/root/candidate-generated-alias"))
                    .map_err(|e| e.to_string())?
                    != b"damaged\n"
                || fs::read(format!("{root}/tmp/partial-script-output"))
                    .map_err(|e| e.to_string())?
                    != b"partial\n"
                || fs::read(format!("{root}/sbin/rpcd")).map_err(|e| e.to_string())?
                    != b"#!/bin/sh\nexit 47\n"
                || fs::read(format!("{root}/tmp/rpcd-failure-exit")).map_err(|e| e.to_string())?
                    != b"47\n")
        {
            return Err("fault did not mutate generated state as required".into());
        }
        for name in ["apk-stdout.log", "apk-stderr.log", "apk-outcome.json"] {
            if storage_full || worker_kill {
                continue;
            }
            fs::copy(format!("{root}/tmp/{name}"), format!("{BUNDLE}/{name}"))
                .map_err(|e| e.to_string())?;
        }
        let quarantine = if super::durable::enabled() {
            if worker_kill {
                super::durable::verify_quarantine()?
            } else {
                super::durable::quarantine()?
            }
        } else {
            super::storage::discard()?;
            if Path::new(&root).exists() {
                return Err("rejected candidate still exists".to_owned());
            }
            Value::Null
        };
        json!({"expectedFault":fault,"storageEnospcIndependentlyVerified":storage_full,"storageExhaustion":if storage_full { json!(storage_mode) } else { Value::Null },"apkExitCode":outcome["exitCode"],"workerInterrupted":worker_kill,"apkOutcomeAbsent":worker_kill,"packagesBeforeDiscard":packages.len(),
            "candidateMutated":true,"successReportAbsent":true,"candidateDiscarded":!super::durable::enabled(),"candidateQuarantined":super::durable::enabled(),"quarantine":quarantine,
            "serviceBinaryDamaged":recover,"damagedServiceExitCode":if recover { json!(47) } else { Value::Null },
            "serviceActivation":"deferredNotTested"})
    } else {
        if status.is_none_or(|status| !status.success()) {
            return Err(format!("candidate ujail {status:?}"));
        }
        if execution.get("productInstall").is_some() {
            direct_payload(&root, &plan, &execution)?
        } else {
            serde_json::from_slice(
                &fs::read(format!("{root}/tmp/candidate-report.json"))
                    .map_err(|e| format!("candidate report missing: {e}"))?,
            )
            .map_err(|e| e.to_string())?
        }
    };
    let persistent_backup = if persist {
        Some(super::persistence::capture(Path::new(&root), &plan)?)
    } else {
        None
    };
    let persistent_recovery = baseline
        .as_ref()
        .map(|saved| {
            if install_recovery
                || std::env::var("ELYSIUM_CANDIDATE_DEFER_RECOVERY").as_deref() == Ok("1")
            {
                // Leave the durable record Applying. The outer test will stop
                // QEMU before any recovery transition or failed-state restore.
                let mut deferred = saved.clone();
                deferred["recoveryDeferred"] = json!(true);
                deferred["recoveryStarted"] = json!(false);
                Ok(deferred)
            } else if let Some(c) = coordinator.as_mut() {
                super::persistence::recover_prepared(saved, &trusted_before, c)
            } else {
                super::persistence::recover(saved, &trusted_before)
            }
        })
        .transpose()?;
    Ok(
        json!({"testOnly":true,"canExecute":false,"plan":plan,"authenticatedArtifacts":prepared.report,
        "productTree":product_tree,"treeReplayRefused":tree_replay_refused,"productPreparation":product_preparation,
        "preparationRefusals":preparation_refusals,
        "runtimeCaptureOriginalParentMode":runtime_parent_mode,
        "runtimeCaptureOnBackingVolume":runtime_capture_on_backing,
        "productStaging":product_staging,"publicationReplayRefused":publication_replay_refused,"stagingReserveExcluded":true,
        "publicReportNotAuthority":public_report_not_authority,
        "recoveryPolicy":policy.report(),"productBlockers":preflight.blockers,"payload":payload,"outsideBefore":before,"outsideAfter":after,
        "controllerSettings":restored,"outerServicesUnchanged":true,"outerModuleInventoryUnchanged":true,
        "moduleComparison":"identityDependenciesStateAddressAndTaintsExcludingDynamicUseCount",
        "nativeApkLock":{"preparationCompetitorBlocked":true,"nativeCompetitorBlocked":true,"nativeDiagnostic":competitor_error,"identityStable":true,"reacquiredAfterRelease":true},
        "candidateStorageBefore":storage_before,"candidateStorageAfter":storage_after,
        "supervisorAssessment":supervisor_assessment,"persistentBackup":persistent_backup,"persistentRecovery":persistent_recovery,
        "diagnosticTrace":trace,"execution":execution,"serviceActivation":"deferredNotTested","liveRestore":false}),
    )
}

// A separate disposable transaction proves a preparation error is not a retry
// permit. No original candidate/recovery destination is written by this gate.
fn preparation_failure_retention(plan: &Plan) -> Result<Value, String> {
    use elysiumd::package_coordinator::Coordinator;
    use elysiumd::package_transaction::State;
    let path = Path::new("/root/package-preparation-refusal");
    let mut coordinator = Coordinator::initialize(path).map_err(|e| e.to_string())?;
    let mut scope = coordinator
        .prepare(plan.clone())
        .map_err(|e| e.to_string())?;
    let mut paths = super::private_candidate::worker_paths();
    paths.candidate_root = Path::new("/");
    let error = elysiumd::package_candidate_prepare::bind_recovery(&mut scope, paths)
        .err()
        .ok_or("unsafe preparation paths accepted")?;
    if error.to_string() != "distinct absolute worker workspace paths required"
        || scope
            .validate()
            .err()
            .is_none_or(|e| e.to_string() != "preparation requires reopen")
        || elysiumd::package_candidate_prepare::bind_recovery(&mut scope, paths).is_ok()
        || NativeApkLock::acquire().err().map(|e| e.kind()) != Some(std::io::ErrorKind::WouldBlock)
        || Coordinator::open(path).is_ok()
    {
        return Err("failed preparation was reusable or released original locks".into());
    }
    drop(scope);
    let record = coordinator
        .current()
        .ok_or("failed preparation lost history")?;
    if record.state != State::Prepared || record.backup.is_some() || record.workload.is_some() {
        return Err("failed preparation altered durable admission".into());
    }
    if coordinator.reconcile().is_ok() {
        return Err("poisoned coordinator reconciled without reopen".into());
    }
    drop(coordinator);
    let mut reopened = Coordinator::open(path).map_err(|e| e.to_string())?;
    let before = reopened.inspect().map_err(|e| e.to_string())?;
    let after = reopened.reconcile().map_err(|e| e.to_string())?;
    if before != [(format!("tx-{}", plan.digest()), State::Prepared)]
        || after != [(format!("tx-{}", plan.digest()), State::Cancelled)]
    {
        return Err("failed preparation history was not explicitly cancelled".into());
    }
    Ok(
        json!({"unsafePathsBeforeWrites":true,"scopePoisoned":true,"retryRefused":true,"nativeLockRetained":true,"coordinatorLockRetained":true,"historyPreparedUnbound":true,"requiresReopen":true,"explicitlyCancelled":true}),
    )
}

pub fn checks() -> Result<Value, String> {
    if std::process::id() != 1 || std::env::var("IPKG_INSTROOT").as_deref() != Ok("/") {
        return Err("isolated install checks required".into());
    }
    let _ = super::candidate_execution::product_command()?;
    for path in ["/plan.json", "/packages/base.adb"] {
        if fs::write(path, b"tamper").is_ok()
            || fs::rename(path, "/tmp/replaced-input").is_ok()
            || fs::remove_file(path).is_ok()
            || fs::hard_link(path, "/tmp/alias-input").is_ok()
        {
            return Err("install checks changed sealed input".into());
        }
    }
    println!("sealed-inputs-protected product-install-checks-protected");
    eprintln!("candidate-deliberate-exit");
    std::process::exit(7)
}

pub(super) fn execute_product(
    context: &super::owned_handoff::Context,
    executor: &elysiumd::package_candidate_execution::Install<'_>,
) -> Result<Value, String> {
    let mut verified = false;
    let controllers = super::resources::Controllers::enable_for_disposable_guest()?;
    let result = executor.execute_observed(|running| {
        if running && !verified {
            verified = super::candidate_execution::product_pid1(context)?;
        }
        Ok(())
    });
    let diagnostics = executor.diagnostics().map_err(|e| e.to_string())?;
    fs::write(format!("{BUNDLE}/stdout.log"), &diagnostics.stdout).map_err(|e| e.to_string())?;
    fs::write(format!("{BUNDLE}/stderr.log"), &diagnostics.stderr).map_err(|e| e.to_string())?;
    let restored = controllers.finish()?;
    let report = result.map_err(|e| e.to_string())?;
    if !verified || executor.execute().is_ok() {
        return Err("product install PID1 or replay refusal missing".into());
    }
    Ok(
        json!({"rawStatus":0,"controllerSettings":restored,"diagnosticTrace":false,"productInstall":report,"productPid1Verified":true}),
    )
}

fn direct_payload(root: &str, plan: &Plan, execution: &Value) -> Result<Value, String> {
    if fs::symlink_metadata(format!("{root}/tmp/candidate-report.json"))
        .err()
        .is_none_or(|e| e.kind() != std::io::ErrorKind::NotFound)
        || execution["productPid1Verified"] != true
        || execution["productInstall"]["nativeExitCode"] != 0
        || (!super::product_entry::enabled()
            && execution["privateExecution"]["productPayloadFailureChecks"]["productInstallEntryChecks"]
                != true)
    {
        return Err("direct product install proof missing".into());
    }
    let stdout = fs::read_to_string(format!("{BUNDLE}/stdout.log")).map_err(|e| e.to_string())?;
    for change in &plan.changes {
        let invocation = format!(
            "  Executing {}-{}.post-install",
            change.package,
            change.to_version.as_deref().ok_or("missing version")?
        );
        if stdout.lines().filter(|line| *line == invocation).count() != 1 {
            return Err(format!(
                "missing or repeated post-install: {}",
                change.package
            ));
        }
    }
    let mut effects = serde_json::Map::new();
    for (path, target) in [
        ("/sbin/ip", "/usr/libexec/ip-tiny"),
        ("/usr/sbin/iptables", "/usr/sbin/xtables-nft-multi"),
        ("/usr/sbin/ip6tables", "/usr/sbin/xtables-nft-multi"),
    ] {
        use std::os::fd::{AsRawFd, FromRawFd};
        #[repr(C)]
        struct How {
            flags: u64,
            mode: u64,
            resolve: u64,
        }
        let root_fd = fs::File::open(root).map_err(|e| e.to_string())?;
        let name = std::ffi::CString::new(path).map_err(|e| e.to_string())?;
        // RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS: absolute symlinks must
        // resolve inside the candidate, never against the active host root.
        let how = How {
            flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
            mode: 0,
            resolve: 0x10 | 0x02,
        };
        let raw = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                root_fd.as_raw_fd(),
                name.as_ptr(),
                &how,
                std::mem::size_of::<How>(),
            )
        } as i32;
        if raw < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let file = unsafe { fs::File::from_raw_fd(raw) };
        let resolved = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .map_err(|e| e.to_string())?;
        if !fs::symlink_metadata(format!("{root}{path}"))
            .map_err(|e| e.to_string())?
            .is_symlink()
            || !file.metadata().map_err(|e| e.to_string())?.is_file()
            || resolved != Path::new(root).join(target.trim_start_matches('/'))
        {
            return Err(format!("alternative mismatch: {path}: {resolved:?}"));
        }
        effects.insert(path.into(), json!(target));
    }
    let mut startup = Vec::new();
    for entry in fs::read_dir(format!("{root}/etc/rc.d")).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with("mwan3") {
            let target = fs::read_link(entry.path()).map_err(|e| e.to_string())?;
            if target != Path::new("../init.d/mwan3") && target != Path::new("/etc/init.d/mwan3") {
                return Err("startup target differs".into());
            }
            startup.push(name);
        }
    }
    startup.sort();
    if !startup.iter().any(|s| s.starts_with('S')) {
        return Err("install startup links absent".into());
    }
    let mut payload = execution["productInstall"]["assessment"].clone();
    for (name, value) in [
        ("productApkEntry", json!(true)),
        (
            "productApkEntryRefusals",
            json!(if super::product_entry::enabled() {
                0
            } else {
                2
            }),
        ),
        ("productRuntimeProtected", json!(true)),
        (
            "productRuntimeMutationRefusals",
            json!(if super::product_entry::enabled() {
                0
            } else {
                4
            }),
        ),
        ("productPid1Verified", json!(true)),
        ("candidateReportAbsent", json!(true)),
        ("payloadStopped", json!(true)),
        ("brokenPackageFlags", json!(false)),
        ("postInstallInvocations", json!(plan.changes.len())),
        ("alternatives", json!(effects)),
        ("startupLinks", json!(startup)),
        ("stdout", json!(stdout)),
        ("stderr", json!("")),
        ("scriptsDisabled", json!(false)),
        ("offlineRootSemantics", json!(true)),
        ("serviceActivation", json!("deferredNotTested")),
    ] {
        payload[name] = value;
    }
    Ok(payload)
}

pub fn payload() -> Result<Value, String> {
    if std::process::id() != 1 || std::env::var("IPKG_INSTROOT").as_deref() != Ok("/") {
        return Err("candidate context missing".to_owned());
    }
    let plan: Plan =
        serde_json::from_slice(&fs::read("/plan.json").map_err(|e| format!("read plan: {e}"))?)
            .map_err(|e| e.to_string())?;
    let before = hashes("/")?;
    fs::File::open("/dev/null").map_err(|e| format!("candidate null device: {e}"))?;
    let packages_before = installed()?;
    if packages_before.len() != 182 {
        return Err("candidate baseline package count changed".to_owned());
    }
    let mut command = Command::new("/usr/bin/apk");
    command.args([
        "--no-network",
        "--preserve-env",
        "--no-cache",
        "--no-logfile",
        "--no-progress",
        "--repositories-file",
        "/dev/null",
        "--keys-dir",
        "/packages/keys",
    ]);
    for repo in ["target", "kmods", "base", "packages", "routing"] {
        command
            .arg("--repository")
            .arg(format!("/packages/{repo}.adb"));
    }
    command.args(["add", "--", "mwan3=2.12.0-r3"]);
    let product_entry = std::env::args().any(|arg| arg == "--product-apk");
    if product_entry {
        command = super::candidate_execution::product_command()?;
    }
    let output = match elysiumd::package_command::capture(
        &mut command,
        256 * 1024,
        Duration::from_secs(30),
        false,
    ) {
        Ok(output) => output,
        Err(error) => {
            fs::write("/tmp/apk-stdout.log", &error.stdout).map_err(|e| e.to_string())?;
            fs::write("/tmp/apk-stderr.log", &error.stderr).map_err(|e| e.to_string())?;
            return Err(error.to_string());
        }
    };
    if std::env::var("ELYSIUM_CANDIDATE_STORAGE_FULL").as_deref() == Ok("1")
        || std::env::args().any(|a| a == "--test-storage-full")
    {
        // The full candidate cannot allocate diagnostic files. Send bounded
        // evidence through the pre-opened outer pipe; parent verifies ENOSPC.
        println!(
            "{}",
            json!({"kind":"candidateStorageFailure","exitCode":output.status.code(),
            "stdout":String::from_utf8_lossy(&output.stdout),"stderr":String::from_utf8_lossy(&output.stderr)})
        );
        return Err("storage-full candidate rejected; evidence kept by supervisor".into());
    }
    fs::write("/tmp/apk-stdout.log", &output.stdout).map_err(|e| e.to_string())?;
    fs::write("/tmp/apk-stderr.log", &output.stderr).map_err(|e| e.to_string())?;
    fs::write(
        "/tmp/apk-outcome.json",
        serde_json::to_vec(&json!({"exitCode":output.status.code()})).unwrap(),
    )
    .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "candidate APK {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let packages_after = installed()?;
    if packages_after.len() != packages_before.len() + plan.changes.len()
        || packages_before
            .iter()
            .any(|package| !packages_after.contains(package))
    {
        return Err("candidate changed an existing package or has unexpected additions".to_owned());
    }
    for change in &plan.changes {
        if change.action != ChangeAction::Install
            || change.from_version.is_some()
            || packages_before.iter().any(|p| p.name == change.package)
            || !packages_after.iter().any(|p| {
                p.name == change.package && Some(p.version.as_str()) == change.to_version.as_deref()
            })
        {
            return Err(format!("candidate missing {}", change.package));
        }
    }
    let after = hashes("/")?;
    if before == after {
        return Err("candidate database did not change".to_owned());
    }
    let stdout = String::from_utf8(output.stdout).map_err(|e| e.to_string())?;
    let stderr = String::from_utf8(output.stderr).map_err(|e| e.to_string())?;
    if !stderr.trim().is_empty() || stdout.contains("ERROR") || stdout.contains("WARNING") {
        return Err(format!(
            "candidate script diagnostics require review: {stdout}\n{stderr}"
        ));
    }
    for change in &plan.changes {
        let invocation = format!(
            "  Executing {}-{}.post-install",
            change.package,
            change.to_version.as_deref().unwrap()
        );
        if stdout.lines().filter(|line| *line == invocation).count() != 1 {
            return Err(format!(
                "missing or repeated post-install: {}",
                change.package
            ));
        }
    }
    let mut effects = serde_json::Map::new();
    for (path, target) in [
        ("/sbin/ip", "/usr/libexec/ip-tiny"),
        ("/usr/sbin/iptables", "/usr/sbin/xtables-nft-multi"),
        ("/usr/sbin/ip6tables", "/usr/sbin/xtables-nft-multi"),
    ] {
        let resolved = fs::canonicalize(path).map_err(|e| e.to_string())?;
        if !fs::symlink_metadata(path)
            .map_err(|e| e.to_string())?
            .is_symlink()
            || resolved != Path::new(target)
        {
            return Err(format!("alternative mismatch: {path}"));
        }
        effects.insert(path.to_owned(), json!(resolved));
    }
    let mut startup_links = Vec::new();
    for entry in fs::read_dir("/etc/rc.d").map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with("mwan3") {
            if !entry.file_type().map_err(|e| e.to_string())?.is_symlink()
                || fs::canonicalize(entry.path()).map_err(|e| e.to_string())?
                    != Path::new("/etc/init.d/mwan3")
            {
                return Err("candidate service link mismatch".to_owned());
            }
            startup_links.push(name);
        }
    }
    startup_links.sort();
    if !startup_links.iter().any(|name| name.starts_with('S')) {
        return Err("candidate service enable script had no effect".to_owned());
    }
    let processes = fs::read_dir("/proc")
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    if processes
        .iter()
        .filter(|entry| entry.file_name().to_string_lossy().parse::<u32>().is_ok())
        .count()
        != 1
    {
        return Err("candidate left background processes".to_owned());
    }
    if std::env::var("ELYSIUM_CANDIDATE_PERSIST").as_deref() == Ok("1")
        || std::env::args().any(|a| a == "--test-persist")
    {
        super::persistence::generated_fixture()?;
    }
    let report = json!({"installedChanges":plan.changes.len(),"packagesBefore":packages_before.len(),"packagesAfter":packages_after.len(),"existingPackagesUnchanged":true,"brokenPackageFlags":false,"postInstallInvocations":plan.changes.len(),"alternatives":effects,"startupLinks":startup_links,"onlySupervisorRemains":true,"before":before,"after":after,"stdout":stdout,"stderr":stderr,"scriptsDisabled":false,"offlineRootSemantics":true,"serviceActivation":"deferredNotTested","productApkEntry":product_entry,"productApkEntryRefusals":if product_entry {2} else {0},"productRuntimeProtected":product_entry,"productRuntimeMutationRefusals":if product_entry {4} else {0}});
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open("/tmp/candidate-report.json")
        .and_then(|mut f| f.write_all(&serde_json::to_vec(&report).unwrap()))
        .map_err(|e| e.to_string())?;
    Ok(report)
}

/// Executes only the already prepared fixed test bundle; caller owns admission.
pub(super) fn execute() -> Result<Value, String> {
    execute_inner(None, None)
}
pub(super) fn execute_owned(
    context: &super::owned_handoff::Context,
    bundle: &elysiumd::package_candidate_bundle::Bundle<'_>,
) -> Result<Value, String> {
    execute_inner(Some(context), Some(bundle))
}
fn execute_inner(
    context: Option<&super::owned_handoff::Context>,
    published: Option<&elysiumd::package_candidate_bundle::Bundle<'_>>,
) -> Result<Value, String> {
    if published.is_none() {
        let mut config: Value = serde_json::from_slice(
            &fs::read(format!("{BUNDLE}/config.json")).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        if config["root"]["path"] != format!("{BUNDLE}/rootfs") {
            return Err("unexpected install root".into());
        }
        config["linux"]["cgroupsPath"] = json!(match context {
            Some(context) => context.payload_path().map_err(|e| e.to_string())?,
            None => super::resources::candidate_cgroup_path().into(),
        });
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
    if let Some(bundle) = published {
        if std::env::var("ELYSIUM_CANDIDATE_TRACE").as_deref() == Ok("1") {
            return Err("product executor does not accept trace wrappers".into());
        }
        let status = super::private_candidate::execute_published(
            bundle,
            &format!("{BUNDLE}/stdout.log"),
            &format!("{BUNDLE}/stderr.log"),
            |running| {
                if running {
                    observe_install(true).map_err(std::io::Error::other)
                } else {
                    Ok(())
                }
            },
        )?;
        let restored = controllers.finish()?;
        use std::os::unix::process::ExitStatusExt;
        return Ok(
            json!({"rawStatus":status.into_raw(),"controllerSettings":restored,"diagnosticTrace":false}),
        );
    }
    let group = super::resources::CandidatePayload::new(context)?;
    let stdout = fs::File::create(format!("{BUNDLE}/stdout.log")).map_err(|e| e.to_string())?;
    let stderr = fs::File::create(format!("{BUNDLE}/stderr.log")).map_err(|e| e.to_string())?;
    let trace = std::env::var("ELYSIUM_CANDIDATE_TRACE").as_deref() == Ok("1");
    let mut command = Command::new(if trace { "/sbin/utrace" } else { "/sbin/ujail" });
    if trace {
        command.args([
            "-f",
            "/tmp/elysium-package-candidate/trace.json",
            "/sbin/ujail",
        ]);
    }
    command.env_clear();
    if trace {
        command.env("TRACE_DEBUG", "1");
    }
    let mut child = command
        .args([
            "-E",
            "-i",
            "-n",
            "elysium-package-candidate",
            "-J",
            bundle_path,
        ])
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .map_err(|e| e.to_string())?;
    let deadline = Instant::now() + Duration::from_secs(90);
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status;
        }
        observe_install(context.is_some())?;
        if Instant::now() >= deadline {
            group.kill()?;
            let _ = child.kill();
            let _ = child.wait();
            return Err("candidate timeout".to_owned());
        }
        thread::sleep(Duration::from_millis(20));
    };
    group.remove()?;
    let restored = controllers.finish()?;
    use std::os::unix::process::ExitStatusExt;
    Ok(json!({"rawStatus":status.into_raw(),"controllerSettings":restored,"diagnosticTrace":trace}))
}

fn observe_install(owned: bool) -> Result<(), String> {
    if std::env::var("ELYSIUM_CANDIDATE_FAULT").as_deref() == Ok("postCommitWorkerKill")
        && fs::read(format!("{BUNDLE}/rootfs/tmp/apk-hook-blocked"))
            .is_ok_and(|v| v == b"waiting-for-worker-kill\n")
    {
        if (!owned && std::env::var("ELYSIUM_SUPERVISED_CANDIDATE").as_deref() != Ok("1"))
            || !super::durable::enabled()
        {
            return Err("worker kill requires supervised disposable candidate".into());
        }
        println!(
            "{}",
            json!({"kind":"actualApkHookBlocked","ujailStillRunning":true})
        );
        std::io::stdout().flush().map_err(|e| e.to_string())?;
        if super::supervisor_crash::enabled() {
            super::supervisor_crash::blocked()?;
        }
        // Deliberately skip all Rust destructors while APK's real hook is
        // blocked. Only the outer supervisor can clean the surviving jail.
        unsafe {
            libc::kill(libc::getpid(), libc::SIGKILL);
        }
        return Err("worker SIGKILL unexpectedly returned".into());
    }
    Ok(())
}

fn inject_failure_hook(
    root: &str,
    recover: bool,
    storage_mode: Option<&str>,
    worker_kill: bool,
) -> Result<(), String> {
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu") {
        return Err("disposable fault hook required".into());
    }
    let hooks = format!("{root}/etc/apk/commit_hooks.d");
    fs::create_dir_all(&hooks).map_err(|e| e.to_string())?;
    let path = format!("{hooks}/elysium-test-failure");
    let mut hook = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| e.to_string())?;
    hook.write_all(b"#!/bin/sh\n[ \"$1\" = post-commit ] || exit 0\nprintf '%s\\n' injected-post-commit > /tmp/injected-failure\nprintf '%s\\n' ELYSIUM_INJECTED_POST_COMMIT_FAILURE >&2\nexit 42\n").map_err(|e| e.to_string())?;
    if recover {
        use std::io::{Seek, SeekFrom};
        hook.set_len(0).map_err(|e| e.to_string())?;
        hook.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        hook.write_all(b"#!/bin/sh\n[ \"$1\" = post-commit ] || exit 0\nprintf '%s\\n' damaged > /tmp/candidate-generated-state\nprintf '%s\\n' partial > /tmp/partial-script-output\nprintf '#!/bin/sh\\nexit 47\\n' > /sbin/rpcd\n/sbin/rpcd\nprintf '%s\\n' \"$?\" > /tmp/rpcd-failure-exit\nprintf '%s\\n' injected-post-commit > /tmp/injected-failure\nprintf '%s\\n' ELYSIUM_INJECTED_POST_COMMIT_FAILURE >&2\nexit 42\n").map_err(|e| e.to_string())?;
    }
    if let Some(storage_mode) = storage_mode {
        use std::io::{Seek, SeekFrom};
        let source = fs::read_to_string(&path)
            .map_err(|e| e.to_string())?
            .replace(
                "exit 42\n",
                &format!("/probe --candidate-storage-fill {storage_mode}\nexit 55\n"),
            );
        hook.set_len(0).map_err(|e| e.to_string())?;
        hook.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        hook.write_all(source.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    if worker_kill {
        use std::io::{Seek, SeekFrom};
        let source = fs::read_to_string(&path).map_err(|e|e.to_string())?.replace("exit 42\n", "printf '%s\n' waiting-for-worker-kill > /tmp/apk-hook-blocked\nwhile :; do sleep 1; done\n");
        hook.set_len(0).map_err(|e| e.to_string())?;
        hook.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        hook.write_all(source.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    hook.set_permissions(fs::Permissions::from_mode(0o700))
        .map_err(|e| e.to_string())?;
    Ok(())
}
/// Fixture-only fault mutation AFTER product worker admission verified its baseline.
pub(super) fn inject_owned_hook() -> Result<(), String> {
    let fault = std::env::var("ELYSIUM_CANDIDATE_FAULT").unwrap_or_else(|_| "none".into());
    let (storage, kill) = match fault.as_str() {
        "none" => return Ok(()),
        "postCommit" => (None, false),
        "postCommitWorkerKill" => (None, true),
        "storageFull" => (Some("bytes"), false),
        "storageInodes" => (Some("inodes"), false),
        _ => return Err("unsupported owned hook fault".into()),
    };
    inject_failure_hook("/tmp/elysium-package-candidate/rootfs", true, storage, kill)
}
