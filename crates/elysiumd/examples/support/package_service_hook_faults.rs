// Disposable baseline-bound APK hook failures through the unchanged fixed product.
// Only this test adapter installs/removes the source fixture. No product fault API.
use super::*;
use elysiumd::{package_candidate_diagnostics as diagnostics, package_preflight};
use std::{fs::File, io::Write};

const HOOK: &str = "/etc/apk/commit_hooks.d/elysium-disposable-service-fault";
const MARKER: &[u8] = b"configured-post-commit-failure\n";
pub fn valid_mode(mode: &str) -> bool {
    matches!(
        mode,
        "hook-postCommit"
            | "hook-storageFull"
            | "hook-storageInodes"
            | "hook-memoryOom"
            | "hook-nativeTimeout"
            | "hook-outputLimit"
            | "hook-traceOutput"
            | "hook-sigsys"
    )
}

fn interrupted(mode: &str) -> bool {
    matches!(
        mode,
        "hook-memoryOom"
            | "hook-nativeTimeout"
            | "hook-outputLimit"
            | "hook-traceOutput"
            | "hook-sigsys"
    )
}

fn preflight() -> io::Result<package_preflight::Preflight> {
    let result = package_preflight::local_preflight(package_preflight::Intent {
        action: package_preflight::Action::Install,
        package: "mwan3".into(),
    });
    if result.can_execute || result.dependency_status != "solved" {
        return Err(io::Error::other("disposable hook preflight differs"));
    }
    Ok(result)
}

pub fn run(mode: &str, plan_path: &Path) -> io::Result<()> {
    guard()?;
    let mode = format!("hook-{mode}");
    assert!(valid_mode(&mode));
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
    assert!(!Path::new(HOOK).exists());
    let directory = Path::new(HOOK).parent().unwrap();
    let created = !directory.exists();
    if created {
        fs::create_dir(directory)?;
    }
    // The fixture is present BEFORE generating this new plan and before source
    // capture, recovery binding, admission and all full-tree baseline checks.
    // It refuses execution in the outer guest; no post-admission tree mutation.
    let mut script = String::from(
        "#!/bin/sh\n[ \"$1\" = post-commit ] || exit 0\n[ -f /plan.json ] && [ -f /candidate-apk-runner ] || exit 0\nexec 9< \"$0\"\nexec 7< /lib/functions.sh\nexec 8< /etc/rc.common\nexec 3< /lib/functions/service.sh\nexec 4< /lib/functions/procd.sh\nexec 5< /lib/config/uci.sh\nexec 6< /usr/share/libubox/jshn.sh\n. /lib/functions.sh\nconfig_get _elysium_probe missing missing sealed-functions-ok\n[ \"$_elysium_probe\" = sealed-functions-ok ] || exit 43\nprintf \"%s\" \"$_elysium_probe\" > /tmp/elysium-shell-entry-read\n. /lib/functions/service.sh\n[ \"$SERVICE_SIG_RELOAD\" = HUP ] || exit 44\nif service invalid >/dev/null 2>&1; then exit 44; fi\n. /lib/config/uci.sh\nuci_set_state unused unused unused || exit 44\n. /usr/share/libubox/jshn.sh\njson_init\njson_add_string probe sealed-includes-ok\njson_get_var _elysium_includes probe\n[ \"$_elysium_includes\" = sealed-includes-ok ] || exit 44\nprintf \"%s\" \"$_elysium_includes\" > /tmp/elysium-shell-includes-read\n. /lib/functions/caldata.sh\ntype caldata_valid >/dev/null 2>&1 || exit 45\n. /lib/functions/ipv4.sh\ntype assert_uint32 >/dev/null 2>&1 || exit 45\n. /lib/functions/leds.sh\ntype get_dt_led_path >/dev/null 2>&1 || exit 45\n. /lib/functions/migrations.sh\ntype migrate_leds >/dev/null 2>&1 || exit 45\n. /lib/functions/network.sh\ntype network_flush_cache >/dev/null 2>&1 || exit 45\n. /lib/functions/preinit.sh\ntype boot_hook_init >/dev/null 2>&1 || exit 45\n. /lib/functions/system.sh\ntype get_mac_binary >/dev/null 2>&1 || exit 45\n. /lib/functions/uci-defaults.sh\ntype json_select_array >/dev/null 2>&1 || exit 45\nbitcount _elysium_bits 255 || exit 45\n[ \"$_elysium_bits\" = 8 ] || exit 45\n_elysium_boot_probe() { printf sealed-expanded-includes-ok > /tmp/elysium-expanded-shell-read; }\nboot_hook_init elysium_probe\nboot_hook_add elysium_probe _elysium_boot_probe\nboot_run_hook elysium_probe\njson_init\njson_select_array elysium_probe\njson_add_string \"\" sealed-expanded-json\njson_close_array\njson_get_type _elysium_array elysium_probe\n[ \"$_elysium_array\" = array ] || exit 45\n_elysium_glob=0\nfor _elysium_file in /lib/functions/*.sh; do _elysium_glob=$((_elysium_glob+1)); done\n[ \"$_elysium_glob\" = 10 ] || exit 46\ninclude /lib/functions/fsck\ntype fsck_ext4 >/dev/null 2>&1 || exit 46\n[ \"$libmount_known_fsck\" = \"ext2 ext3 ext4\" ] || exit 46\nprintf sealed-function-directory-ok > /tmp/elysium-function-directory-read\nprintf ready > /tmp/elysium-hook-ready\nwhile [ ! -f /tmp/elysium-hook-release ]; do :; done\nprintf '%s\\n' configured-post-commit-failure > /tmp/configured-hook-marker\nprintf '#!/bin/sh\\nexit 47\\n' > /sbin/rpcd\nprintf '%s\\n' ELYSIUM_CONFIGURED_HOOK_FAILURE >&2\n",
    );
    match mode.as_str() {
        "hook-storageFull" => script.push_str(
            "i=0\nwhile [ \"$i\" -lt 32 ]; do\n dd if=/dev/zero of=/tmp/configured-fill-$i bs=1048576 count=8 || break\n i=$((i+1))\ndone\n",
        ),
        "hook-storageInodes" => script.push_str(
            "i=0\nwhile [ \"$i\" -lt 20000 ]; do\n : > /tmp/configured-inode-$i || break\n i=$((i+1))\ndone\n",
        ),
        "hook-memoryOom" => script.push_str(
            "dd if=/dev/zero of=/dev/null bs=536870912 count=1\n",
        ),
        "hook-nativeTimeout" => script.push_str("while :; do :; done\n"),
        // An ordinary shell wait reaches the unchanged denied syscall 130.
        // No test signal or policy override; the child inherits the sandbox.
        "hook-sigsys" => script.push_str("(while :; do :; done) &\nwait\n"),
        "hook-outputLimit" => {
            // APK forwards lines through a 1022-byte buffer. Keep every line
            // shorter than it, so this fixture reaches the outer byte budget.
            let block = "ELYSIUM_OUTPUT_BUDGET_BLOCK\n".repeat(16);
            script.push_str(&format!("while :; do printf '%s' '{block}'; done\n"));
        }
        // Keep all original mutation observations inside the native 30s window.
        // Inherited shell writers produce real broken-pipe stops with the
        // original trace budget. No exec, test signal or limit override.
        "hook-traceOutput" => script.push_str("i=0\nwhile [ \"$i\" -lt 32 ]; do\n (trap '' PIPE; while :; do printf '%s' ELYSIUM_OUTPUT_BUDGET_BLOCK; done) &\n i=$((i+1))\ndone\n"),
        _ => (),
    }
    script.push_str("exit 42\n");
    let mut hook = File::options().write(true).create_new(true).open(HOOK)?;
    hook.write_all(script.as_bytes())?;
    hook.set_permissions(fs::Permissions::from_mode(0o700))?;
    hook.sync_all()?;
    drop(hook);
    let result = (|| {
        let observed = preflight()?;
        assert_eq!(
            serde_json::to_value(&observed.changes)?,
            serde_json::to_value(&plan.changes)?
        );
        plan.before_fingerprint = observed.state_fingerprint.unwrap();
        assert_ne!(
            plan.before_fingerprint,
            original.state_fingerprint.as_ref().unwrap().as_str()
        );
        save("hook-plan.json", &serde_json::to_value(&plan)?)?;
        seed(&path("hook-plan.json"), true, false, Some(&mode))
    })();
    // Restore only the exact file exclusively created by this fixture. Preserve
    // all other source hooks. Cleanup is also attempted on a failed seed.
    assert_eq!(fs::read(HOOK)?, script.as_bytes());
    fs::remove_file(HOOK)?;
    if created {
        fs::remove_dir(directory)?;
    }
    assert_eq!(preflight()?.state_fingerprint, original.state_fingerprint);
    result?;
    let mut proof: Value = serde_json::from_slice(&fs::read(path("seed-proof.json"))?)?;
    proof["checks"]["sourceHookRestored"] = json!(true);
    proof["sourceFingerprint"] = json!(original.state_fingerprint);
    save("seed-proof.json", &proof)?;
    println!("{proof}");
    Ok(())
}

pub fn execute(
    session: elysiumd::package_candidate_service::Session<'_>,
    source: &File,
    expected: &str,
    mode: &str,
    plan: &Plan,
) -> io::Result<Value> {
    let mut observer = super::faults::child(&[
        "monitor-fault",
        mode,
        &std::process::id().to_string(),
        &plan.digest(),
        expected,
    ])?;
    let started = std::time::Instant::now();
    let result = session.run_product(source, expected);
    let elapsed = started.elapsed();
    // Retain the original bounded outcome even if the external observer fails.
    // Previously the assertion discarded the diagnosis needed to distinguish
    // a product timeout from a missed test observation.
    let mut parent_output = match &result {
        Ok(completed) => match &completed.output {
            Ok(output) => {
                json!({"parent":completed.report,"success":output.status.success(),"code":output.status.code(),"stdout":String::from_utf8_lossy(&output.stdout),"stderr":String::from_utf8_lossy(&output.stderr)})
            }
            Err(error) => {
                json!({"parent":completed.report,"captureError":error.to_string(),"stdout":String::from_utf8_lossy(&error.stdout),"stderr":String::from_utf8_lossy(&error.stderr)})
            }
        },
        Err(error) => json!({"error":error.to_string()}),
    };
    if matches!(
        mode,
        "hook-nativeTimeout" | "hook-outputLimit" | "hook-traceOutput" | "hook-sigsys"
    ) {
        parent_output["elapsedMillis"] = json!(elapsed.as_millis());
    }
    save("hook-parent-output.json", &parent_output)?;
    assert!(observer.wait()?.success(), "hook process observer failed");
    let completed = result?;
    assert!(completed.report.kernel_quiescent);
    let output = completed.output.map_err(io::Error::other)?;
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).trim(),
        "elysiumd candidate entry refused: worker failed after cleanup"
    );
    let supervisor: Value = serde_json::from_slice(&output.stdout)?;
    save("hook-supervisor.json", &supervisor)?;
    assert_eq!(supervisor["workerSuccess"], false);
    assert_eq!(supervisor["workerExitCode"], 2);
    assert_eq!(supervisor["workerStdout"], "");
    let rejection = if mode == "hook-outputLimit" {
        "bounded command failed: OutputLimit"
    } else if mode == "hook-traceOutput" {
        "synchronous exec supervision refused: "
    } else if mode == "hook-sigsys" {
        "tracee SIGSYS: "
    } else {
        "candidate native result rejected"
    };
    assert!(
        supervisor["workerStderr"]
            .as_str()
            .unwrap()
            .contains(rejection)
    );
    assert_eq!(supervisor["kernelQuiescent"], true);
    detached()?;
    let publication = path(&format!("product-execution-{}", plan.digest()));
    let config = fs::read(publication.join("config.json"))?;
    let config_hash = format!("{:x}", Sha256::digest(config));
    let diagnostic = diagnostics::read(&publication, &config_hash)?;
    assert_eq!(diagnostic.phase, diagnostics::Phase::PayloadStopped);
    assert_eq!(
        diagnostic.sigsys_termination.is_some(),
        mode == "hook-sigsys"
    );
    let memory = if mode == "hook-memoryOom" {
        let memory = super::memory_oom::capture(&completed.report.workload, plan)?;
        assert!(
            matches!(diagnostic.outcome, Some(diagnostics::Outcome::Exit {code, signal})
            if code.is_some_and(|v| v != 0) || signal == Some(libc::SIGKILL))
        );
        Some(memory)
    } else if mode == "hook-outputLimit" {
        assert_eq!(diagnostic.outcome, Some(diagnostics::Outcome::OutputLimit));
        None
    } else if matches!(mode, "hook-traceOutput" | "hook-sigsys") {
        assert_eq!(
            diagnostic.outcome,
            Some(diagnostics::Outcome::Io { errno: None })
        );
        None
    } else {
        assert_eq!(
            diagnostic.outcome,
            Some(diagnostics::Outcome::Exit {
                code: Some(if mode == "hook-nativeTimeout" { 2 } else { 0 }),
                signal: None
            })
        );
        None
    };
    let native_timeout = if mode == "hook-nativeTimeout" {
        Some(super::native_timeout::capture(
            &completed.report.workload,
            plan,
            elapsed,
            &diagnostic,
            &config_hash,
        )?)
    } else {
        None
    };
    let output_limit = if mode == "hook-outputLimit" {
        Some(super::native_limits::capture(
            &completed.report.workload,
            plan,
            elapsed,
            &diagnostic,
            &config_hash,
            super::native_limits::Kind::OuterOutputLimit,
        )?)
    } else {
        None
    };
    let trace_refusal = if mode == "hook-traceOutput" {
        let mut observed = super::native_limits::capture(
            &completed.report.workload,
            plan,
            elapsed,
            &diagnostic,
            &config_hash,
            super::native_limits::Kind::TraceRefusal,
        )?;
        let worker_stderr = supervisor["workerStderr"].as_str().unwrap();
        let context = worker_stderr
            .split_once(rejection)
            .unwrap()
            .1
            .split('"')
            .next()
            .unwrap();
        assert!(!context.is_empty() && context.len() <= 1024 && !context.contains('\n'));
        observed["refusalContext"] = json!(context);
        observed["workerStderr"] = json!(worker_stderr);
        let typed = diagnostic
            .trace_refusal
            .expect("original stored trace cause absent");
        assert!(worker_stderr.contains(&typed.to_string()));
        assert_eq!(
            observed["persistedTrace"],
            super::native_limits::trace_view(typed)
        );
        save("trace-refusal-observed.json", &observed)?;
        Some(observed)
    } else {
        None
    };
    let sigsys_termination = if mode == "hook-sigsys" {
        let mut observed = super::native_limits::capture(
            &completed.report.workload,
            plan,
            elapsed,
            &diagnostic,
            &config_hash,
            super::native_limits::Kind::Sigsys,
        )?;
        let typed = diagnostic
            .sigsys_termination
            .expect("original SIGSYS data absent");
        assert_eq!(typed.syscall(), libc::SYS_rt_sigsuspend as u64);
        let worker_stderr = supervisor["workerStderr"].as_str().unwrap();
        assert!(worker_stderr.contains(&typed.to_string()));
        observed["workerStderr"] = json!(worker_stderr);
        observed["signalSourceProvenBySignalAlone"] = json!(false);
        save("sigsys-termination-observed.json", &observed)?;
        Some(observed)
    } else {
        None
    };
    // Require this pre-fault native output in the outer persisted diagnostic,
    // including when the kernel later kills the payload PID1 collector.
    assert!(
        String::from_utf8_lossy(&diagnostic.stderr).contains("ELYSIUM_CONFIGURED_HOOK_FAILURE")
    );
    if matches!(mode, "hook-storageFull" | "hook-storageInodes") {
        assert!(String::from_utf8_lossy(&diagnostic.stderr).contains("No space left on device"));
    }
    assert!(diagnostic.stdout.len() <= diagnostics::STREAM_BYTES);
    assert!(diagnostic.stderr.len() <= diagnostics::STREAM_BYTES);
    save(
        "hook-diagnostics.json",
        &json!({"planSha256":plan.digest(),
        "configurationSha256":config_hash,"phase":diagnostic.phase,"outcome":diagnostic.outcome,
        "outerStreamsOnly":matches!(mode,"hook-memoryOom"|"hook-outputLimit"|"hook-traceOutput"|"hook-sigsys"),"stdout":String::from_utf8_lossy(&diagnostic.stdout),
        "stderr":String::from_utf8_lossy(&diagnostic.stderr),"traceRefusal":diagnostic.trace_refusal.map(super::native_limits::trace_view),"sigsysTermination":diagnostic.sigsys_termination.map(super::native_limits::sigsys_view),"canExecute":false}),
    )?;
    let observed: Value = serde_json::from_slice(&fs::read(path("hook-observed.json"))?)?;
    assert_eq!(observed["runtimeSha256"], expected);
    assert_eq!(observed["planSha256"], plan.digest());
    assert_eq!(observed["runId"], completed.report.workload.run_id);
    let payload_exit = match diagnostic.outcome {
        Some(diagnostics::Outcome::Exit { code, .. }) => code,
        _ => None,
    };
    Ok(json!({"parent":completed.report,"supervisor":supervisor,
        "observed":observed,"mode":mode,"configurationSha256":config_hash,
        "payloadExitCode":payload_exit,"payloadOutcome":diagnostic.outcome,"workerExitCode":2,"memoryOom":memory,"nativeTimeout":native_timeout,"outputLimit":output_limit,"traceRefusal":trace_refusal,"sigsysTermination":sigsys_termination,"canExecute":false,"transactionFinalized":false}))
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
        execution["observed"]["runId"].as_str().unwrap()
    );
    let mut registry = Registry::open_candidate(&p[4], &p[5])?;
    let mut namespace = Namespace::enter()?;
    let candidate = registry.with_candidate_plan(&plan.digest(), |image| {
        namespace.with_candidate_mount(image, &p[6], true, |root, mount| {
            assert_eq!(fs::read(root.join("tmp/configured-hook-marker"))?, MARKER);
            assert_eq!(fs::read(root.join("sbin/rpcd"))?, b"#!/bin/sh\nexit 47\n");
            assert_eq!(
                fs::read(root.join(HOOK.trim_start_matches('/')))?,
                fs::read(HOOK)?
            );
            for name in [
                "candidate-report.json",
                "apk-outcome.json",
                "apk-stderr.log",
            ] {
                assert!(!root.join("tmp").join(name).exists());
            }
            let mode = execution["mode"].as_str().unwrap();
            // OOM, timeout and output refusal interrupt operations. Preserve/read the
            // actual full tree without requiring a successful install assessment.
            let assessment = if interrupted(mode) {
                None
            } else {
                let state = elysiumd::package_candidate_state::CandidateState::capture(root)?;
                let before =
                    elysiumd::package_candidate_state::CandidateState::capture(Path::new("/"))?;
                Some(before.assess_install(&state, plan)?)
            };
            let name = std::ffi::CString::new(root.as_os_str().as_encoded_bytes()).unwrap();
            let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
            if unsafe { libc::statvfs(name.as_ptr(), &mut stats) } != 0 {
                return Err(io::Error::last_os_error());
            }
            assert_ne!(stats.f_flag & libc::ST_RDONLY, 0);
            if mode == "hook-storageFull" {
                assert_eq!(stats.f_bavail, 0);
            }
            if mode == "hook-storageInodes" {
                assert_eq!(stats.f_favail, 0);
            }
            let mut observed = json!({"assessment":assessment,"mount":mount,"readonly":true,
                "availableBlocks":stats.f_bavail,"availableInodes":stats.f_favail,
                "markerVerified":true,"serviceBinaryDamaged":true,"sourceHookBound":true,
                "candidateReportsAbsent":true,"canExecute":false});
            if interrupted(mode) {
                observed["tree"] = json!(
                    package_candidate_tree::observe(root, plan.digest())
                        .map_err(io::Error::other)?
                );
                observed["sourceHookSha256"] =
                    json!(format!("{:x}", Sha256::digest(fs::read(HOOK)?)));
            }
            Ok(observed)
        })
    })?;
    drop(registry);
    detached()?;
    assert!(fs::read_dir(&p[3])?.next().is_none());
    assert!(fs::read_dir(&p[6])?.next().is_none());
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
    assert!(!Path::new("/tmp/configured-hook-marker").exists());
    let mut proof = json!({"status":"PASS","scope":"configuredOwnedHookFailureOnly",
        "mode":execution["mode"],"planSha256":plan.digest(),"nativeSha256":native_before,
        "bootId":fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim(),
        "prepared":prepared,"execution":execution,"candidate":candidate,"record":record,
        "checks":{"baselineBoundHook":true,"actualProductPid1":true,"originalSealedEntries":true,
            "originalLocksHeld":true,"zeroExitRejected":true,"workerFailurePreserved":true,
            "boundedDiagnosticsOutsideCandidate":true,"candidateReportsAbsent":true,
            "ownedKernelQuiescence":true,"openDoesNotReconcile":true,"earlyRecoveryRefused":true,
            "sameKernelOwnedReconciliation":true,"recoveryRequiredRetained":true,
            "failedCandidateReadonly":true,"bothCoveredRootsRestored":true,"loopsDetached":true,
            "nativeLockReleasedAfterCleanup":true,"packageStateUnchanged":true},
        "canExecute":false,"transactionFinalized":false});
    if interrupted(execution["mode"].as_str().unwrap()) {
        proof["checks"]
            .as_object_mut()
            .unwrap()
            .remove("zeroExitRejected");
        let check = if matches!(
            execution["mode"].as_str(),
            Some("hook-outputLimit" | "hook-traceOutput" | "hook-sigsys")
        ) {
            "boundedCaptureRejected"
        } else {
            "nonzeroPayloadRejected"
        };
        proof["checks"][check] = json!(true);
    }
    if execution["mode"] == "hook-memoryOom" {
        proof["checks"]["kernelMemoryOomObserved"] = json!(true);
    }
    if execution["mode"] == "hook-nativeTimeout" {
        proof["checks"]["nativeDeadlineObserved"] = json!(true);
    }
    if execution["mode"] == "hook-outputLimit" {
        proof["checks"]["outerOutputLimitObserved"] = json!(true);
    }
    if execution["mode"] == "hook-traceOutput" {
        proof["checks"]["traceRefusalObserved"] = json!(true);
    }
    if execution["mode"] == "hook-sigsys" {
        proof["checks"]["sigsysTerminationObserved"] = json!(true);
    }
    save("seed-proof.json", &proof)
}
