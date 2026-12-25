// Original native deadline / outer capture limit; no signals or limit edits.
use super::*;
use elysiumd::{
    package_candidate_diagnostics as diagnostics, package_transaction::WorkloadBinding,
};
use std::time::Duration;

#[derive(Clone, Copy)]
pub enum Kind {
    Timeout,
    OuterOutputLimit,
    TraceRefusal,
    Sigsys,
}
pub fn trace_view(value: elysiumd::package_command::TraceRefusal) -> Value {
    json!({"reason":value.kind().label(),"code":value.kind() as u32,
        "pid":value.pid(),"stop":value.raw_status() as u32,
        "events":value.events(),"tasks":value.tasks()})
}
pub fn sigsys_view(value: elysiumd::package_command::SigsysTermination) -> Value {
    json!({"pid":value.pid(),"terminalStatus":value.terminal_status(),"syscall":value.syscall(),
        "events":value.events(),"tasks":value.tasks(),"signal":libc::SIGSYS})
}

pub fn capture(
    binding: &WorkloadBinding,
    plan: &Plan,
    elapsed: Duration,
    diagnostic: &diagnostics::Report,
    configuration: &str,
    kind: Kind,
) -> io::Result<Value> {
    guard()?;
    binding.validate(plan).map_err(io::Error::other)?;
    assert_eq!(
        binding.boot_id,
        fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim()
    );
    let root = std::path::PathBuf::from(format!(
        "/sys/fs/cgroup/elysium-packages/run-{}",
        binding.run_id
    ));
    let meta = fs::symlink_metadata(&root)?;
    assert!(meta.is_dir());
    assert_eq!(
        (meta.dev(), meta.ino()),
        (binding.cgroup_device, binding.cgroup_inode)
    );
    let payload = root.join("payload");
    let run_maximum = fs::read_to_string(root.join("memory.max"))?;
    let maximum = fs::read_to_string(payload.join("memory.max"))?;
    let swap = fs::read_to_string(payload.join("memory.swap.max"))?;
    let group = fs::read_to_string(payload.join("memory.oom.group"))?;
    let raw = fs::read_to_string(payload.join("memory.events"))?;
    let events = super::memory_oom::counters(&raw)?;
    let run_raw = fs::read_to_string(root.join("memory.events"))?;
    let run_events = super::memory_oom::counters(&run_raw)?;
    let cgroup_raw = fs::read_to_string(payload.join("cgroup.events"))?;
    let cgroup_events = super::memory_oom::counters(&cgroup_raw)?;
    let stderr = String::from_utf8_lossy(&diagnostic.stderr);
    let (scope, name, reason) = match kind {
        Kind::Timeout => (
            "originalStoppedPayloadNativeDeadlineOnly",
            "native-timeout-observed.json",
            "candidate APK capture refused: Timeout",
        ),
        Kind::OuterOutputLimit => (
            "originalStoppedPayloadOuterOutputLimitOnly",
            "output-limit-observed.json",
            "outputLimit",
        ),
        Kind::TraceRefusal => (
            "originalStoppedPayloadTraceRefusalOnly",
            "trace-refusal-observed.json",
            "io",
        ),
        Kind::Sigsys => (
            "originalStoppedPayloadSigsysTerminationOnly",
            "sigsys-termination-observed.json",
            "io",
        ),
    };
    let timed = matches!(kind, Kind::Timeout);
    assert_eq!(
        diagnostic.trace_refusal.is_some(),
        matches!(kind, Kind::TraceRefusal)
    );
    assert_eq!(
        diagnostic.sigsys_termination.is_some(),
        matches!(kind, Kind::Sigsys)
    );
    let mut observed = json!({"status":"OBSERVED","scope":scope,
        "planSha256":plan.digest(),"workload":binding,"rootDevice":meta.dev(),"rootInode":meta.ino(),
        "configurationSha256":configuration,"elapsedMillis":elapsed.as_millis(),
        "nativeDeadlineSeconds":30,"outerDeadlineSeconds":90,"streamBytes":diagnostics::STREAM_BYTES,"nativeCaptureFailure":if timed {Some(reason)} else {None},"outerCaptureFailure":if timed {None} else {Some(reason)},"payloadOutcome":diagnostic.outcome,
        "memoryMax":maximum.trim(),"runMemoryMax":run_maximum.trim(),"swapMax":swap.trim(),"oomGroup":group.trim(),
        "memoryEventsRaw":raw,"memoryEvents":events,"runMemoryEventsRaw":run_raw,"runMemoryEvents":run_events,
        "cgroupEventsRaw":cgroup_raw,"cgroupEvents":cgroup_events,
        "stdoutBytes":diagnostic.stdout.len(),"stderrBytes":diagnostic.stderr.len(),
        "stdoutSha256":format!("{:x}",Sha256::digest(&diagnostic.stdout)),"stderrSha256":format!("{:x}",Sha256::digest(&diagnostic.stderr)),
        "nativeTimeoutDiagnostic":stderr.contains("candidate APK capture refused: Timeout"),
        "nativeOutputLimitDiagnostic":stderr.contains("candidate APK capture refused: OutputLimit"),
        "markerOccurrences":stderr.matches("ELYSIUM_CONFIGURED_HOOK_FAILURE").count(),
        "persistedTrace":diagnostic.trace_refusal.map(trace_view),
        "persistedSigsys":diagnostic.sigsys_termination.map(sigsys_view),
        "limitsModified":false,"testSignalInjected":false,"canExecute":false});
    save(name, &observed)?;
    if timed {
        assert!(elapsed >= Duration::from_secs(30));
    } else if matches!(kind, Kind::OuterOutputLimit) {
        assert_eq!(diagnostic.stdout.len(), diagnostics::STREAM_BYTES);
    }
    assert_eq!(diagnostic.phase, diagnostics::Phase::PayloadStopped);
    if timed {
        assert_eq!(
            diagnostic.outcome,
            Some(diagnostics::Outcome::Exit {
                code: Some(2),
                signal: None
            })
        );
        assert!(stderr.contains(reason));
    } else if matches!(kind, Kind::OuterOutputLimit) {
        assert_eq!(diagnostic.outcome, Some(diagnostics::Outcome::OutputLimit));
    } else {
        assert_eq!(
            diagnostic.outcome,
            Some(diagnostics::Outcome::Io { errno: None })
        );
    }
    assert!(diagnostic.stdout.len() <= diagnostics::STREAM_BYTES);
    assert!(diagnostic.stderr.len() <= diagnostics::STREAM_BYTES);
    assert_eq!(observed["nativeTimeoutDiagnostic"], timed);
    assert_eq!(observed["nativeOutputLimitDiagnostic"], false);
    assert_eq!(observed["markerOccurrences"], 1);
    assert_eq!(run_maximum.trim(), "536870912");
    assert_eq!(maximum.trim(), "268435456");
    assert_eq!(swap.trim(), "0");
    assert_eq!(group.trim(), "1");
    for values in [&events, &run_events] {
        assert_eq!(values.get("oom"), Some(&0));
        assert_eq!(values.get("oom_kill"), Some(&0));
    }
    assert_eq!(cgroup_events.get("populated"), Some(&0));
    observed["status"] = json!("PASS");
    save(name, &observed)?;
    Ok(observed)
}

pub fn verify_persisted(seed: &Value) -> io::Result<Value> {
    // Read original data only. Never address the stored PID in the new boot.
    guard()?;
    assert_eq!(seed["mode"], "hook-traceOutput");
    let plan = seed["planSha256"].as_str().unwrap();
    let configuration = seed["execution"]["configurationSha256"].as_str().unwrap();
    let report = diagnostics::read(&path(&format!("product-execution-{plan}")), configuration)?;
    assert_eq!(report.phase, diagnostics::Phase::PayloadStopped);
    assert_eq!(
        report.outcome,
        Some(diagnostics::Outcome::Io { errno: None })
    );
    let trace = trace_view(
        report
            .trace_refusal
            .expect("stored original trace cause absent"),
    );
    assert_eq!(trace, seed["execution"]["traceRefusal"]["persistedTrace"]);
    assert_eq!(
        format!("{:x}", Sha256::digest(&report.stdout)),
        seed["execution"]["traceRefusal"]["stdoutSha256"]
    );
    assert_eq!(
        format!("{:x}", Sha256::digest(&report.stderr)),
        seed["execution"]["traceRefusal"]["stderrSha256"]
    );
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    assert_ne!(seed["bootId"].as_str().unwrap(), boot.trim());
    let observed = json!({"status":"PASS","scope":"originalTraceRefusalPersistedOnly",
        "planSha256":plan,"configurationSha256":configuration,"originalBootId":seed["bootId"],
        "currentBootId":boot.trim(),"workload":seed["record"]["workload"],
        "phase":report.phase,"outcome":report.outcome,"trace":trace,
        "stdoutSha256":format!("{:x}",Sha256::digest(&report.stdout)),
        "stderrSha256":format!("{:x}",Sha256::digest(&report.stderr)),"canExecute":false});
    save("trace-refusal-reopen.json", &observed)?;
    Ok(observed)
}

pub fn verify_sigsys_persisted(seed: &Value) -> io::Result<Value> {
    // Data-only read. Never address the original PID or syscall in this boot.
    guard()?;
    assert_eq!(seed["mode"], "hook-sigsys");
    let plan = seed["planSha256"].as_str().unwrap();
    let configuration = seed["execution"]["configurationSha256"].as_str().unwrap();
    let report = diagnostics::read(&path(&format!("product-execution-{plan}")), configuration)?;
    assert_eq!(report.phase, diagnostics::Phase::PayloadStopped);
    assert_eq!(
        report.outcome,
        Some(diagnostics::Outcome::Io { errno: None })
    );
    assert_eq!(report.trace_refusal, None);
    let terminal = sigsys_view(
        report
            .sigsys_termination
            .expect("original SIGSYS data absent"),
    );
    let original = &seed["execution"]["sigsysTermination"];
    assert_eq!(terminal, original["persistedSigsys"]);
    for (bytes, key) in [
        (&report.stdout, "stdoutSha256"),
        (&report.stderr, "stderrSha256"),
    ] {
        assert_eq!(format!("{:x}", Sha256::digest(bytes)), original[key]);
    }
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    assert_ne!(seed["bootId"].as_str().unwrap(), boot.trim());
    let observed = json!({"status":"PASS","scope":"originalSigsysTerminationPersistedOnly",
        "planSha256":plan,"configurationSha256":configuration,"originalBootId":seed["bootId"],
        "currentBootId":boot.trim(),"workload":seed["record"]["workload"],"phase":report.phase,
        "outcome":report.outcome,"sigsys":terminal,"stdoutSha256":original["stdoutSha256"],
        "stderrSha256":original["stderrSha256"],"canExecute":false});
    save("sigsys-termination-reopen.json", &observed)?;
    Ok(observed)
}
