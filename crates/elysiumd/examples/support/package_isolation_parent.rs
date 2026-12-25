//! Actual preparation/parent failure paths inside disposable QEMU only.
use elysiumd::{
    package_backup::Backup,
    package_candidate_parent,
    package_command::Failure,
    package_coordinator::Coordinator,
    package_service_state::store::Stored,
    package_transaction::{Plan, State},
    package_workload::Quiescent,
};
use std::{
    fs, io,
    path::Path,
    process::{Command, Stdio},
};

fn check(ok: bool, reason: &str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(reason))
    }
}
pub fn verify(
    area: &Path,
    plan: &Plan,
    coordinator: &mut Coordinator,
    baseline: (Backup, Stored),
    mode: &str,
) -> io::Result<()> {
    check(
        std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() == Ok("disposable-qemu"),
        "disposable parent checks required",
    )?;
    let (backup, services) = baseline;
    let mut preparation = coordinator.prepare(plan.clone())?;
    preparation.bind_recovery(&backup, &services)?;
    drop(backup);
    drop(services);
    let command = match mode {
        "parentRelative" => Command::new("relative-supervisor"),
        "parentSpawn" => Command::new("/nonexistent-elysium-parent-supervisor"),
        "parentNonzero" | "parentLimit" => {
            let mut command = Command::new(std::env::current_exe()?);
            command
                .env_clear()
                .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
                .args(["--parent-supervisor-probe", &plan.digest(), mode]);
            command
        }
        _ => return Err(io::Error::other("invalid parent fixture mode")),
    };
    let result = package_candidate_parent::run(
        preparation,
        &area.join("backup"),
        &area.join("services"),
        command,
    );
    if mode == "parentRelative" {
        check(
            result
                .err()
                .is_some_and(|e| e.to_string() == "absolute trusted supervisor required"),
            "relative supervisor accepted",
        )?;
        let record = coordinator
            .current()
            .ok_or_else(|| io::Error::other("parent prepared record absent"))?;
        check(
            record.state == State::Prepared && record.workload.is_none(),
            "relative supervisor admitted durable work",
        )?;
        coordinator.reconcile()?;
        return Ok(());
    }
    let completed = result?;
    check(
        completed.report.scope == "preparedParentSupervisionOnly"
            && completed.report.kernel_quiescent
            && !completed.report.can_execute
            && !completed.report.transaction_finalized
            && completed.report.output_limit_bytes == 65536
            && completed.report.timeout_millis == 130000,
        "parent observation exceeded completion scope",
    )?;
    match mode {
        "parentNonzero" => {
            let output = completed.output.map_err(io::Error::other)?;
            check(
                output.status.code() == Some(7)
                    && output.stderr == b"deliberate-parent-failure\n"
                    && String::from_utf8_lossy(&output.stdout).contains("parent-descendant:"),
                "parent nonzero diagnostics lost",
            )?;
        }
        "parentLimit" => {
            let error = completed
                .output
                .err()
                .ok_or_else(|| io::Error::other("parent flood accepted"))?;
            check(
                matches!(error.failure, Failure::OutputLimit) && error.stdout.len() == 65536,
                "parent flood diagnostics not bounded",
            )?;
        }
        "parentSpawn" => {
            let error = completed
                .output
                .err()
                .ok_or_else(|| io::Error::other("missing supervisor started"))?;
            check(
                matches!(error.failure, Failure::Io(ref e) if e.kind() == io::ErrorKind::NotFound)
                    && error.stdout.is_empty()
                    && error.stderr.is_empty(),
                "parent spawn error lost",
            )?;
        }
        _ => unreachable!(),
    }
    let record = coordinator
        .current()
        .ok_or_else(|| io::Error::other("parent applying record absent"))?
        .clone();
    check(
        record.state == State::Applying
            && record.plan.digest() == completed.report.plan_sha256
            && record.digest() == completed.report.admitted_record_sha256
            && record.workload.as_ref() == Some(&completed.report.workload),
        "parent durable identity changed",
    )?;
    Quiescent::observe(&record)?.verify(&record)?;
    let group = format!(
        "/sys/fs/cgroup/elysium-packages/run-{}",
        completed.report.workload.run_id
    );
    for suffix in ["", "/worker", "/payload"] {
        check(
            fs::read_to_string(format!("{group}{suffix}/cgroup.procs"))?
                .trim()
                .is_empty(),
            "parent left descendants before return",
        )?;
    }
    coordinator.reconcile_kernel_workloads()?;
    for suffix in ["/worker", "/payload", ""] {
        fs::remove_dir(format!("{group}{suffix}"))?;
    }
    Ok(())
}

/// Trusted disposable observer. Deliberately leave worker descendants for the
/// product parent to stop, including when this observer is killed by output limits.
pub fn supervisor(plan: &str, mode: &str, raw: &[String]) -> Result<serde_json::Value, String> {
    let context = super::owned_handoff::Context::observer(plan, raw).map_err(|e| e.to_string())?;
    let script = match mode {
        "parentNonzero" => {
            "setsid /bin/sleep 300 >/dev/null 2>&1 & echo parent-descendant:$!; echo deliberate-parent-failure >&2; exit 7"
        }
        "parentLimit" => {
            "setsid /bin/sleep 300 >/dev/null 2>&1 & while :; do printf 0123456789abcdef; done"
        }
        _ => return Err("unsupported parent supervisor fixture".into()),
    };
    let mut command = Command::new("/bin/sh");
    command
        .env_clear()
        .args(["-c", script])
        .stdin(Stdio::null());
    context
        .forward(&mut command, true)
        .map_err(|e| e.to_string())?;
    let status = command.status().map_err(|e| e.to_string())?;
    std::process::exit(status.code().unwrap_or(1))
}
