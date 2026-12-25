//! Fixed single-thread product entries, reached only through original admission.
//! No environment configuration, caller-selected command or transaction finalization.
use crate::{
    package_candidate_apk,
    package_candidate_execution::{Install, Removal, Upgrade},
    package_candidate_materials::Materials,
    package_candidate_worker::{Paths, Worker},
    package_guardian_client::Guardian,
    package_preflight::Action,
    package_transaction::Plan,
    package_workload_handoff::Context,
};
use serde_json::{Value, json};
use std::{io, path::Path, process::Command, time::Duration};

pub const SUPERVISOR: &str = "--package-candidate-supervisor";
pub const WORKER: &str = "--package-candidate-worker";
const LIMIT: usize = 65536;
const EXECUTABLE: &str = "/proc/self/exe";

fn receive(arguments: &[String], worker: bool) -> io::Result<Context> {
    if arguments.len() != 13 {
        return Err(io::Error::other(
            "internal candidate entry protocol required",
        ));
    }
    let context = if worker {
        Context::receive_resources_inherited(&arguments[0], &arguments[1..])?
    } else {
        Context::observer_resources_inherited(&arguments[0], &arguments[1..])?
    };
    context.verify_product_executable()?;
    validate_plan(context.plan())?;
    Ok(context)
}
pub(crate) fn validate_plan(plan: &Plan) -> io::Result<()> {
    match plan.action {
        Action::Install => package_candidate_apk::validate_install(plan),
        Action::Remove => package_candidate_apk::validate_removal(plan),
        Action::Upgrade => package_candidate_apk::validate_upgrade(plan),
    }
}

/// Original observer only. Keep the independent watcher through stop and retirement.
/// Worker stdout remains diagnostics; it never grants permission or finalizes history.
pub fn supervise(arguments: &[String]) -> io::Result<Value> {
    let context = receive(arguments, false)?;
    let guardian = Guardian::start(&context, Path::new(EXECUTABLE), None)?;
    let mut command = Command::new(EXECUTABLE);
    command.env_clear().args([WORKER, &context.plan().digest()]);
    let stopped = guardian.run_worker(command, LIMIT, Duration::from_secs(120))?;
    context.observe_stopped()?;
    let output = stopped.output.map_err(io::Error::other)?;
    let report = json!({
        "scope":"fixedCandidateSupervisorOnly", "planSha256":context.plan().digest(),
        "workerSuccess":output.status.success(), "workerExitCode":output.status.code(),
        "workerStdout":String::from_utf8(output.stdout).map_err(io::Error::other)?,
        "workerStderr":String::from_utf8(output.stderr).map_err(io::Error::other)?,
        "guardian":stopped.guardian, "kernelQuiescent":true,
        "outputLimitBytes":LIMIT, "timeoutMillis":120000,
        "transactionFinalized":false, "canExecute":false
    });
    // The outer parent retains its existing 64KiB protocol bound even if JSON
    // escaping expands diagnostic bytes. Never print a partially accepted report.
    bounded_report(&report)?;
    Ok(report)
}

/// Original worker only. Selection is consumed once; the fixed fresh publication
/// is outside every selected workspace. Existing publications are never adopted.
pub fn work(arguments: &[String]) -> io::Result<Value> {
    let mut context = receive(arguments, true)?;
    let resources = context.take_resources()?;
    let selection = resources.report();
    let selected = resources.selected_paths();
    let root = &selected[5];
    let publication = selected[4]
        .parent()
        .ok_or_else(|| io::Error::other("candidate publication parent required"))?
        .join(format!("product-execution-{}", context.plan().digest()));
    if selected
        .iter()
        .any(|path| publication.starts_with(path) || path.starts_with(&publication))
    {
        return Err(io::Error::other("candidate publication overlaps resources"));
    }
    let paths = Paths {
        recovery_catalog: &selected[0],
        recovery_images: &selected[1],
        recovery_root: &selected[2],
        candidate_catalog: &selected[3],
        candidate_images: &selected[4],
        candidate_root: root,
    };
    let completed = Worker::enter(&context, paths)?.run(|image, _| {
        let (inputs, runtime, materials) =
            Materials::capture_resources(&context, root, resources)?.into_parts(&context, root)?;
        let (execution, diagnostics) = match context.plan().action {
            Action::Install => {
                let executor =
                    Install::publish(&context, image, root, inputs, runtime, &publication)?;
                let report = executor.execute()?;
                (json!(report), executor.diagnostics()?)
            }
            Action::Remove => {
                let executor =
                    Removal::publish(&context, image, root, inputs, runtime, &publication)?;
                let report = executor.execute()?;
                (json!(report), executor.diagnostics()?)
            }
            Action::Upgrade => {
                let executor =
                    Upgrade::publish(&context, image, root, inputs, runtime, &publication)?;
                let report = executor.execute()?;
                (json!(report), executor.diagnostics()?)
            }
        };
        Ok(
            json!({"execution":execution,"materials":materials,"diagnostics":{
                "phase":diagnostics.phase,"outcome":diagnostics.outcome,
                "stdoutBytes":diagnostics.stdout.len(),"stderrBytes":diagnostics.stderr.len(),
                "supervision":diagnostics.supervision
            }}),
        )
    })?;
    let report = json!({
        "scope":"fixedCandidateWorkerOnly", "planSha256":context.plan().digest(),
        "serviceResources":selection, "result":completed.value,
        "candidateMount":completed.candidate_mount, "recoveryMount":completed.recovery_mount,
        "candidateBaseline":completed.baseline, "publication":publication,
        "payloadStopped":true, "candidateUnmounted":true,
        "transactionFinalized":false, "canExecute":false
    });
    bounded_report(&report)?;
    Ok(report)
}

pub fn bounded_report(report: &Value) -> io::Result<String> {
    let bytes = crate::package_bounded_json::encode::<{ LIMIT - 1 }>(report).map_err(|error| {
        error.into_io(
            io::ErrorKind::Other,
            "candidate entry report exceeds parent bound",
        )
    })?;
    String::from_utf8(bytes).map_err(io::Error::other)
}

#[cfg(test)]
#[path = "package_candidate_entry_bytes_tests.rs"]
mod byte_limit_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn escaped_diagnostics_cannot_overrun_original_parent_protocol() {
        assert!(bounded_report(&json!({"stdout":"a".repeat(LIMIT - 32)})).is_ok());
        // Raw capture fits, but JSON escaping does not. Refuse rather than emit
        // partial output or silently increase the original parent limit.
        assert!(bounded_report(&json!({"stdout":"\0".repeat(LIMIT / 2)})).is_err());
        assert!(bounded_report(&json!({"stdout":"a".repeat(LIMIT)})).is_err());
    }
}
