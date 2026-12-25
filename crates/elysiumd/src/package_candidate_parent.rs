//! Fresh preparation to bounded trusted-supervisor capture and original stop.
//! No workspace provisioning, package trust, activation or HTTP authorization.
use crate::{
    package_command::{self, CaptureError},
    package_coordinator::Preparation,
    package_transaction::{Plan, WorkloadBinding},
    package_workload::Candidate,
    package_workload_handoff::Handoff,
};
use serde::Serialize;
use std::{
    io,
    path::Path,
    process::{Command, Output},
    time::Duration,
};

const OUTPUT_LIMIT: usize = 65536;
const TIMEOUT: Duration = Duration::from_secs(130);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub admitted_record_sha256: String,
    pub workload: WorkloadBinding,
    pub output_limit_bytes: usize,
    pub timeout_millis: u64,
    pub kernel_quiescent: bool,
    pub transaction_finalized: bool,
    pub can_execute: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub launch: Option<crate::package_candidate_resources::LaunchReport>,
}
/// Raw bounded diagnostics are accepted only after the original workload stops
/// and Preparation revalidates native state, all histories and both baselines.
/// A nonzero exit or capture error is not converted to transaction success.
pub struct Completed {
    pub output: Result<Output, CaptureError>,
    pub report: Report,
}
fn validate_command(command: &Command) -> io::Result<()> {
    if !Path::new(command.get_program()).is_absolute() {
        return Err(io::Error::other("absolute trusted supervisor required"));
    }
    Ok(())
}
/// Consumes the original live preparation. The service selects a trusted
/// supervisor implementing the sealed observer protocol and independent guardian;
/// its program, arguments and environment must never come from package or HTTP data.
/// Command-owned handoff descriptors are destroyed before admission closes.
pub fn run(
    preparation: Preparation<'_>,
    backup: &Path,
    services: &Path,
    command: Command,
) -> io::Result<Completed> {
    validate_command(&command)?;
    preparation.with_owned_candidate(backup, services, |plan, scope| {
        run_admitted(plan, scope, command, None, None)
    })
}
/// Consumes service-prepared resources; binds them to the original Applying record.
pub fn run_with_resources(
    preparation: Preparation<'_>,
    backup: &Path,
    services: &Path,
    command: Command,
    resources: crate::package_candidate_resources::Prepared,
) -> io::Result<Completed> {
    validate_command(&command)?;
    preparation.with_owned_candidate(backup, services, |plan, scope| {
        run_admitted(plan, scope, command, Some(resources), None)
    })
}
/// Fixed service launch: no caller command, environment or baseline path selection.
/// Existing role registries, images, mounted recovery and bound baselines are still
/// prerequisites; allocation/tree construction/activation are not performed here.
pub fn run_product(
    mut preparation: Preparation<'_>,
    resources: crate::package_candidate_resources::Prepared,
) -> io::Result<Completed> {
    run_product_retained(&mut preparation, resources)
}
pub(crate) fn run_product_retained(
    preparation: &mut Preparation<'_>,
    resources: crate::package_candidate_resources::Prepared,
) -> io::Result<Completed> {
    let plan = preparation.validated_plan()?;
    let (command, launch) = resources.launch(&plan)?;
    let backup = resources.recovery_root().join("backup");
    let services = resources.recovery_root().join("service-baseline");
    preparation.with_owned_candidate_retained(&backup, &services, |plan, scope| {
        run_admitted(plan, scope, command, Some(resources), Some(launch))
    })
}
fn run_admitted(
    plan: &Plan,
    scope: &mut Candidate<'_>,
    mut command: Command,
    resources: Option<crate::package_candidate_resources::Prepared>,
    launch: Option<crate::package_candidate_resources::LaunchReport>,
) -> io::Result<Completed> {
    let record = scope.admitted_record()?;
    // The command is consumed on every path, including handoff/spawn refusal.
    let result: io::Result<_> = (|| {
        let handoff = match resources {
            Some(resources) => {
                Handoff::observer_with_resources(plan, scope, &mut command, resources)?
            }
            None => Handoff::observer(plan, scope, &mut command)?,
        };
        drop(handoff); // The command owns independent duplicates until destruction.
        Ok(package_command::capture(
            &mut command,
            OUTPUT_LIMIT,
            TIMEOUT,
            false,
        ))
    })();
    drop(command);
    scope.quiesce()?.verify(&record)?;
    let output = result?;
    Ok(Completed {
        output,
        report: Report {
            scope: "preparedParentSupervisionOnly",
            plan_sha256: plan.digest(),
            admitted_record_sha256: record.digest(),
            workload: record
                .workload
                .ok_or_else(|| io::Error::other("parent workload missing"))?,
            output_limit_bytes: OUTPUT_LIMIT,
            timeout_millis: TIMEOUT.as_millis() as u64,
            kernel_quiescent: true,
            transaction_finalized: false,
            can_execute: false,
            launch,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn supervisor_admission_rejects_relative_programs() {
        for program in ["elysiumd", "./elysiumd", "../elysiumd", ""] {
            assert!(validate_command(&Command::new(program)).is_err());
        }
        assert!(validate_command(&Command::new("/service/elysiumd")).is_ok());
    }
}
