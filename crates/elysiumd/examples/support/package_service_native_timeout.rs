// Original native deadline evidence through the shared stopped-payload verifier.
use super::*;
use elysiumd::{
    package_candidate_diagnostics as diagnostics, package_transaction::WorkloadBinding,
};
use std::time::Duration;

pub fn capture(
    binding: &WorkloadBinding,
    plan: &Plan,
    elapsed: Duration,
    diagnostic: &diagnostics::Report,
    configuration: &str,
) -> io::Result<Value> {
    super::native_limits::capture(
        binding,
        plan,
        elapsed,
        diagnostic,
        configuration,
        super::native_limits::Kind::Timeout,
    )
}
