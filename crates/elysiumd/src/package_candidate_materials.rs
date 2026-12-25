//! Fixed signed-install / frozen-removal materials assembled in the original worker.
//! This is not repository authentication, admission or transaction completion.
use crate::{
    package_artifacts, package_candidate_apk,
    package_candidate_inputs::{Inputs, Spec},
    package_candidate_runtime::Runtime,
    package_preflight::Action,
    package_transaction::Plan,
    package_workload_handoff::Context,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
};

use crate::package_artifacts::{CANDIDATE_KEY as KEY, CANDIDATE_KEY_SHA256 as KEY_SHA256};
fn validate_plan(plan: &Plan) -> io::Result<()> {
    match plan.action {
        Action::Install => package_candidate_apk::validate_install(plan),
        Action::Remove => package_candidate_apk::validate_removal(plan),
        Action::Upgrade => package_candidate_apk::validate_upgrade(plan)
            .map_err(|_| io::Error::other("candidate materials action not supported")),
    }
}
fn specs(root: &Path, plan: &Plan) -> io::Result<Vec<Spec>> {
    validate_plan(plan)?;
    if plan.action == Action::Remove {
        return Ok(Vec::new());
    }
    let mut specs = package_artifacts::candidate_input_specs(plan).map_err(io::Error::other)?;
    // The bounded observed length is not trust: both this read and the final
    // sealed snapshot must match the fixed authenticated key digest.
    let key =
        crate::package_preflight::read_regular(&root.join(KEY.trim_start_matches('/')), 16384)
            .map_err(io::Error::other)?;
    if format!("{:x}", Sha256::digest(&key)) != KEY_SHA256 {
        return Err(io::Error::other("candidate materials key differs"));
    }
    specs.push(Spec {
        destination: KEY.into(),
        bytes: key.len() as u64,
        sha256: KEY_SHA256.into(),
    });
    Ok(specs)
}
/// Fixed expectations only, never caller-supplied Spec/destination/hash lists.
/// Frozen removal reads only the original plan and does not open repository files.
pub fn capture_inputs(root: &Path, plan: &Plan) -> io::Result<Inputs> {
    if !root.is_absolute() || root == Path::new("/") {
        return Err(io::Error::other(
            "private candidate materials root required",
        ));
    }
    Inputs::capture(root, plan, specs(root, plan)?)
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub action: Action,
    pub input_files: usize,
    pub runtime_sha256: String,
    pub runtime_bytes: u64,
    pub native: crate::package_candidate_native::Report,
    pub script_policy: crate::package_candidate_script_policy::Report,
    pub transaction_finalized: bool,
    pub can_execute: bool,
}
/// Sealed handles are held together until consumed once in the original worker.
pub struct Materials {
    inputs: Inputs,
    runtime: Runtime,
    root: PathBuf,
    report: Report,
}
impl Materials {
    /// The service supplies a trusted runtime descriptor and authenticated digest;
    /// neither may be discovered from candidate files or HTTP request fields.
    pub fn capture(
        context: &Context,
        root: &Path,
        source: &File,
        expected: &str,
    ) -> io::Result<Self> {
        context.verify_worker()?;
        validate_plan(context.plan())?;
        context.admit_memory()?;
        let runtime = Runtime::capture(source, expected, &context.plan().digest())?;
        Self::capture_runtime(context, root, runtime, expected)
    }
    /// Consume the original service-bound selection once; never reopen its ELF path.
    pub fn capture_resources(
        context: &Context,
        root: &Path,
        resources: crate::package_candidate_resources::Request,
    ) -> io::Result<Self> {
        context.verify_worker()?;
        validate_plan(context.plan())?;
        context.admit_memory()?;
        let (runtime, expected) = resources.into_runtime(context, root)?;
        Self::capture_runtime(context, root, runtime, &expected)
    }
    fn capture_runtime(
        context: &Context,
        root: &Path,
        runtime: Runtime,
        expected: &str,
    ) -> io::Result<Self> {
        let runtime_bytes = runtime.byte_len();
        context.admit_memory()?;
        // Fixed expectations and sealed byte hashes make Inputs independent of
        // a candidate's untrusted contents. The mandatory fresh Native capture
        // below brackets all original native/script reads with the bound full
        // baseline. Do not scan that same tree again around this bracket.
        let expected_inputs = specs(root, context.plan())?;
        let input_files = expected_inputs.len() + 1; // Includes original plan.
        let inputs = Inputs::capture(root, context.plan(), expected_inputs)?;
        let runtime = runtime.with_fresh_native(context, root, &inputs)?;
        let script_policy = runtime
            .script_report()
            .ok_or_else(|| io::Error::other("original worker script policy missing"))?
            .clone();
        let native = runtime
            .native_report()
            .ok_or_else(|| io::Error::other("native APK closure missing"))?
            .clone();
        context.verify_worker()?;
        Ok(Self {
            inputs,
            runtime,
            root: root.to_owned(),
            report: Report {
                scope: "sealedCandidateMaterialsOnly",
                plan_sha256: context.plan().digest(),
                action: context.plan().action,
                input_files,
                runtime_sha256: expected.into(),
                runtime_bytes,
                native,
                script_policy,
                transaction_finalized: false,
                can_execute: false,
            },
        })
    }
    /// Observation only; no authority or substitute for validate/consumption.
    pub fn report(&self) -> &Report {
        &self.report
    }
    pub fn validate(&self, context: &Context, root: &Path) -> io::Result<()> {
        context.verify_worker()?;
        if root != self.root || context.plan().digest() != self.report.plan_sha256 {
            return Err(io::Error::other("candidate materials identity differs"));
        }
        context.verify_candidate_baseline(root)?;
        self.inputs.validate(root, &self.report.plan_sha256)?;
        self.runtime.validate(&self.report.plan_sha256)?;
        Ok(())
    }
    /// Consume once, revalidating the original baseline and both sealed handles.
    pub fn into_parts(
        self,
        context: &Context,
        root: &Path,
    ) -> io::Result<(Inputs, Runtime, Report)> {
        self.validate(context, root)?;
        Ok((self.inputs, self.runtime, self.report))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn install() -> Plan {
        serde_json::from_value(serde_json::json!({"action":"install","package":"mwan3","beforeFingerprint":"a".repeat(64),"changes":[{"action":"install","package":"mwan3","fromVersion":null,"toVersion":"2.12.0-r3"}]})).unwrap()
    }
    #[test]
    fn unsupported_or_unfrozen_plans_refuse_before_source_access() {
        let mut plan = install();
        plan.action = Action::Upgrade;
        assert!(
            capture_inputs(Path::new("/nonexistent-materials"), &plan)
                .err()
                .is_some_and(|e| e.to_string() == "candidate materials action not supported")
        );
        let mut plan = install();
        plan.changes[0].to_version = Some("unfrozen".into());
        assert!(
            capture_inputs(Path::new("/nonexistent-materials"), &plan)
                .err()
                .is_some_and(|e| e.to_string() == "artifactNotFrozen")
        );
    }
    #[test]
    fn frozen_removal_captures_only_original_plan_and_rejects_plan_change() {
        let root = std::env::temp_dir().join(format!("elysium-materials-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let mut plan = install();
        plan.action = Action::Remove;
        plan.changes[0].action = crate::package_transaction::ChangeAction::Remove;
        plan.changes[0].from_version = plan.changes[0].to_version.take();
        std::fs::write(root.join("plan.json"), serde_json::to_vec(&plan).unwrap()).unwrap();
        let inputs = capture_inputs(&root, &plan).unwrap();
        inputs.validate(&root, &plan.digest()).unwrap();
        assert!(!root.join("packages").exists());
        std::fs::write(root.join("plan.json"), b"{}").unwrap();
        assert!(capture_inputs(&root, &plan).is_err());
        drop(inputs);
        std::fs::remove_file(root.join("plan.json")).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
    #[test]
    fn install_key_expectation_cannot_be_derived_from_candidate_bytes() {
        let root =
            std::env::temp_dir().join(format!("elysium-materials-key-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir_all(root.join("packages/keys")).unwrap();
        let key = root.join(KEY.trim_start_matches('/'));
        std::fs::write(&key, b"untrusted key bytes").unwrap();
        assert!(
            capture_inputs(&root, &install())
                .err()
                .is_some_and(|e| e.to_string() == "candidate materials key differs")
        );
        std::fs::remove_file(&key).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", &key).unwrap();
        assert!(capture_inputs(&root, &install()).is_err());
        assert!(capture_inputs(Path::new("/"), &install()).is_err());
        std::fs::remove_file(key).unwrap();
        std::fs::remove_dir(root.join("packages/keys")).unwrap();
        std::fs::remove_dir(root.join("packages")).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
}
