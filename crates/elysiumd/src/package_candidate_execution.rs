//! Original-worker install/removal orchestration. Not authority or transaction success.
//! The parent retains preparation/native locks, guardian and persistent ownership.
use crate::{
    package_backup::{EffectsReport, TreeSnapshot},
    package_candidate_bundle::Bundle,
    package_candidate_diagnostics::{self, Phase},
    package_candidate_inputs::Inputs,
    package_candidate_profile,
    package_candidate_runtime::{self, Runtime},
    package_candidate_state::{
        CandidateAssessment, CandidateRemovalAssessment, CandidateState, CandidateUpgradeAssessment,
    },
    package_preflight::Action,
    package_transaction::Plan,
    package_workload_handoff::Context,
};
use serde::Serialize;
use std::{
    cell::Cell,
    fs::File,
    io,
    path::{Path, PathBuf},
    process::Output,
};

pub struct Removal<'a> {
    context: &'a Context,
    root: PathBuf,
    before: CandidateState,
    tree_before: TreeSnapshot,
    bundle: Bundle<'a>,
    attempted: Cell<bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub native_exit_code: i32,
    pub payload_stopped: bool,
    pub assessment: CandidateRemovalAssessment,
    pub tree_effects: EffectsReport,
    pub transaction_finalized: bool,
    pub can_execute: bool,
}

pub struct Install<'a>(Removal<'a>);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallReport {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub native_exit_code: i32,
    pub payload_stopped: bool,
    pub assessment: CandidateAssessment,
    pub tree_effects: EffectsReport,
    pub transaction_finalized: bool,
    pub can_execute: bool,
}
impl<'a> Install<'a> {
    pub fn publish(
        context: &'a Context,
        image: &'a File,
        root: &Path,
        inputs: Inputs,
        runtime: Runtime,
        publication: &Path,
    ) -> io::Result<Self> {
        Removal::publish_inner(
            context,
            image,
            root,
            inputs,
            runtime,
            publication,
            Action::Install,
        )
        .map(Self)
    }
    pub fn validate(&self) -> io::Result<()> {
        self.0.validate()
    }
    pub fn path(&self) -> io::Result<&Path> {
        self.0.path()
    }
    pub fn diagnostics(&self) -> io::Result<package_candidate_diagnostics::Report> {
        self.0.diagnostics()
    }
    pub fn execute(&self) -> io::Result<InstallReport> {
        self.execute_observed(|_| Ok(()))
    }
    pub fn execute_observed(
        &self,
        observe: impl FnMut(bool) -> io::Result<()>,
    ) -> io::Result<InstallReport> {
        let output = self.0.run(observe)?;
        let after = CandidateState::capture(&self.0.root)?;
        let report = assess_install(
            &self.0.before,
            &after,
            self.0.context.plan(),
            &output,
            self.0.tree_effects(&after)?,
        )?;
        self.validate()?;
        Ok(report)
    }
}

pub struct Upgrade<'a>(Removal<'a>);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpgradeReport {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub native_exit_code: i32,
    pub payload_stopped: bool,
    pub assessment: CandidateUpgradeAssessment,
    pub tree_effects: EffectsReport,
    pub transaction_finalized: bool,
    pub can_execute: bool,
}
impl<'a> Upgrade<'a> {
    pub fn publish(
        context: &'a Context,
        image: &'a File,
        root: &Path,
        inputs: Inputs,
        runtime: Runtime,
        publication: &Path,
    ) -> io::Result<Self> {
        Removal::publish_inner(
            context,
            image,
            root,
            inputs,
            runtime,
            publication,
            Action::Upgrade,
        )
        .map(Self)
    }
    pub fn validate(&self) -> io::Result<()> {
        self.0.validate()
    }
    pub fn path(&self) -> io::Result<&Path> {
        self.0.path()
    }
    pub fn diagnostics(&self) -> io::Result<package_candidate_diagnostics::Report> {
        self.0.diagnostics()
    }
    pub fn execute(&self) -> io::Result<UpgradeReport> {
        self.execute_observed(|_| Ok(()))
    }
    pub fn execute_observed(
        &self,
        observe: impl FnMut(bool) -> io::Result<()>,
    ) -> io::Result<UpgradeReport> {
        let output = self.0.run(observe)?;
        let after = CandidateState::capture(&self.0.root)?;
        let report = assess_upgrade(
            &self.0.before,
            &after,
            self.0.context.plan(),
            &output,
            self.0.tree_effects(&after)?,
        )?;
        self.validate()?;
        Ok(report)
    }
}

impl<'a> Removal<'a> {
    /// Only the admitted worker may supply verified inputs/runtime and the
    /// registered mounted image. No caller-selected command or payload arguments.
    pub fn publish(
        context: &'a Context,
        image: &'a File,
        root: &Path,
        inputs: Inputs,
        runtime: Runtime,
        publication: &Path,
    ) -> io::Result<Self> {
        Self::publish_inner(
            context,
            image,
            root,
            inputs,
            runtime,
            publication,
            Action::Remove,
        )
    }
    fn publish_inner(
        context: &'a Context,
        image: &'a File,
        root: &Path,
        inputs: Inputs,
        runtime: Runtime,
        publication: &Path,
        action: Action,
    ) -> io::Result<Self> {
        context.verify_worker()?;
        match action {
            Action::Install => crate::package_candidate_apk::validate_install(context.plan())?,
            Action::Remove => crate::package_candidate_apk::validate_removal(context.plan())?,
            Action::Upgrade => crate::package_candidate_apk::validate_upgrade(context.plan())?,
        }
        let profile = package_candidate_profile::build_with_inputs(
            context,
            image,
            root,
            &[
                package_candidate_runtime::DESTINATION,
                "--package-candidate-apk",
            ],
            inputs,
        )?
        .with_runtime(runtime)?;
        // Reject an unrelated image before scanning the whole candidate. Policy
        // construction does not publish or execute; the complete baseline and
        // independent APK state still precede any bundle publication.
        let tree_before = context.capture_candidate_baseline_for_preparation(root)?;
        let before = CandidateState::capture(root)?;
        let bundle = Bundle::publish(profile, publication)?;
        let value = Self {
            context,
            root: root.to_owned(),
            before,
            tree_before,
            bundle,
            attempted: Cell::new(false),
        };
        value.validate()?;
        Ok(value)
    }
    pub fn validate(&self) -> io::Result<()> {
        self.bundle.validate()
    }
    pub fn path(&self) -> io::Result<&Path> {
        self.bundle.path()
    }
    pub fn diagnostics(&self) -> io::Result<package_candidate_diagnostics::Report> {
        self.bundle.diagnostics()
    }
    pub fn execute(&self) -> io::Result<Report> {
        self.execute_observed(|_| Ok(()))
    }
    /// Every attempt is consumed, including pre-spawn refusals. Raw bounded
    /// diagnostics remain available even when output or state assessment fails.
    pub fn execute_observed(
        &self,
        observe: impl FnMut(bool) -> io::Result<()>,
    ) -> io::Result<Report> {
        let output = self.run(observe)?;
        let after = CandidateState::capture(&self.root)?;
        let report = assess(
            &self.before,
            &after,
            self.context.plan(),
            &output,
            self.tree_effects(&after)?,
        )?;
        self.validate()?;
        Ok(report)
    }
    fn tree_effects(&self, state: &CandidateState) -> io::Result<EffectsReport> {
        // run() has checked the original PayloadStopped diagnostics. The bundle
        // and inherited ownership remain held while the supervisor scans again.
        self.validate()?;
        self.context.verify_worker()?;
        let after =
            crate::package_candidate_tree::snapshot(&self.root, self.context.plan().digest())
                .map_err(io::Error::other)?;
        let mut report = self.tree_before.compare(&after).map_err(io::Error::other)?;
        report.classification =
            Some(
                self.bundle
                    .classify_effects(&self.tree_before, &after, state, &report)?,
            );
        self.validate()?;
        self.context.verify_worker()?;
        Ok(report)
    }
    fn run(&self, observe: impl FnMut(bool) -> io::Result<()>) -> io::Result<Output> {
        if self.attempted.replace(true) {
            return Err(io::Error::other("candidate execution already attempted"));
        }
        self.validate()?;
        self.context.verify_candidate_baseline(&self.root)?;
        if !self
            .before
            .same_state(&CandidateState::capture(&self.root)?)
        {
            return Err(io::Error::other("candidate execution baseline changed"));
        }
        let result = self.bundle.execute_observed(observe)?;
        let diagnostics = self.diagnostics()?;
        let (stdout, stderr) = match &result {
            Ok(output) => (&output.stdout, &output.stderr),
            Err(error) => (&error.stdout, &error.stderr),
        };
        if diagnostics.phase != Phase::PayloadStopped
            || diagnostics.stdout != *stdout
            || diagnostics.stderr != *stderr
        {
            return Err(io::Error::other("candidate execution diagnostics differ"));
        }
        let output = result.map_err(io::Error::other)?;
        self.validate()?;
        Ok(output)
    }
}

// Call only after Bundle has stopped the original payload. Neither an exit code
// nor a candidate-produced report substitutes for these independent state reads.
fn assess(
    before: &CandidateState,
    after: &CandidateState,
    plan: &Plan,
    output: &Output,
    tree_effects: EffectsReport,
) -> io::Result<Report> {
    check_output(output)?;
    let assessment = before.assess_removal(after, plan)?;
    Ok(Report {
        scope: "candidateRemovalExecutionOnly",
        plan_sha256: plan.digest(),
        native_exit_code: 0,
        payload_stopped: true,
        assessment,
        tree_effects,
        transaction_finalized: false,
        can_execute: false,
    })
}
fn check_output(output: &Output) -> io::Result<()> {
    let stdout = std::str::from_utf8(&output.stdout).map_err(io::Error::other)?;
    if output.status.code() != Some(0)
        || !output.stderr.is_empty()
        || stdout.contains("ERROR")
        || stdout.contains("WARNING")
    {
        return Err(io::Error::other("candidate native result rejected"));
    }
    Ok(())
}
fn assess_install(
    before: &CandidateState,
    after: &CandidateState,
    plan: &Plan,
    output: &Output,
    tree_effects: EffectsReport,
) -> io::Result<InstallReport> {
    check_output(output)?;
    let assessment = before.assess_install(after, plan)?;
    Ok(InstallReport {
        scope: "candidateInstallExecutionOnly",
        plan_sha256: plan.digest(),
        native_exit_code: 0,
        payload_stopped: true,
        assessment,
        tree_effects,
        transaction_finalized: false,
        can_execute: false,
    })
}

fn assess_upgrade(
    before: &CandidateState,
    after: &CandidateState,
    plan: &Plan,
    output: &Output,
    tree_effects: EffectsReport,
) -> io::Result<UpgradeReport> {
    check_output(output)?;
    let assessment = before.assess_upgrade(after, plan)?;
    Ok(UpgradeReport {
        scope: "candidateUpgradeExecutionOnly",
        plan_sha256: plan.digest(),
        native_exit_code: 0,
        payload_stopped: true,
        assessment,
        tree_effects,
        transaction_finalized: false,
        can_execute: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::{fs::PermissionsExt, process::ExitStatusExt},
        process::ExitStatus,
        sync::atomic::{AtomicUsize, Ordering},
    };
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    struct Tree(PathBuf);
    impl Tree {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "elysium-removal-execution-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            fs::create_dir_all(root.join("lib/apk/db")).unwrap();
            fs::create_dir_all(root.join("etc/apk")).unwrap();
            for path in [
                "lib/apk/db/installed",
                "lib/apk/db/scripts.tar.gz",
                "lib/apk/db/triggers",
                "etc/apk/world",
            ] {
                fs::write(root.join(path), b"").unwrap();
            }
            Self(root)
        }
        fn state(&self, db: &str, world: &str) -> CandidateState {
            fs::write(self.0.join("lib/apk/db/installed"), db).unwrap();
            fs::write(self.0.join("etc/apk/world"), world).unwrap();
            CandidateState::capture(&self.0).unwrap()
        }
    }
    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn effects(tree: &Tree) -> EffectsReport {
        let snapshot = crate::package_candidate_tree::snapshot(&tree.0, plan().digest()).unwrap();
        snapshot.compare(&snapshot).unwrap()
    }
    const BASE: &str = "P:base\nV:1\nA:all\n\n";
    const BOTH: &str = "P:base\nV:1\nA:all\n\nP:demo\nV:2\nA:all\n\n";
    fn plan() -> Plan {
        serde_json::from_value(serde_json::json!({"action":"remove","package":"demo","beforeFingerprint":"a".repeat(64),"changes":[{"action":"remove","package":"demo","fromVersion":"2","toVersion":null}]})).unwrap()
    }
    fn output() -> Output {
        Output {
            status: ExitStatus::from_raw(0),
            stdout: b"(1/1) Purging demo (2)\nOK: 1 MiB in 1 packages\n".to_vec(),
            stderr: vec![],
        }
    }
    fn install_plan() -> Plan {
        serde_json::from_value(serde_json::json!({"action":"install","package":"demo","beforeFingerprint":"a".repeat(64),"changes":[{"action":"install","package":"demo","fromVersion":null,"toVersion":"2"}]})).unwrap()
    }
    fn upgrade_plan() -> Plan {
        serde_json::from_value(serde_json::json!({"action":"upgrade","package":"demo","beforeFingerprint":"a".repeat(64),"changes":[{"action":"upgrade","package":"demo","fromVersion":"2","toVersion":"3"}]})).unwrap()
    }
    #[test]
    fn upgrade_observes_exact_world_and_versions_without_finalizing_or_authorizing() {
        let tree = Tree::new();
        let before = tree.state(BOTH, "base\ndemo=2\n");
        let after = tree.state(
            "P:base\nV:1\nA:all\n\nP:demo\nV:3\nA:all\n\n",
            "base\ndemo=3\n",
        );
        let report =
            assess_upgrade(&before, &after, &upgrade_plan(), &output(), effects(&tree)).unwrap();
        assert_eq!(
            serde_json::to_value(&report.assessment).unwrap()["upgradedChanges"],
            1
        );
        assert!(!report.can_execute && !report.transaction_finalized);
        assert_eq!(report.scope, "candidateUpgradeExecutionOnly");
    }
    #[test]
    fn upgrade_rejects_native_warnings_wrong_world_and_unplanned_mutation() {
        let tree = Tree::new();
        let before = tree.state(BOTH, "base\ndemo=2\n");
        let correct = "P:base\nV:1\nA:all\n\nP:demo\nV:3\nA:all\n\n";
        let after = tree.state(correct, "base\ndemo=3\n");
        let mut result = output();
        result.stderr = b"failed upgrade hook".to_vec();
        assert!(assess_upgrade(&before, &after, &upgrade_plan(), &result, effects(&tree)).is_err());
        let after = tree.state(correct, "base\ndemo=2\n");
        assert!(
            assess_upgrade(&before, &after, &upgrade_plan(), &output(), effects(&tree)).is_err()
        );
        let after = tree.state(&correct.replace("V:1", "V:9"), "base\ndemo=3\n");
        assert!(
            assess_upgrade(&before, &after, &upgrade_plan(), &output(), effects(&tree)).is_err()
        );
    }
    #[test]
    fn install_observation_retains_exact_plan_without_finalizing_or_authorizing() {
        let tree = Tree::new();
        let before = tree.state(BASE, "base\n");
        let after = tree.state(BOTH, "base\ndemo=2\n");
        let report =
            assess_install(&before, &after, &install_plan(), &output(), effects(&tree)).unwrap();
        let json = serde_json::to_value(report).unwrap();
        assert_eq!(json["scope"], "candidateInstallExecutionOnly");
        assert_eq!(json["assessment"]["installedChanges"], 1);
        assert_eq!(json["planSha256"], install_plan().digest());
        assert_eq!(json["transactionFinalized"], false);
        assert_eq!(json["canExecute"], false);
    }
    #[test]
    fn install_zero_exit_cannot_hide_missing_target_world_or_existing_changes() {
        let tree = Tree::new();
        let before = tree.state(BASE, "base\n");
        for (db, world) in [
            (BASE, "base\n"),
            (BOTH, "base\n"),
            (
                "P:base\nV:other\nA:all\n\nP:demo\nV:2\nA:all\n\n",
                "base\ndemo=2\n",
            ),
        ] {
            let after = tree.state(db, world);
            assert!(
                assess_install(&before, &after, &install_plan(), &output(), effects(&tree))
                    .is_err()
            );
        }
    }
    #[test]
    fn install_native_diagnostics_and_cross_action_plans_are_refused() {
        let tree = Tree::new();
        let before = tree.state(BASE, "base\n");
        let after = tree.state(BOTH, "base\ndemo=2\n");
        let mut result = output();
        result.stderr = b"failed hook".to_vec();
        assert!(assess_install(&before, &after, &install_plan(), &result, effects(&tree)).is_err());
        assert!(assess_install(&before, &after, &plan(), &output(), effects(&tree)).is_err());
        assert!(crate::package_candidate_apk::validate_install(&plan()).is_err());
        assert!(crate::package_candidate_apk::validate_removal(&install_plan()).is_err());
    }
    #[test]
    fn exact_removal_observation_cannot_finalize_or_authorize_a_transaction() {
        let tree = Tree::new();
        let before = tree.state(BOTH, "base\ndemo=2\n");
        let after = tree.state(BASE, "base\n");
        let report = assess(&before, &after, &plan(), &output(), effects(&tree)).unwrap();
        let json = serde_json::to_value(report).unwrap();
        assert_eq!(json["assessment"]["removedChanges"], 1);
        assert_eq!(json["planSha256"], plan().digest());
        assert_eq!(json["transactionFinalized"], false);
        assert_eq!(json["canExecute"], false);
    }
    #[test]
    fn native_failure_diagnostics_or_nontext_reject_even_with_matching_state() {
        let tree = Tree::new();
        let before = tree.state(BOTH, "base\ndemo=2\n");
        let after = tree.state(BASE, "base\n");
        for index in 0..5 {
            let mut result = output();
            match index {
                0 => result.status = ExitStatus::from_raw(2 << 8),
                1 => result.stderr = b"diagnostic".to_vec(),
                2 => result.stdout = b"WARNING: failed hook".to_vec(),
                3 => result.stdout = b"ERROR: failed hook".to_vec(),
                _ => result.stdout = vec![255],
            }
            assert!(assess(&before, &after, &plan(), &result, effects(&tree)).is_err());
        }
    }
    #[test]
    fn zero_exit_cannot_hide_retained_target_world_or_unplanned_metadata() {
        let tree = Tree::new();
        let before = tree.state(BOTH, "base\ndemo=2\n");
        for (db, world) in [
            (BOTH, "base\ndemo=2\n"),
            (BASE, "base\ndemo=2\n"),
            ("P:base\nV:other\nA:all\n\n", "base\n"),
        ] {
            let after = tree.state(db, world);
            assert!(assess(&before, &after, &plan(), &output(), effects(&tree)).is_err());
        }
    }
}
