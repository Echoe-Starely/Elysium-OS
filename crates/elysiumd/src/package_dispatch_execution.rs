//! Trusted selection and original isolated work, never HTTP paths or activation.
use crate::{
    package_candidate_resources::open_directory, package_candidate_runtime::Runtime,
    package_candidate_service::Session, package_transaction::WorkloadBinding,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

pub(crate) struct Selection {
    paths: [PathBuf; 2],
    pins: [File; 2],
    identities: [String; 2],
}
fn invalid(s: &str) -> io::Error {
    io::Error::other(s)
}
fn pin(path: &Path) -> io::Result<File> {
    if !path.is_absolute()
        || path == Path::new("/")
        || path
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(invalid("absolute private execution directory required"));
    }
    let file = open_directory(path)?;
    let m = file.metadata()?;
    if m.uid() != 0 || m.mode() & 0o7777 != 0o700 {
        return Err(invalid("private root execution directory required"));
    }
    Ok(file)
}
fn identity(file: &File) -> io::Result<String> {
    use sha2::{Digest, Sha256};
    let m = file.metadata()?;
    Ok(format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&(m.dev(), m.ino()))?)
    ))
}
impl Selection {
    pub(crate) fn capture(cache: &Path, staging_parent: &Path) -> io::Result<Self> {
        let pins = [pin(cache)?, pin(staging_parent)?];
        let identities = [identity(&pins[0])?, identity(&pins[1])?];
        if identities[0] == identities[1] {
            return Err(invalid("distinct cache and staging directories required"));
        }
        Ok(Self {
            paths: [cache.into(), staging_parent.into()],
            pins,
            identities,
        })
    }
    pub(crate) fn arguments(&self) -> [&std::ffi::OsStr; 4] {
        [
            self.paths[0].as_os_str(),
            std::ffi::OsStr::new(&self.identities[0]),
            self.paths[1].as_os_str(),
            std::ffi::OsStr::new(&self.identities[1]),
        ]
    }
    pub(crate) fn receive(arguments: &[String]) -> io::Result<Self> {
        if arguments.len() != 4 {
            return Err(invalid("fixed execution directory protocol required"));
        }
        let selected = Self::capture(Path::new(&arguments[0]), Path::new(&arguments[2]))?;
        if selected.identities != [arguments[1].clone(), arguments[3].clone()] {
            return Err(invalid("execution directory selection changed"));
        }
        Ok(selected)
    }
    pub(crate) fn validate(&self) -> io::Result<()> {
        for i in 0..2 {
            if identity(&pin(&self.paths[i])?)? != self.identities[i]
                || identity(&self.pins[i])? != self.identities[i]
            {
                return Err(invalid("execution directory selection changed"));
            }
        }
        Ok(())
    }
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Report {
    workload: WorkloadBinding,
    admitted_record_sha256: String,
    runtime_sha256: String,
    runtime_device: u64,
    runtime_inode: u64,
    kernel_quiescent: bool,
    payload_stopped: bool,
    candidate_unmounted: bool,
    recovery_unmounted: bool,
    installed_changes: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    upgraded_changes: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    removed_changes: u64,
    transaction_finalized: bool,
    can_execute: bool,
}
fn is_zero(count: &u64) -> bool {
    *count == 0
}

impl Report {
    pub(crate) fn validate(
        &self,
        id: &str,
        code: &str,
        action: crate::package_preflight::Action,
    ) -> io::Result<()> {
        use crate::package_preflight::Action;
        let valid_counts = match action {
            Action::Install => {
                self.installed_changes > 0
                    && self.upgraded_changes == 0
                    && self.removed_changes == 0
            }
            Action::Upgrade => self.upgraded_changes > 0 && self.removed_changes == 0,
            Action::Remove => {
                self.removed_changes > 0
                    && self.installed_changes == 0
                    && self.upgraded_changes == 0
            }
        };
        let plan = id
            .strip_prefix("tx-")
            .ok_or_else(|| invalid("execution plan identity missing"))?;
        if self.workload.plan_sha256 != plan
            || self.runtime_sha256 != code
            || !crate::package_transaction::fingerprint(&self.admitted_record_sha256)
            || self.runtime_inode == 0
            || !self.kernel_quiescent
            || !self.payload_stopped
            || !self.candidate_unmounted
            || !self.recovery_unmounted
            || self.transaction_finalized
            || self.can_execute
            || !valid_counts
        {
            return Err(invalid("isolated execution result differs"));
        }
        Ok(())
    }
}
pub(crate) fn execute(
    mut session: Session<'_>,
    runtime: Runtime,
    selection: Selection,
    nonce: &str,
    id: &str,
    code: &str,
) -> io::Result<Report> {
    let action = prepare(&mut session, &selection, nonce)?;
    let completed = session
        .run_captured_product(runtime)
        .map_err(|e| invalid(&format!("runCapturedProduct: {e}")))?;
    selection.validate()?;
    report(completed, id, code, action)
}

pub(crate) fn execute_rpcd(
    mut session: Session<'_>,
    runtime: Runtime,
    selection: Selection,
    nonce: &str,
    id: &str,
    code: &str,
) -> io::Result<(Report, crate::package_activation::RpcdRelease)> {
    let action = prepare(&mut session, &selection, nonce)?;
    if action != crate::package_preflight::Action::Upgrade {
        return Err(invalid("rpcd activation requires an upgrade"));
    }
    let (completed, release) = session.run_captured_rpcd(runtime)?;
    selection.validate()?;
    Ok((report(completed, id, code, action)?, release))
}

fn prepare(
    session: &mut Session<'_>,
    selection: &Selection,
    nonce: &str,
) -> io::Result<crate::package_preflight::Action> {
    if !crate::package_transaction::fingerprint(nonce) {
        return Err(invalid("invalid execution stage nonce"));
    }
    selection.validate()?;
    let stage = selection.paths[1].join(format!("dispatch-stage-{nonce}"));
    let (action, prepared) = session
        .prepare_frozen_operation(&selection.paths[0], &stage)
        .map_err(|e| invalid(&format!("prepareFrozenOperation: {e}")))?;
    if !prepared.workspaces_unmounted {
        return Err(invalid("prepared mounts remain"));
    }
    selection.validate()?;
    Ok(action)
}

fn report(
    completed: crate::package_candidate_parent::Completed,
    id: &str,
    code: &str,
    action: crate::package_preflight::Action,
) -> io::Result<Report> {
    let output = completed.output.map_err(io::Error::other)?;
    if !output.status.success() {
        return Err(invalid(&format!(
            "isolated product failed after original cleanup: {}",
            String::from_utf8_lossy(&output.stderr)
                .chars()
                .take(192)
                .collect::<String>()
        )));
    }
    let supervisor: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    if supervisor["workerSuccess"] != true {
        return Err(invalid("isolated worker failed after original cleanup"));
    }
    let worker: serde_json::Value = serde_json::from_str(
        supervisor["workerStdout"]
            .as_str()
            .ok_or_else(|| invalid("worker report missing"))?,
    )?;
    let launch = completed
        .report
        .launch
        .as_ref()
        .ok_or_else(|| invalid("original runtime launch missing"))?;
    use crate::package_preflight::Action;
    let assessment = &worker["result"]["execution"]["assessment"];
    let count = |field: &str| {
        assessment[field]
            .as_u64()
            .ok_or_else(|| invalid("candidate assessment missing"))
    };
    let report = Report {
        workload: completed.report.workload,
        admitted_record_sha256: completed.report.admitted_record_sha256,
        runtime_sha256: launch.runtime_sha256.clone(),
        runtime_device: launch.runtime_device,
        runtime_inode: launch.runtime_inode,
        kernel_quiescent: completed.report.kernel_quiescent,
        payload_stopped: worker["payloadStopped"] == true,
        candidate_unmounted: worker["candidateUnmounted"] == true,
        recovery_unmounted: true,
        installed_changes: if action == Action::Remove {
            0
        } else {
            count("installedChanges")?
        },
        upgraded_changes: if action == Action::Upgrade {
            count("upgradedChanges")?
        } else {
            0
        },
        removed_changes: if action == Action::Remove {
            count("removedChanges")?
        } else {
            0
        },
        transaction_finalized: completed.report.transaction_finalized,
        can_execute: false,
    };
    report.validate(id, code, action)?;
    Ok(report)
}

impl Report {
    pub(crate) fn matches_transaction(&self, record: &crate::package_transaction::Record) -> bool {
        record.workload.as_ref() == Some(&self.workload)
            && matches!(
                record.state,
                crate::package_transaction::State::Succeeded
                    | crate::package_transaction::State::RolledBack
            )
    }

    pub(crate) fn matches_direct_terminal(
        &self,
        record: &crate::package_transaction::Record,
    ) -> bool {
        self.matches_transaction(record)
            && record.revision == 4
            && record.previous_digest.as_deref() == Some(&self.admitted_record_sha256)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        time::{SystemTime, UNIX_EPOCH},
    };
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "dispatch-selection-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&p).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
            for n in ["cache", "stages"] {
                fs::create_dir(p.join(n)).unwrap();
                fs::set_permissions(p.join(n), fs::Permissions::from_mode(0o700)).unwrap();
            }
            Self(p)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn original_execution_directories_survive_capture_and_refuse_inode_replacement() {
        let f = Fixture::new();
        let selected = Selection::capture(&f.0.join("cache"), &f.0.join("stages")).unwrap();
        let args = selected.arguments().map(|s| s.to_str().unwrap().to_owned());
        Selection::receive(&args).unwrap().validate().unwrap();
        fs::remove_dir(f.0.join("cache")).unwrap();
        assert_eq!(selected.pins[0].metadata().unwrap().nlink(), 0);
        fs::create_dir(f.0.join("cache")).unwrap();
        fs::set_permissions(f.0.join("cache"), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(selected.validate().is_err());
        assert!(Selection::receive(&args).is_err());
    }
    #[test]
    fn execution_directories_refuse_alias_relative_symlink_and_public_permissions() {
        let f = Fixture::new();
        let cache = f.0.join("cache");
        let stages = f.0.join("stages");
        assert!(Selection::capture(&cache, &cache).is_err());
        assert!(Selection::capture(Path::new("cache"), &stages).is_err());
        assert!(Selection::capture(Path::new("/"), &stages).is_err());
        std::os::unix::fs::symlink(&cache, f.0.join("link")).unwrap();
        assert!(Selection::capture(&f.0.join("link"), &stages).is_err());
        fs::set_permissions(&cache, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Selection::capture(&cache, &stages).is_err());
        assert!(Selection::receive(&[]).is_err());
    }
    #[test]
    fn isolated_receipt_requires_matching_identity_and_original_stop_flags() {
        use crate::package_preflight::Action;
        let id = format!("tx-{}", "a".repeat(64));
        let code = "b".repeat(64);
        let value = serde_json::json!({"workload":{"schemaVersion":1,"planSha256":"a".repeat(64),"runId":"c".repeat(64),"bootId":"11111111-1111-1111-1111-111111111111","cgroupDevice":17,"cgroupInode":2},"admittedRecordSha256":"d".repeat(64),"runtimeSha256":code,"runtimeDevice":1,"runtimeInode":2,"kernelQuiescent":true,"payloadStopped":true,"candidateUnmounted":true,"recoveryUnmounted":true,"installedChanges":1,"transactionFinalized":false,"canExecute":false});
        serde_json::from_value::<Report>(value.clone())
            .unwrap()
            .validate(&id, &code, Action::Install)
            .unwrap();
        for field in [
            "kernelQuiescent",
            "payloadStopped",
            "candidateUnmounted",
            "recoveryUnmounted",
            "transactionFinalized",
            "canExecute",
        ] {
            let mut v = value.clone();
            v[field] = (!v[field].as_bool().unwrap()).into();
            assert!(
                serde_json::from_value::<Report>(v)
                    .unwrap()
                    .validate(&id, &code, Action::Install)
                    .is_err()
            );
        }
        assert!(
            serde_json::from_value::<Report>(value.clone())
                .unwrap()
                .validate(&format!("tx-{}", "e".repeat(64)), &code, Action::Install)
                .is_err()
        );
        let mut removal = value.clone();
        removal["installedChanges"] = 0.into();
        removal["removedChanges"] = 23.into();
        let removal: Report = serde_json::from_value(removal).unwrap();
        assert!(removal.validate(&id, &code, Action::Remove).is_ok());
        assert!(removal.validate(&id, &code, Action::Install).is_err());
        let mut upgrade = value.clone();
        upgrade["installedChanges"] = 0.into();
        upgrade["upgradedChanges"] = 1.into();
        let upgrade: Report = serde_json::from_value(upgrade).unwrap();
        assert!(upgrade.validate(&id, &code, Action::Upgrade).is_ok());
        assert!(upgrade.validate(&id, &code, Action::Remove).is_err());
        let mut extra = value;
        extra["command"] = "/bin/sh".into();
        assert!(serde_json::from_value::<Report>(extra).is_err());
    }
}
