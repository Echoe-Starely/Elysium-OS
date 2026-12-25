//! Durable bookkeeping only: this module never authorizes or executes package changes.
use crate::package_preflight::{Action, Preflight, parse_intent};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub(crate) const MAX_RECORD_GENERATIONS: u8 = 5;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Plan {
    pub action: Action,
    pub package: String,
    pub before_fingerprint: String,
    pub changes: Vec<PlannedChange>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PlannedChange {
    pub action: ChangeAction,
    pub package: String,
    pub from_version: Option<String>,
    pub to_version: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ChangeAction {
    Install,
    Upgrade,
    Downgrade,
    Remove,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum State {
    Prepared,
    Applying,
    Succeeded,
    RolledBack,
    Cancelled,
    RecoveryRequired,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Record {
    pub schema_version: u8,
    pub revision: u8,
    pub previous_digest: Option<String>,
    pub plan: Plan,
    pub state: State,
    pub after_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<WorkloadBinding>,
}

/// Immutable service-produced ownership identity, not an execution permit or
/// proof of process death. No arbitrary path or reusable PID is persisted.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct WorkloadBinding {
    pub schema_version: u8,
    pub plan_sha256: String,
    pub run_id: String,
    pub boot_id: String,
    pub cgroup_device: u64,
    pub cgroup_inode: u64,
}
impl WorkloadBinding {
    pub fn validate(&self, plan: &Plan) -> Result<(), &'static str> {
        let boot = self.boot_id.as_bytes();
        if self.schema_version != 1
            || self.plan_sha256 != plan.digest()
            || !fingerprint(&self.run_id)
            || self.run_id == "0".repeat(64)
            || self.cgroup_device == 0
            || self.cgroup_inode == 0
            || boot.len() != 36
            || !boot.iter().enumerate().all(|(i, b)| {
                if [8, 13, 18, 23].contains(&i) {
                    *b == b'-'
                } else {
                    b.is_ascii_digit() || (b'a'..=b'f').contains(b)
                }
            })
            || self.boot_id == "00000000-0000-0000-0000-000000000000"
        {
            return Err("invalid_workload_binding");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BackupBinding {
    pub manifest_sha256: String,
    pub plan_sha256: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_observation: Option<ServiceObservationBinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ServiceObservationBinding {
    pub file_sha256: String,
    pub plan_sha256: String,
    pub bytes: u64,
    pub scope: String,
}

pub fn fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_package(value: &str) -> bool {
    parse_intent(
        &serde_json::to_vec(&serde_json::json!({"action":"install","package":value})).unwrap(),
    )
    .is_ok()
}

impl Plan {
    pub fn digest(&self) -> String {
        format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(self).expect("serializable plan"))
        )
    }
    /// Accept server-produced, solved plans only. This is NOT an execution permit.
    pub fn from_preflight(value: &Preflight) -> Result<Self, &'static str> {
        if value.schema_version != 1
            || !value.read_only
            || value.can_execute
            || value.catalog_status != "verifiedFrozenIndexes"
            || value.dependency_status != "solved"
            || value.recovery != "unavailable"
            || value.blockers.len() != 2
            || !value.blockers.contains(&"executionDisabled")
            || !value.blockers.contains(&"recoveryUnavailable")
        {
            return Err("preflight_not_eligible");
        }
        let plan = Self {
            action: value.intent.action,
            package: value.intent.package.clone(),
            before_fingerprint: value
                .state_fingerprint
                .clone()
                .ok_or("missing_fingerprint")?,
            changes: value
                .changes
                .iter()
                .map(|change| {
                    Ok(PlannedChange {
                        action: match change.action {
                            "install" => ChangeAction::Install,
                            "upgrade" => ChangeAction::Upgrade,
                            "downgrade" => ChangeAction::Downgrade,
                            "remove" => ChangeAction::Remove,
                            _ => return Err("invalid_change"),
                        },
                        package: change.package.clone(),
                        from_version: change.from_version.clone(),
                        to_version: change.to_version.clone(),
                    })
                })
                .collect::<Result<_, _>>()?,
        };
        plan.validate()?;
        Ok(plan)
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if !valid_package(&self.package)
            || !fingerprint(&self.before_fingerprint)
            || self.changes.is_empty()
            || self.changes.len() > 512
        {
            return Err("invalid_plan");
        }
        let mut names = BTreeSet::new();
        for change in &self.changes {
            let valid_version = |value: &Option<String>| {
                value.as_ref().is_none_or(|v| {
                    !v.is_empty() && v.len() <= 256 && v.bytes().all(|b| b.is_ascii_graphic())
                })
            };
            if !valid_package(&change.package)
                || !names.insert(&change.package)
                || !valid_version(&change.from_version)
                || !valid_version(&change.to_version)
            {
                return Err("invalid_change");
            }
            let shape = match change.action {
                ChangeAction::Install => {
                    change.from_version.is_none() && change.to_version.is_some()
                }
                ChangeAction::Remove => {
                    change.from_version.is_some() && change.to_version.is_none()
                }
                _ => {
                    change.from_version.is_some()
                        && change.to_version.is_some()
                        && change.from_version != change.to_version
                }
            };
            if !shape {
                return Err("invalid_change_versions");
            }
        }
        Ok(())
    }
}

impl Record {
    pub fn prepared(plan: Plan) -> Result<Self, &'static str> {
        plan.validate()?;
        Ok(Self {
            schema_version: 1,
            revision: 1,
            previous_digest: None,
            plan,
            state: State::Prepared,
            after_fingerprint: None,
            backup: None,
            workload: None,
        })
    }

    pub fn digest(&self) -> String {
        format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(self).expect("serializable record"))
        )
    }

    pub fn next(
        &self,
        state: State,
        after_fingerprint: Option<String>,
    ) -> Result<Self, &'static str> {
        let candidate = Self {
            schema_version: 1,
            revision: self.revision.checked_add(1).ok_or("revision_overflow")?,
            previous_digest: Some(self.digest()),
            plan: self.plan.clone(),
            state,
            after_fingerprint,
            backup: self.backup.clone(),
            workload: self.workload.clone(),
        };
        candidate.validate(Some(self))?;
        Ok(candidate)
    }

    /// Adds ownership atomically in the existing Applying generation. The caller
    /// must independently create and verify this service-owned workload before
    /// admission, and must not spawn until the generation has been synced.
    pub fn applying_with_workload(&self, workload: WorkloadBinding) -> Result<Self, &'static str> {
        let mut candidate = self.next(State::Applying, None)?;
        candidate.workload = Some(workload);
        candidate.validate(Some(self))?;
        Ok(candidate)
    }

    pub fn validate(&self, previous: Option<&Self>) -> Result<(), &'static str> {
        self.plan.validate()?;
        if self.schema_version != 1 || self.revision == 0 || self.revision > MAX_RECORD_GENERATIONS
        {
            return Err("invalid_record");
        }
        if self.backup.as_ref().is_some_and(|b| {
            !fingerprint(&b.manifest_sha256)
                || b.plan_sha256 != self.plan.digest()
                || b.scope != "candidateFilesOnly"
                || b.service_observation.as_ref().is_some_and(|service| {
                    !fingerprint(&service.file_sha256)
                        || service.plan_sha256 != self.plan.digest()
                        || service.bytes == 0
                        || service.bytes > 1024 * 1024 + 512
                        || service.scope != "persistentProcdObservationOnly"
                })
        }) {
            return Err("invalid_backup_binding");
        }
        if let Some(workload) = &self.workload {
            workload.validate(&self.plan)?;
            if !matches!(
                self.state,
                State::Applying | State::RecoveryRequired | State::Succeeded | State::RolledBack
            ) || self
                .backup
                .as_ref()
                .and_then(|b| b.service_observation.as_ref())
                .is_none()
            {
                return Err("workload_requires_joint_recovery_binding");
            }
        }
        if matches!(self.state, State::Succeeded | State::RolledBack)
            != self.after_fingerprint.is_some()
            || self
                .after_fingerprint
                .as_ref()
                .is_some_and(|f| !fingerprint(f))
            || (self.state == State::RolledBack
                && self.after_fingerprint.as_ref() != Some(&self.plan.before_fingerprint))
        {
            return Err("invalid_outcome");
        }
        match previous {
            None if self.revision == 1
                && self.previous_digest.is_none()
                && self.backup.is_none()
                && self.workload.is_none()
                && self.state == State::Prepared =>
            {
                Ok(())
            }
            Some(old)
                if self.revision == old.revision + 1
                    && self.plan == old.plan
                    && (self.workload == old.workload
                        || (old.state == State::Prepared
                            && self.state == State::Applying
                            && old.workload.is_none()
                            && self.workload.is_some()))
                    && self.previous_digest.as_deref() == Some(old.digest().as_str())
                    && (old.state != State::RecoveryRequired || self.workload.is_some())
                    && ((self.backup == old.backup
                        && matches!(
                            (old.state, self.state),
                            (State::Prepared, State::Applying | State::Cancelled)
                                | (
                                    State::Applying,
                                    State::Succeeded | State::RolledBack | State::RecoveryRequired
                                )
                                | (
                                    State::RecoveryRequired,
                                    State::Succeeded | State::RolledBack
                                )
                        ))
                        || (old.state == State::Prepared
                            && self.state == State::Prepared
                            && old.backup.is_none()
                            && self.backup.is_some())) =>
            {
                Ok(())
            }
            _ => Err("invalid_history"),
        }
    }

    pub fn bind_backup(&self, backup: BackupBinding) -> Result<Self, &'static str> {
        let mut candidate = self.clone();
        candidate.revision = self.revision.checked_add(1).ok_or("revision_overflow")?;
        candidate.previous_digest = Some(self.digest());
        candidate.backup = Some(backup);
        candidate.validate(Some(self))?;
        Ok(candidate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn plan() -> Plan {
        Plan {
            action: Action::Install,
            package: "sample".into(),
            before_fingerprint: "a".repeat(64),
            changes: vec![PlannedChange {
                action: ChangeAction::Install,
                package: "sample".into(),
                from_version: None,
                to_version: Some("1-r0".into()),
            }],
        }
    }

    fn workload(plan: &Plan) -> WorkloadBinding {
        WorkloadBinding {
            schema_version: 1,
            plan_sha256: plan.digest(),
            run_id: "e".repeat(64),
            boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
            cgroup_device: 28,
            cgroup_inode: 42,
        }
    }
    fn joint_record() -> Record {
        let first = Record::prepared(plan()).unwrap();
        first
            .bind_backup(BackupBinding {
                manifest_sha256: "b".repeat(64),
                plan_sha256: first.plan.digest(),
                scope: "candidateFilesOnly".into(),
                service_observation: Some(ServiceObservationBinding {
                    file_sha256: "c".repeat(64),
                    plan_sha256: first.plan.digest(),
                    bytes: 100,
                    scope: "persistentProcdObservationOnly".into(),
                }),
            })
            .unwrap()
    }
    #[test]
    fn workload_is_added_only_at_applying_and_cannot_be_removed_or_rebound() {
        let prepared = joint_record();
        let binding = workload(&prepared.plan);
        let applying = prepared.applying_with_workload(binding.clone()).unwrap();
        assert_eq!(applying.revision, 3);
        assert_eq!(applying.workload, Some(binding));
        let recovery = applying.next(State::RecoveryRequired, None).unwrap();
        assert_eq!(recovery.revision, 4);
        assert_eq!(recovery.workload, applying.workload);
        let mut removed = recovery.clone();
        removed.workload = None;
        assert!(removed.validate(Some(&applying)).is_err());
        for field in ["runId", "bootId", "cgroupDevice", "cgroupInode"] {
            let mut value = serde_json::to_value(&recovery).unwrap();
            value["workload"][field] = match field {
                "runId" => serde_json::json!("d".repeat(64)),
                "bootId" => serde_json::json!("11234567-89ab-cdef-0123-456789abcdef"),
                _ => serde_json::json!(99),
            };
            assert!(
                serde_json::from_value::<Record>(value)
                    .unwrap()
                    .validate(Some(&applying))
                    .is_err()
            );
        }
        assert!(
            applying
                .applying_with_workload(workload(&applying.plan))
                .is_err()
        );
        let mut too_early = prepared.clone();
        too_early.workload = applying.workload;
        assert!(
            too_early
                .validate(Some(&Record::prepared(plan()).unwrap()))
                .is_err()
        );
    }
    #[test]
    fn workload_rejects_unbound_history_wrong_plan_and_malformed_identity() {
        let prepared = joint_record();
        let binding = workload(&prepared.plan);
        assert!(
            Record::prepared(plan())
                .unwrap()
                .applying_with_workload(binding.clone())
                .is_err()
        );
        for (field, bad) in [
            ("schemaVersion", serde_json::json!(2)),
            ("planSha256", serde_json::json!("d".repeat(64))),
            ("runId", serde_json::json!("../arbitrary")),
            ("runId", serde_json::json!("0".repeat(64))),
            (
                "bootId",
                serde_json::json!("01234567/89ab-cdef-0123-456789abcdef"),
            ),
            (
                "bootId",
                serde_json::json!("00000000-0000-0000-0000-000000000000"),
            ),
            ("cgroupDevice", serde_json::json!(0)),
            ("cgroupInode", serde_json::json!(0)),
        ] {
            let mut value = serde_json::to_value(&binding).unwrap();
            value[field] = bad;
            assert!(
                prepared
                    .applying_with_workload(serde_json::from_value(value).unwrap())
                    .is_err(),
                "{field}"
            );
        }
        let mut value = serde_json::to_value(binding).unwrap();
        value["path"] = serde_json::json!("/sys/fs/cgroup/other");
        assert!(serde_json::from_value::<WorkloadBinding>(value).is_err());
    }
    #[test]
    fn legacy_record_bytes_and_digest_do_not_gain_workload_fields() {
        // Frozen schema-1 bytes from before workload ownership was introduced.
        let bytes = br#"{"schemaVersion":1,"revision":1,"previousDigest":null,"plan":{"action":"install","package":"sample","beforeFingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","changes":[{"action":"install","package":"sample","fromVersion":null,"toVersion":"1-r0"}]},"state":"prepared","afterFingerprint":null}"#;
        let decoded: Record = serde_json::from_slice(bytes).unwrap();
        decoded.validate(None).unwrap();
        assert_eq!(serde_json::to_vec(&decoded).unwrap(), bytes);
        assert_eq!(
            decoded.digest(),
            "d01b570fc0e8e65f2362fac79567320d8ea67a726688f062509571893e6288c3"
        );
        assert!(decoded.workload.is_none());
    }

    #[test]
    fn backup_binding_is_plan_bound_single_use_and_immutable() {
        let record = Record::prepared(plan()).unwrap();
        let binding = BackupBinding {
            manifest_sha256: "b".repeat(64),
            plan_sha256: record.plan.digest(),
            scope: "candidateFilesOnly".into(),
            service_observation: None,
        };
        let bound = record.bind_backup(binding.clone()).unwrap();
        assert!(bound.bind_backup(binding.clone()).is_err());
        let applying = bound.next(State::Applying, None).unwrap();
        let recovered = applying.next(State::RecoveryRequired, None).unwrap();
        assert_eq!(recovered.revision, 4);
        assert_eq!(recovered.backup, Some(binding.clone()));
        let mut changed = applying.clone();
        changed.backup = None;
        assert!(changed.validate(Some(&bound)).is_err());
        let mut wrong = binding.clone();
        wrong.plan_sha256 = "c".repeat(64);
        assert!(record.bind_backup(wrong).is_err());
        let mut wrong = binding;
        wrong.scope = "fullRecovery".into();
        assert!(record.bind_backup(wrong).is_err());
        assert!(applying.bind_backup(bound.backup.clone().unwrap()).is_err());
    }

    #[test]
    fn combined_binding_is_atomic_immutable_and_preserves_four_generations() {
        let record = Record::prepared(plan()).unwrap();
        let service = ServiceObservationBinding {
            file_sha256: "c".repeat(64),
            plan_sha256: record.plan.digest(),
            bytes: 100,
            scope: "persistentProcdObservationOnly".into(),
        };
        let binding = BackupBinding {
            manifest_sha256: "b".repeat(64),
            plan_sha256: record.plan.digest(),
            scope: "candidateFilesOnly".into(),
            service_observation: Some(service.clone()),
        };
        let bound = record.bind_backup(binding.clone()).unwrap();
        let applying = bound.next(State::Applying, None).unwrap();
        let recovered = applying.next(State::RecoveryRequired, None).unwrap();
        assert_eq!(recovered.revision, 4);
        assert_eq!(
            recovered.backup.as_ref().unwrap().service_observation,
            Some(service)
        );
        let mut changed = applying.clone();
        changed.backup.as_mut().unwrap().service_observation = None;
        assert!(changed.validate(Some(&bound)).is_err());
        let mut changed = applying;
        changed
            .backup
            .as_mut()
            .unwrap()
            .service_observation
            .as_mut()
            .unwrap()
            .file_sha256 = "d".repeat(64);
        assert!(changed.validate(Some(&bound)).is_err());
        for field in ["fileSha256", "planSha256", "scope", "bytes"] {
            let mut invalid = serde_json::to_value(&binding).unwrap();
            invalid["serviceObservation"][field] = if field == "bytes" {
                serde_json::json!(0)
            } else {
                serde_json::json!("invalid")
            };
            assert!(
                record
                    .bind_backup(serde_json::from_value(invalid).unwrap())
                    .is_err()
            );
        }
    }

    #[test]
    fn legacy_backup_serialization_does_not_gain_service_fields() {
        let record = Record::prepared(plan()).unwrap();
        let raw = serde_json::json!({"manifestSha256":"b".repeat(64),"planSha256":record.plan.digest(),"scope":"candidateFilesOnly"});
        let backup: BackupBinding = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(serde_json::to_value(&backup).unwrap(), raw);
        let bound = record.bind_backup(backup).unwrap();
        let encoded = serde_json::to_vec(&bound).unwrap();
        let decoded: Record = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded.digest(), bound.digest());
        assert!(
            !String::from_utf8(encoded)
                .unwrap()
                .contains("serviceObservation")
        );
    }

    #[test]
    fn legacy_records_keep_their_serialized_digest_without_a_binding() {
        let record = Record::prepared(plan()).unwrap();
        let raw = serde_json::to_value(&record).unwrap();
        assert!(raw.get("backup").is_none());
        let decoded: Record = serde_json::from_value(raw).unwrap();
        assert_eq!(decoded.digest(), record.digest());
        assert_eq!(
            decoded
                .next(State::Applying, None)
                .unwrap()
                .next(State::RecoveryRequired, None)
                .unwrap()
                .revision,
            3
        );
    }

    #[test]
    fn unowned_uncertainty_never_becomes_success_or_retry() {
        let start = Record::prepared(plan()).unwrap();
        assert!(start.next(State::Succeeded, Some("b".repeat(64))).is_err());
        let applying = start.next(State::Applying, None).unwrap();
        assert!(applying.next(State::Succeeded, None).is_err());
        let uncertain = applying.next(State::RecoveryRequired, None).unwrap();
        assert!(
            uncertain
                .next(State::Succeeded, Some("b".repeat(64)))
                .is_err()
        );
        assert!(
            uncertain
                .next(State::RolledBack, Some("a".repeat(64)))
                .is_err()
        );
        for state in [
            State::Prepared,
            State::Applying,
            State::Succeeded,
            State::Cancelled,
        ] {
            assert!(uncertain.next(state, None).is_err());
        }
        applying
            .next(State::Succeeded, Some("b".repeat(64)))
            .unwrap();
    }

    #[test]
    fn changed_plan_missing_history_and_forged_digest_rejected() {
        let start = Record::prepared(plan()).unwrap();
        let next = start.next(State::Applying, None).unwrap();
        assert!(next.validate(None).is_err());
        let mut changed = next.clone();
        changed.plan.package = "other".into();
        assert!(changed.validate(Some(&start)).is_err());
        let mut changed = next;
        changed.previous_digest = Some("b".repeat(64));
        assert!(changed.validate(Some(&start)).is_err());
    }

    #[test]
    fn malformed_and_duplicate_plans_rejected() {
        let mut value = plan();
        value.changes.push(value.changes[0].clone());
        assert!(value.validate().is_err());
        let mut value = plan();
        value.before_fingerprint = "unknown".into();
        assert!(value.validate().is_err());
        let mut value = plan();
        value.changes[0].from_version = Some("1".into());
        assert!(value.validate().is_err());
        let mut value = plan();
        value.package = "../apk".into();
        assert!(value.validate().is_err());
    }

    #[test]
    fn plan_requires_successful_server_preflight_without_other_blockers() {
        use crate::package_preflight::{Change, Intent};
        let mut preview = Preflight {
            schema_version: 1,
            read_only: true,
            can_execute: false,
            intent: Intent {
                action: Action::Install,
                package: "sample".into(),
            },
            catalog_status: "verifiedFrozenIndexes",
            dependency_status: "solved",
            state_fingerprint: Some("a".repeat(64)),
            changes: vec![Change {
                action: "install",
                package: "sample".into(),
                from_version: None,
                to_version: Some("1".into()),
            }],
            blockers: vec!["executionDisabled", "recoveryUnavailable"],
            recovery: "unavailable",
        };
        assert!(Plan::from_preflight(&preview).is_ok());
        preview.blockers.push("coreSystemChange");
        assert!(Plan::from_preflight(&preview).is_err());
        preview.blockers.pop();
        preview.dependency_status = "notEvaluated";
        assert!(Plan::from_preflight(&preview).is_err());
    }
}
