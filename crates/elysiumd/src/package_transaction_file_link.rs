//! The original transaction's immutable reference to one private file journal.
use super::*;
use crate::{
    package_candidate_state::with_state_file,
    package_file_publication::{Phase, Publication, Report},
    package_transaction::fingerprint,
    package_workload::Quiescent,
};
use sha2::{Digest, Sha256};
#[path = "package_transaction_file_finalization.rs"]
mod finalization;

pub(super) const LINK_NAME: &str = "file-publication.json";
const MAX_LINK_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Link {
    schema_version: u8,
    plan_sha256: String,
    admitted_record_sha256: String,
    manifest_sha256: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    boot_recovery: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkEnvelope {
    link: Link,
    sha256: String,
}

impl Link {
    pub(super) fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }
    fn from_prepared(record: &Record, report: &Report) -> io::Result<Self> {
        let source = report
            .release
            .as_ref()
            .ok_or_else(|| invalid("file publication source missing"))?;
        let plan = record.plan.digest();
        let admission = record.digest();
        if record.state != State::Applying
            || record.workload.is_none()
            || report.plan_id != format!("tx-{plan}")
            || report.phase != Phase::Prepared
            || source.admitted_record_sha256 != admission
            || !fingerprint(&report.manifest_sha256)
        {
            return Err(invalid(
                "file publication does not match original admission",
            ));
        }
        Ok(Self {
            schema_version: 1,
            plan_sha256: plan,
            admitted_record_sha256: admission,
            manifest_sha256: report.manifest_sha256.clone(),
            boot_recovery: false,
        })
    }

    fn digest(&self) -> io::Result<String> {
        Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(self)?)))
    }

    fn encode(&self) -> io::Result<Vec<u8>> {
        Ok(serde_json::to_vec(&LinkEnvelope {
            link: self.clone(),
            sha256: self.digest()?,
        })?)
    }

    pub(super) fn read(directory: &File, plan: &Plan, admission: Option<&str>) -> io::Result<Self> {
        with_state_file(directory, LINK_NAME, MAX_LINK_BYTES, |file, size| {
            let metadata = file.metadata()?;
            if metadata.gid() != 0 || metadata.mode() & 0o7777 != 0o600 || size == 0 {
                return Err(invalid("unsafe file publication link"));
            }
            let mut bytes = Vec::with_capacity(size as usize);
            file.take(size + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 != size {
                return Err(invalid("file publication link changed"));
            }
            let envelope: LinkEnvelope = serde_json::from_slice(&bytes)?;
            let link = envelope.link;
            if link.schema_version != 1
                || link.plan_sha256 != plan.digest()
                || admission != Some(link.admitted_record_sha256.as_str())
                || !fingerprint(&link.manifest_sha256)
                || envelope.sha256 != link.digest()?
            {
                return Err(invalid(
                    "file publication link differs from original journal",
                ));
            }
            Ok(link)
        })
    }

    fn verify_publication(&self, report: &Report) -> io::Result<()> {
        if report.manifest_sha256 != self.manifest_sha256
            || report.plan_id != format!("tx-{}", self.plan_sha256)
            || report
                .release
                .as_ref()
                .is_none_or(|release| release.admitted_record_sha256 != self.admitted_record_sha256)
        {
            return Err(invalid(
                "private file journal differs from original transaction",
            ));
        }
        Ok(())
    }
}

impl Store {
    pub(crate) fn bind_file_publication(
        &mut self,
        admitted: &Record,
        publication: &Publication,
    ) -> io::Result<()> {
        self.verify_activation_admission(admitted)?;
        if self.file_link.is_some() {
            return Err(invalid("file publication is already bound"));
        }
        let report = publication.report()?;
        let mut link = Link::from_prepared(admitted, &report)?;
        link.boot_recovery = publication.supports_boot_recovery();
        report
            .release
            .as_ref()
            .ok_or_else(|| invalid("file publication source missing"))?
            .verify_original_accounting(&admitted.plan)?;
        self.persist_file_link(link)
    }

    pub(crate) fn startup_file_recovery_due(&mut self) -> io::Result<bool> {
        self.verified_latest()?;
        if self
            .file_link
            .as_ref()
            .is_none_or(|link| !link.boot_recovery)
        {
            return Ok(false);
        }
        Ok(!self.file_completion_done()?)
    }

    fn persist_file_link(&mut self, link: Link) -> io::Result<()> {
        let result = (|| {
            self.persist_named(
                c".file-publication-pending",
                c"file-publication.json",
                &link.encode()?,
            )?;
            self.file_link = Some(link);
            self.verified_latest()?;
            Ok(())
        })();
        result.inspect_err(|_| self.poisoned = true)
    }

    /// Recovery uses a trusted private target and journal selection. The original
    /// package remains RecoveryRequired until its other state is verified.
    pub(crate) fn restore_bound_file_publication(
        &mut self,
        target: &Path,
        journal: &Path,
    ) -> io::Result<Report> {
        self.restore_file_publication(Some(target), journal, None)
    }

    pub(crate) fn restore_bound_active_file_publication(
        &mut self,
        journal: &Path,
        adapter: &mut dyn crate::package_activation::Service,
    ) -> io::Result<Report> {
        self.restore_file_publication(None, journal, Some(adapter))
    }

    fn restore_file_publication(
        &mut self,
        target: Option<&Path>,
        journal: &Path,
        mut adapter: Option<&mut dyn crate::package_activation::Service>,
    ) -> io::Result<Report> {
        let record = self.verified_latest()?;
        if record.state != State::RecoveryRequired {
            return Err(invalid(
                "file publication recovery requires original pending recovery",
            ));
        }
        let quiescence = Quiescent::observe(&record)?;
        let link = self
            .file_link
            .clone()
            .ok_or_else(|| invalid("original file publication link missing"))?;
        let mut publication = match target {
            Some(target) => {
                Publication::open(target, journal, &record.plan, &link.manifest_sha256)?
            }
            None => Publication::open_active(journal, &record.plan, &link.manifest_sha256)?,
        };
        let report = publication.report()?;
        link.verify_publication(&report)?;
        let source = report
            .release
            .as_ref()
            .ok_or_else(|| invalid("file publication source missing"))?;
        publication.verify_restore_accounting(&record.plan)?;
        quiescence.verify(&record)?;
        if let Some(adapter) = &mut adapter {
            adapter.stop()?;
        }
        publication.restore()?;
        source.verify_original_accounting(&record.plan)?;
        quiescence.verify(&self.verified_latest()?)?;
        if let Some(adapter) = adapter {
            adapter.start("original")?;
            adapter.check_health("original")?;
            publication.verify_restored()?;
            source.verify_original_accounting(&record.plan)?;
            quiescence.verify(&self.verified_latest()?)?;
        }
        publication.report()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        package_file_publication::ReleaseBinding,
        package_preflight::Action,
        package_transaction::{
            BackupBinding, ChangeAction, PlannedChange, ServiceObservationBinding, WorkloadBinding,
        },
    };
    use std::os::unix::fs::PermissionsExt;

    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            let timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let name = format!("elysium-file-link-{}-{timestamp}", std::process::id());
            Self(std::env::temp_dir().join(name))
        }
        fn applying(&self) -> Store {
            let plan = Plan {
                action: Action::Upgrade,
                package: "sample".into(),
                before_fingerprint: "a".repeat(64),
                changes: vec![PlannedChange {
                    action: ChangeAction::Upgrade,
                    package: "sample".into(),
                    from_version: Some("1-r0".into()),
                    to_version: Some("2-r0".into()),
                }],
            };
            let mut store = Store::create(&self.0, plan.clone()).unwrap();
            let bound = store
                .latest()
                .bind_backup(BackupBinding {
                    manifest_sha256: "b".repeat(64),
                    plan_sha256: plan.digest(),
                    scope: "candidateFilesOnly".into(),
                    service_observation: Some(ServiceObservationBinding {
                        file_sha256: "c".repeat(64),
                        plan_sha256: plan.digest(),
                        bytes: 100,
                        scope: "persistentProcdObservationOnly".into(),
                    }),
                })
                .unwrap();
            store.append(bound).unwrap();
            store
                .record_applying_with_workload(
                    &plan.before_fingerprint,
                    WorkloadBinding {
                        schema_version: 1,
                        plan_sha256: plan.digest(),
                        run_id: "d".repeat(64),
                        boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
                        cgroup_device: 28,
                        cgroup_inode: 42,
                    },
                )
                .unwrap();
            store
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn report(record: &Record) -> Report {
        Report {
            schema_version: 1,
            scope: "privateOrdinaryFilePublication",
            plan_id: format!("tx-{}", record.plan.digest()),
            manifest_sha256: "e".repeat(64),
            phase: Phase::Prepared,
            files: 1,
            read_only: true,
            can_execute: false,
            release: Some(ReleaseBinding {
                admitted_record_sha256: record.digest(),
                artifact_sha256: "f".repeat(64),
                installed_database_sha256: "1".repeat(64),
                candidate_database_sha256: "2".repeat(64),
                accounting: None,
            }),
        }
    }
    #[test]
    fn completion_is_terminal_bound_durable_and_idempotent() {
        let fixture = Fixture::new();
        let mut store = fixture.applying();
        let admitted = store.latest().clone();
        let manifest = report(&admitted).manifest_sha256;
        store
            .persist_file_link(Link::from_prepared(&admitted, &report(&admitted)).unwrap())
            .unwrap();
        assert!(store.publish_file_completion(&admitted, &manifest).is_err());
        assert!(!fixture.0.join(COMPLETE_NAME).exists());
        let terminal = admitted
            .next(State::Succeeded, Some("9".repeat(64)))
            .unwrap();
        store.append(terminal.clone()).unwrap();
        assert!(store.file_completion_pending().unwrap());
        assert!(
            store
                .publish_file_completion(&terminal, &"8".repeat(64))
                .is_err()
        );
        assert!(!fixture.0.join(COMPLETE_NAME).exists());
        store.publish_file_completion(&terminal, &manifest).unwrap();
        let path = fixture.0.join(COMPLETE_NAME);
        let bytes = fs::read(&path).unwrap();
        let inode = fs::metadata(&path).unwrap().ino();
        store.publish_file_completion(&terminal, &manifest).unwrap();
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
        assert!(!store.file_completion_pending().unwrap());
        drop(store);
        let mut store = Store::open(&fixture.0).unwrap();
        assert!(store.file_completion_done().unwrap());
        assert_eq!(store.latest(), &terminal);
    }
    #[test]
    fn completion_tampering_is_refused_and_removal_reopens_the_completion_gate() {
        for kind in ["hash", "mode", "removed"] {
            let fixture = Fixture::new();
            let mut store = fixture.applying();
            let admitted = store.latest().clone();
            let manifest = report(&admitted).manifest_sha256;
            store
                .persist_file_link(Link::from_prepared(&admitted, &report(&admitted)).unwrap())
                .unwrap();
            let terminal = admitted
                .next(
                    State::RolledBack,
                    Some(admitted.plan.before_fingerprint.clone()),
                )
                .unwrap();
            store.append(terminal.clone()).unwrap();
            store.publish_file_completion(&terminal, &manifest).unwrap();
            let path = fixture.0.join(COMPLETE_NAME);
            match kind {
                "hash" => fs::write(&path, b"{}").unwrap(),
                "mode" => fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap(),
                _ => fs::remove_file(&path).unwrap(),
            }
            assert!(store.verified_latest().is_err(), "{kind}");
            drop(store);
            if kind == "removed" {
                assert!(
                    Store::open(&fixture.0)
                        .unwrap()
                        .file_completion_pending()
                        .unwrap()
                );
            } else {
                assert!(Store::open(&fixture.0).is_err(), "{kind}");
            }
        }
    }
    #[test]
    fn immutable_file_link_survives_reopen_and_tracks_the_original_applying_record() {
        let fixture = Fixture::new();
        let mut store = fixture.applying();
        let admitted = store.latest().clone();
        let expected = Link::from_prepared(&admitted, &report(&admitted)).unwrap();
        store.persist_file_link(expected.clone()).unwrap();
        assert_eq!(store.verified_latest().unwrap(), admitted);
        drop(store);
        let mut reopened = Store::open(&fixture.0).unwrap();
        assert_eq!(reopened.file_link, Some(expected.clone()));
        reopened
            .append(admitted.next(State::RecoveryRequired, None).unwrap())
            .unwrap();
        drop(reopened);
        let mut reopened = Store::open(&fixture.0).unwrap();
        assert_eq!(reopened.latest().state, State::RecoveryRequired);
        assert_eq!(reopened.file_link, Some(expected));
        assert!(!reopened.startup_file_recovery_due().unwrap());
    }
    #[test]
    fn wrong_history_and_already_applied_reports_cannot_form_a_link() {
        let fixture = Fixture::new();
        let store = fixture.applying();
        let record = store.latest();
        let mut report = report(record);
        report.phase = Phase::Applied;
        assert!(Link::from_prepared(record, &report).is_err());
        report.phase = Phase::Prepared;
        report.release.as_mut().unwrap().admitted_record_sha256 = "9".repeat(64);
        assert!(Link::from_prepared(record, &report).is_err());
    }
    #[test]
    fn corrupted_link_and_unfinished_publication_refuse_history_reopen() {
        for kind in ["hash", "mode", "otherAdmission", "unfinished"] {
            let fixture = Fixture::new();
            let mut store = fixture.applying();
            let admitted = store.latest().clone();
            let mut link = Link::from_prepared(&admitted, &report(&admitted)).unwrap();
            store.persist_file_link(link.clone()).unwrap();
            drop(store);
            let path = fixture.0.join(LINK_NAME);
            match kind {
                "hash" => fs::write(&path, b"{}").unwrap(),
                "mode" => fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap(),
                "otherAdmission" => {
                    link.admitted_record_sha256 = "9".repeat(64);
                    fs::write(&path, link.encode().unwrap()).unwrap();
                }
                _ => fs::write(fixture.0.join(".file-publication-pending"), b"unfinished").unwrap(),
            }
            assert!(Store::open(&fixture.0).is_err(), "{kind}");
        }
    }
    #[test]
    fn a_live_store_rejects_link_replacement_and_removal() {
        for replace in [true, false] {
            let fixture = Fixture::new();
            let mut store = fixture.applying();
            let admitted = store.latest().clone();
            let mut link = Link::from_prepared(&admitted, &report(&admitted)).unwrap();
            store.persist_file_link(link.clone()).unwrap();
            if replace {
                link.manifest_sha256 = "8".repeat(64);
                fs::write(fixture.0.join(LINK_NAME), link.encode().unwrap()).unwrap();
            } else {
                fs::remove_file(fixture.0.join(LINK_NAME)).unwrap();
            }
            assert!(store.verified_latest().is_err());
        }
    }
}
