//! The original terminal decision precedes irreversible file cleanup.
use super::*;
use crate::package_file_publication::Finalized;

impl Store {
    fn file_admission(&mut self) -> io::Result<(Record, Link)> {
        let current = self.verified_latest()?;
        let link = self
            .file_link
            .clone()
            .ok_or_else(|| invalid("original file link missing"))?;
        let admitted = Record::prepared(current.plan.clone())
            .map_err(invalid)?
            .bind_backup(
                current
                    .backup
                    .clone()
                    .ok_or_else(|| invalid("original file backup missing"))?,
            )
            .map_err(invalid)?
            .applying_with_workload(
                current
                    .workload
                    .clone()
                    .ok_or_else(|| invalid("original file workload missing"))?,
            )
            .map_err(invalid)?;
        if admitted.digest() != link.admitted_record_sha256 {
            return Err(invalid("file admission differs from original history"));
        }
        Ok((admitted, link))
    }

    pub(crate) fn finalize_bound_file_publication(
        &mut self,
        publication: &mut Publication,
        adapter: &mut impl crate::package_activation::Service,
    ) -> io::Result<Finalized> {
        let current = self.verified_latest()?;
        let (admitted, link) = self.file_admission()?;
        link.verify_publication(&publication.report()?)?;
        let state = match current.state {
            State::Succeeded | State::RolledBack => current.state,
            State::Applying if publication.live_application() => State::Succeeded,
            State::Applying | State::RecoveryRequired
                if publication.report()?.phase == Phase::Restored =>
            {
                State::RolledBack
            }
            _ => {
                return Err(invalid(
                    "file finalization requires the original application or verified restoration",
                ));
            }
        };
        let after = state == State::Succeeded;
        publication.verify_finalizable(after)?;
        let proof = Quiescent::observe(&current)?;
        let fingerprint = crate::package_preflight::activation_state().map_err(invalid)?;
        if (!after && fingerprint != current.plan.before_fingerprint)
            || (current
                .after_fingerprint
                .as_ref()
                .is_some_and(|f| f != &fingerprint))
        {
            return Err(invalid("file finalization fingerprint differs"));
        }
        adapter.check_health(&publication.selected_release(after)?)?;
        publication.verify_finalizable(after)?;
        if crate::package_preflight::activation_state().map_err(invalid)? != fingerprint {
            return Err(invalid("package state changed during final health check"));
        }
        proof.verify(&current)?;
        self.finalize_activation(&admitted, state, fingerprint, &proof)?;
        let terminal = self.verified_latest()?;
        if after {
            publication.commit_terminal(&terminal)?;
        } else {
            publication.verify_restored()?;
        }
        self.publish_file_completion(&terminal, &link.manifest_sha256)?;
        proof.verify(&terminal)?;
        Ok(Finalized {
            record: terminal,
            publication: publication.report()?,
            rollback_cause: None,
        })
    }

    pub(crate) fn finish_bound_active_files(
        &mut self,
        journal: &Path,
        adapter: &mut impl crate::package_activation::Service,
        after_reboot: bool,
    ) -> io::Result<Finalized> {
        let mut current = self.verified_latest()?;
        let (_, link) = self.file_admission()?;
        let mut publication = if after_reboot {
            if !link.boot_recovery {
                return Err(invalid(
                    "original transaction is not registered for boot recovery",
                ));
            }
            let proof = Quiescent::after_reboot(&current)?;
            let publication = Publication::open_active_after_reboot(
                journal,
                &current.plan,
                &link.manifest_sha256,
            )?;
            link.verify_publication(&publication.report()?)?;
            if current.state == State::Applying {
                self.reconcile_quiescent(&proof)?;
                current = self.verified_latest()?;
            }
            publication
        } else {
            Publication::open_active(journal, &current.plan, &link.manifest_sha256)?
        };
        link.verify_publication(&publication.report()?)?;
        if current.state == State::RecoveryRequired {
            publication.verify_restore_accounting(&current.plan)?;
            adapter.stop()?;
            publication.restore()?;
            publication
                .report()?
                .release
                .as_ref()
                .ok_or_else(|| invalid("original file source missing"))?
                .verify_original_accounting(&current.plan)?;
            adapter.start("original")?;
        } else if matches!(current.state, State::Succeeded | State::RolledBack) {
            let after = current.state == State::Succeeded;
            publication.verify_finalizable(after)?;
            adapter.stop()?;
            adapter.start(&publication.selected_release(after)?)?;
        } else {
            return Err(invalid("file completion requires reconciled history"));
        }
        self.finalize_bound_file_publication(&mut publication, adapter)
    }
}
