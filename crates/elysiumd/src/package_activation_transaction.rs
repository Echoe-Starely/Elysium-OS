//! Durable binding between the original owned candidate and its joint release.
use super::{Activation, Outcome, RpcdRelease, Service, State, apk, check_release};
use crate::{
    package_candidate_state::with_state_file,
    package_native_lock::NativeApkLock,
    package_transaction::{Record, State as JournalState, fingerprint},
    package_transaction_store::Store,
    package_workload::Quiescent,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::{self, Read},
    os::unix::fs::MetadataExt,
};

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    pub(super) admitted: Record,
    original: String,
    candidate: String,
    original_apk: String,
    candidate_apk: String,
    executable_sha256: String,
    module_sha256: String,
    pub(super) finalized: bool,
}

impl Binding {
    pub(super) fn capture(release: &RpcdRelease, state: &State) -> io::Result<Self> {
        let apk = state
            .apk
            .as_ref()
            .ok_or_else(|| invalid("joint APK binding missing"))?;
        Ok(Self {
            admitted: release.admitted.clone(),
            original: state.active.clone(),
            candidate: release.id.clone(),
            original_apk: apk.active.clone(),
            candidate_apk: apk
                .pending
                .clone()
                .ok_or_else(|| invalid("candidate APK binding missing"))?,
            executable_sha256: release.executable.sha256.clone(),
            module_sha256: release.module.sha256.clone(),
            finalized: false,
        })
    }

    pub(super) fn validate(&self, state: &State) -> io::Result<()> {
        check_release(&self.original)?;
        if ![
            &self.candidate,
            &self.original_apk,
            &self.candidate_apk,
            &self.executable_sha256,
            &self.module_sha256,
        ]
        .into_iter()
        .all(|value| fingerprint(value))
            || self.original == self.candidate
            || self.original_apk == self.candidate_apk
            || self.admitted.state != JournalState::Applying
            || self.admitted.workload.is_none()
        {
            return Err(invalid("invalid release transaction binding"));
        }
        self.admitted.plan.validate().map_err(invalid)?;
        let apk = state
            .apk
            .as_ref()
            .ok_or_else(|| invalid("release transaction lacks APK selection"))?;
        let selected = if state.active == self.original {
            &self.original_apk
        } else if state.active == self.candidate {
            &self.candidate_apk
        } else {
            return Err(invalid("release transaction selection differs"));
        };
        if apk.active != *selected
            || (state.pending.is_some()
                && (state.active != self.original
                    || state.pending.as_ref() != Some(&self.candidate)
                    || apk.pending.as_ref() != Some(&self.candidate_apk)
                    || self.finalized))
        {
            return Err(invalid("release transaction APK selection differs"));
        }
        Ok(())
    }
}

impl Activation {
    /// The original journal lock is retained before selecting any live state.
    /// A terminal transaction cannot reuse its exported candidate release.
    pub fn switch_rpcd_transaction(
        &self,
        candidate: &RpcdRelease,
        journal: &mut Store,
        service: &mut impl Service,
    ) -> io::Result<Outcome> {
        journal.verify_activation_admission(&candidate.admitted)?;
        let update = candidate
            .apk
            .as_ref()
            .ok_or_else(|| invalid("original APK update missing"))?;
        self.switch_rpcd_selected(candidate, service, Some(update), true)
    }

    /// Identity for opening a journal under the service's configured root.
    /// The returned digest grants no authority to execute or finalize anything.
    pub fn transaction_plan_sha256(&self) -> io::Result<String> {
        Ok(self
            .read()?
            .transaction
            .ok_or_else(|| invalid("release transaction missing"))?
            .admitted
            .plan
            .digest())
    }

    pub(crate) fn unfinished_transaction_id(&self) -> io::Result<Option<String>> {
        Ok(self
            .read()?
            .transaction
            .filter(|binding| !binding.finalized)
            .map(|binding| format!("tx-{}", binding.admitted.plan.digest())))
    }

    pub(crate) fn validate_managed_rpcd_selection(&self) -> io::Result<()> {
        let state = self.read()?;
        match (&state.apk, &state.transaction) {
            (None, None) if state.active == "original" && state.pending.is_none() => return Ok(()),
            (Some(apk), Some(_)) => {
                for hash in std::iter::once(&apk.active).chain(apk.pending.iter()) {
                    if apk::Snapshot::load(&self.dir, hash)?.has_socket_migration() {
                        return Err(invalid(
                            "managed rpcd cannot adopt a deferred migration snapshot",
                        ));
                    }
                }
            }
            _ => {
                return Err(invalid(
                    "managed rpcd requires a native transaction selection",
                ));
            }
        }
        Ok(())
    }

    /// Call after switching or starting the committed service. Pending recovery
    /// must finish first. Both locks remain held through health checks and append.
    /// A crash after append is handled by verifying the identical terminal record.
    pub fn finalize_transaction(
        &self,
        journal: &mut Store,
        service: &mut impl Service,
    ) -> io::Result<JournalState> {
        let mut state = self.read()?;
        if state.pending.is_some() {
            return Err(invalid(
                "pending service recovery must finish before finalization",
            ));
        }
        let binding = state
            .transaction
            .as_ref()
            .ok_or_else(|| invalid("release transaction missing"))?;
        let native = NativeApkLock::acquire()?;
        let proof = Quiescent::observe(&binding.admitted)?;
        // The frozen artifacts remain verifiable even when the original was restored.
        for (name, expected) in [
            (
                format!("rpcd-{}", binding.candidate),
                &binding.executable_sha256,
            ),
            (
                format!("ucode-{}.so", binding.candidate),
                &binding.module_sha256,
            ),
        ] {
            with_state_file(&self.dir, &name, 8 * 1024 * 1024, |file, _| {
                if file.metadata()?.mode() & 0o7777 != 0o500 {
                    return Err(invalid("release artifact mode changed"));
                }
                let mut bytes = Vec::new();
                file.take(8 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
                if format!("{:x}", Sha256::digest(bytes)) != *expected {
                    return Err(invalid("release artifact hash changed"));
                }
                Ok(())
            })?;
        }
        let selected = state
            .apk
            .as_ref()
            .ok_or_else(|| invalid("APK selection missing"))?;
        let snapshot = apk::Snapshot::load(&self.dir, &selected.active)?;
        let verify_native = || {
            native.validate()?;
            if !snapshot.matches_committed(&apk::Snapshot::current()?) {
                return Err(invalid("selected APK state differs during finalization"));
            }
            Ok(())
        };
        verify_native()?;
        service.check_health(&state.active)?;
        verify_native()?;
        let after = crate::package_preflight::activation_state().map_err(invalid)?;
        let outcome = if state.active == binding.candidate {
            JournalState::Succeeded
        } else {
            JournalState::RolledBack
        };
        journal.finalize_activation(&binding.admitted, outcome, after, &proof)?;
        native.validate()?;
        state
            .transaction
            .as_mut()
            .expect("checked transaction binding")
            .finalized = true;
        self.write(&state)?;
        Ok(outcome)
    }
}
