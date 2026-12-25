//! Authenticated update observation. These records never authorize an installation.
use crate::contract::SnapshotSource;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum Slot {
    #[serde(rename = "system")]
    System,
    A,
    B,
}
#[cfg(any(target_os = "linux", test))]
impl Slot {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "A" => Some(Self::A),
            "B" => Some(Self::B),
            "system" => Some(Self::System),
            _ => None,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Phase {
    Unsupported,
    Idle,
    Preparing,
    Interrupted,
    Prepared,
    AwaitingBoot,
    Trial,
    Confirmed,
    Inconsistent,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Environment {
    Preview,
    DevelopmentAb,
    SingleSystem,
    Unsupported,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Installed {
    pub version: String,
    /// Decimal string preserves every u64 value in browser JSON.
    pub release_counter: String,
    pub slot: Slot,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Operation {
    pub version: String,
    pub release_counter: String,
    pub source_slot: Slot,
    pub candidate_slot: Slot,
    pub recorded_phase: String,
    pub manifest_sha256: String,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub schema_version: u8,
    pub source: SnapshotSource,
    pub observed_at_epoch_seconds: u64,
    pub read_only: bool,
    pub write_enabled: bool,
    pub available: bool,
    pub environment: Environment,
    pub phase: Phase,
    pub busy: bool,
    pub current: Option<Installed>,
    pub operation: Option<Operation>,
    pub issues: Vec<&'static str>,
}
impl Snapshot {
    pub fn unavailable(
        source: SnapshotSource,
        observed: u64,
        preview: bool,
        issue: &'static str,
    ) -> Self {
        Self {
            schema_version: 1,
            source,
            observed_at_epoch_seconds: observed,
            read_only: true,
            write_enabled: false,
            available: false,
            environment: if preview {
                Environment::Preview
            } else {
                Environment::Unsupported
            },
            phase: Phase::Unsupported,
            busy: false,
            current: None,
            operation: None,
            issues: vec![issue],
        }
    }
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn observed(
        observed: u64,
        current: Installed,
        pending: Option<Operation>,
        prepared: Option<Operation>,
        busy: bool,
    ) -> Self {
        let mut value = Self {
            schema_version: 1,
            source: SnapshotSource::Openwrt,
            observed_at_epoch_seconds: observed,
            read_only: true,
            write_enabled: false,
            available: true,
            environment: if current.slot == Slot::System { Environment::SingleSystem } else { Environment::DevelopmentAb },
            phase: Phase::Idle,
            busy,
            current: Some(current.clone()),
            operation: None,
            issues: vec![],
        };
        let newer_preparation = prepared.as_ref().is_some_and(|record| {
            let target_matches = if current.slot == Slot::System {
                record.candidate_slot == Slot::System
            } else {
                record.candidate_slot != current.slot && record.candidate_slot != Slot::System
            };
            record.source_slot == current.slot
                && target_matches
                && record
                    .release_counter
                    .parse::<u64>()
                    .ok()
                    .zip(current.release_counter.parse::<u64>().ok())
                    .is_some_and(|(target, installed)| target > installed)
        });
        if let Some(pending) = pending.filter(|_| !newer_preparation) {
            if pending.candidate_slot != current.slot
                || pending.version != current.version
                || pending.release_counter != current.release_counter
            {
                value.phase = Phase::Inconsistent;
                value.issues.push("recordMismatch");
            } else {
                value.phase = match pending.recorded_phase.as_str() {
                    "confirmed" => Phase::Confirmed,
                    "prepared" => Phase::Trial,
                    _ => Phase::Inconsistent,
                };
                if value.phase == Phase::Inconsistent {
                    value.issues.push("recordMismatch");
                }
            }
            value.operation = Some(pending);
            return value;
        }
        if let Some(prepared) = prepared {
            if !newer_preparation {
                value.phase = Phase::Inconsistent;
                value.issues.push("recordMismatch");
            } else {
                value.phase = match prepared.recorded_phase.as_str() {
                    "preparing" if busy => Phase::Preparing,
                    "preparing" => {
                        value.issues.push("preparationInterrupted");
                        Phase::Interrupted
                    }
                    "prepared" => Phase::Prepared,
                    "armed" => {
                        value.issues.push("bootOutcomeNotObserved");
                        Phase::AwaitingBoot
                    }
                    _ => {
                        value.issues.push("recordMismatch");
                        Phase::Inconsistent
                    }
                };
            }
            value.operation = Some(prepared);
        }
        value
    }
}
pub fn snapshot(source: crate::provider::RuntimeSource) -> Result<Snapshot, &'static str> {
    let observed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "clock_unavailable")?
        .as_secs();
    if source == crate::provider::RuntimeSource::Mock {
        return Ok(Snapshot::unavailable(
            SnapshotSource::Mock,
            observed,
            true,
            "previewHasNoSystemSlots",
        ));
    }
    if std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return Ok(Snapshot::unavailable(
            SnapshotSource::Openwrt,
            observed,
            false,
            "liveSourceRequired",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        crate::system_update_install::status_snapshot(observed)
            .map_err(|_| "system_update_state_unavailable")
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(Snapshot::unavailable(
            SnapshotSource::Openwrt,
            observed,
            false,
            "platformUnsupported",
        ))
    }
}
#[cfg(any(target_os = "linux", test))]
pub(crate) fn valid_version(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn current(slot: Slot) -> Installed {
        Installed {
            version: if slot == Slot::A {
                "0.1.0-r1042"
            } else {
                "0.1.0-r1044"
            }
            .into(),
            release_counter: if slot == Slot::A {
                "1042"
            } else {
                "18446744073709551615"
            }
            .into(),
            slot,
        }
    }
    fn operation(phase: &str) -> Operation {
        Operation {
            version: "0.1.0-r1044".into(),
            release_counter: "18446744073709551615".into(),
            source_slot: Slot::A,
            candidate_slot: Slot::B,
            recorded_phase: phase.into(),
            manifest_sha256: "a".repeat(64),
        }
    }
    #[test]
    fn observed_states_distinguish_busy_interruption_trial_and_confirmation() {
        for (phase, busy, expected) in [
            ("preparing", true, Phase::Preparing),
            ("preparing", false, Phase::Interrupted),
            ("prepared", false, Phase::Prepared),
            ("armed", false, Phase::AwaitingBoot),
        ] {
            let s = Snapshot::observed(0, current(Slot::A), None, Some(operation(phase)), busy);
            assert_eq!(s.phase, expected);
            assert!(!s.write_enabled);
        }
        assert_eq!(
            Snapshot::observed(0, current(Slot::B), Some(operation("prepared")), None, true).phase,
            Phase::Trial
        );
        assert_eq!(
            Snapshot::observed(
                0,
                current(Slot::B),
                Some(operation("confirmed")),
                None,
                false
            )
            .phase,
            Phase::Confirmed
        );
        assert_eq!(
            Snapshot::observed(
                0,
                current(Slot::A),
                Some(operation("confirmed")),
                None,
                false
            )
            .phase,
            Phase::Inconsistent
        );
    }
    #[test]
    fn armed_record_does_not_invent_rollback_or_confirmed_boot_selection() {
        let s = Snapshot::observed(0, current(Slot::A), None, Some(operation("armed")), false);
        assert_eq!(s.phase, Phase::AwaitingBoot);
        assert_eq!(s.issues, ["bootOutcomeNotObserved"]);
        assert!(!s.write_enabled && s.read_only);
    }
    #[test]
    fn public_snapshot_retains_exact_counter_and_no_private_configuration() {
        let s = Snapshot::observed(
            0,
            current(Slot::B),
            Some(operation("confirmed")),
            None,
            false,
        );
        let json = serde_json::to_value(s).unwrap();
        assert_eq!(json["current"]["releaseCounter"], "18446744073709551615");
        for key in [
            "configurationSha256",
            "publicKey",
            "credential",
            "path",
            "diskGuid",
        ] {
            assert!(!json.to_string().contains(key));
        }
        assert!(valid_version("0.1.0-r1044"));
        assert!(!valid_version("../bad"));
        assert_eq!(Slot::parse("B"), Some(Slot::B));
        assert_eq!(Slot::parse("C"), None);
    }
    #[test]
    fn subsequent_update_is_not_hidden_by_previous_confirmation() {
        let mut installed = current(Slot::B);
        installed.release_counter = "1044".into();
        let mut old = operation("confirmed");
        old.release_counter = "1044".into();
        let mut next = operation("preparing");
        next.source_slot = Slot::B;
        next.candidate_slot = Slot::A;
        next.version = "0.1.0-r1045".into();
        next.release_counter = "1045".into();
        let status = Snapshot::observed(0, installed, Some(old), Some(next), true);
        assert_eq!(status.phase, Phase::Preparing);
        assert_eq!(status.operation.unwrap().release_counter, "1045");
    }
    #[test]
    fn single_root_observes_target_counter_before_and_after_the_ram_boot() {
        let mut installed=current(Slot::System);
        installed.release_counter="1192".into();
        let mut next=operation("armed");
        next.source_slot=Slot::System;
        next.candidate_slot=Slot::System;
        next.version="0.1.0-r1193".into();
        next.release_counter="1193".into();
        let status=Snapshot::observed(0,installed.clone(),None,Some(next.clone()),false);
        assert_eq!(status.phase,Phase::AwaitingBoot);
        next.recorded_phase="confirmed".into();
        installed.version=next.version.clone();
        installed.release_counter=next.release_counter.clone();
        let status=Snapshot::observed(0,installed,Some(next),None,false);
        assert_eq!(status.phase,Phase::Confirmed);
    }
}
