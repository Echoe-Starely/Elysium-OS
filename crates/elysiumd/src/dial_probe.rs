//! One temporary second PPPoE login. No credentials or network configuration
//! cross the API. The network service, not the requesting browser, owns its lifetime.
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, MutexGuard};

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub(crate) use linux::{reachable, recover_rule, session_identity};

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum Phase {
    #[default]
    Idle,
    Preparing,
    Baseline,
    Dialing,
    Checking,
    Combined,
    Restoring,
    Finished,
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum Outcome {
    #[default]
    Pending,
    Verified,
    Rejected,
    Displaced,
    Cancelled,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Rates {
    download_mbps: f64,
    upload_mbps: f64,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeStatus {
    id: u64,
    stable_hardware_id: String,
    phase: Phase,
    speed_test: bool,
    outcome: Outcome,
    primary_ip: Option<Ipv4Addr>,
    secondary_ip: Option<Ipv4Addr>,
    primary_online: bool,
    restored: bool,
    single: Option<Rates>,
    dual: Option<Rates>,
    speed_error: bool,
    #[serde(default)]
    permit_seconds: u64,
}

#[derive(Debug, Default)]
struct State {
    view: ProbeStatus,
    cancelled: bool,
    #[cfg(target_os = "linux")]
    grant: Option<linux::Grant>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Probe(Arc<Mutex<State>>);

impl Probe {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn active(&self) -> bool {
        !matches!(self.state().view.phase, Phase::Idle | Phase::Finished)
    }

    pub fn status(&self, cancel: Option<u64>) -> Result<ProbeStatus, String> {
        let mut state = self.state();
        if let Some(id) = cancel {
            if id == 0 || state.view.id != id {
                return Err("this dial test is no longer active".into());
            }
            if !matches!(state.view.phase, Phase::Finished | Phase::Restoring) {
                state.cancelled = true;
            }
        }
        #[cfg(target_os = "linux")]
        {
            state.view.permit_seconds = state.grant.as_ref().map_or(0, linux::Grant::remaining);
        }
        Ok(state.view.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancellation_is_scoped_and_exclusion_lasts_until_cleanup() {
        let job = Probe::default();
        assert!(!job.active());
        assert!(job.status(Some(0)).is_err());
        job.state().view = ProbeStatus {
            id: 101,
            phase: Phase::Dialing,
            ..Default::default()
        };
        assert!(job.active());
        assert!(job.status(Some(100)).is_err());
        assert!(!job.state().cancelled);
        job.clone().status(Some(101)).unwrap();
        assert!(job.state().cancelled);
        job.state().view.phase = Phase::Restoring;
        assert!(job.active());
        job.state().view.phase = Phase::Finished;
        assert!(!job.active());
    }

    #[test]
    fn only_the_saved_sole_wan_can_supply_credentials() {
        use crate::uplink_settings::SavedNetwork;
        let wan = "config interface 'wan'\n option proto 'pppoe'\n option device 'eth0'\n option username 'a'\n option password 'b'\n";
        assert_eq!(
            SavedNetwork::fixture(wan).probe_login("eth0").unwrap(),
            ("a", "b")
        );
        assert!(SavedNetwork::fixture(wan).probe_login("eth2").is_err());
        assert!(
            SavedNetwork::fixture(&wan.repeat(2))
                .probe_login("eth0")
                .is_err()
        );
        assert!(
            SavedNetwork::fixture(&wan.replace("pppoe", "dhcp"))
                .probe_login("eth0")
                .is_err()
        );
        let json = serde_json::to_value(ProbeStatus::default()).unwrap();
        assert_eq!(json["phase"], "idle");
        assert_eq!(json["permitSeconds"], 0);
        for field in ["password", "username", "device", "command"] {
            assert!(json.get(field).is_none());
        }
    }
}
