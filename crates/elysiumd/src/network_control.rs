use crate::contract::PortRole;
use crate::dial_probe::{Probe, ProbeStatus};
use crate::home_network::{HomeNetworkSettings, HomeNetworkSnapshot, HomeNetworkSource};
use crate::network_access::{NetworkAccessSettings, NetworkAccessSnapshot};
use crate::network_ports::{
    DetectedPhysicalPort, RoleSelection, default_role_plan, validate_single_wan_execution_plan,
    validate_user_role_plan,
};
use crate::network_role_executor::{
    ApplyNetworkRoleCandidate, NetworkRoleExecutor, NetworkRoleExecutorError,
    OpenWrtHomeNetworkSystemAdapter, OpenWrtMultiUplinkSystemAdapter,
    OpenWrtNetworkAccessSystemAdapter, OpenWrtNetworkSystemAdapter,
};
use crate::network_role_pending_store::{
    NetworkConfigurationKind, PendingNetworkRolePlan, PendingNetworkRolePlanStore,
    PendingNetworkRolePlanStoreError,
};
use crate::network_role_store::NetworkRoleStore;
use crate::network_role_supervisor::{
    SystemNetworkRoleSupervisorRuntime, supervise_network_role_transaction,
};
use crate::network_role_transaction::{NetworkRoleTransaction, NetworkRoleTransactionState};
use crate::network_role_transaction_store::NetworkRoleTransactionStoreError;
use crate::openwrt_home_network_candidate::OpenWrtHomeNetworkCandidateRenderer;
use crate::openwrt_multi_uplink_candidate::OpenWrtMultiUplinkCandidateRenderer;
use crate::openwrt_multi_uplink_plan::{
    HealthCheckProfile, MultiUplinkPolicy, OpenWrtMultiUplinkPlan, WeightedUplink,
};
use crate::openwrt_multi_uplink_transaction::OpenWrtMultiUplinkConfigBundle;
use crate::openwrt_network_access_candidate::OpenWrtNetworkAccessCandidateRenderer;
use crate::openwrt_network_candidate::OpenWrtNetworkCandidateRenderer;
use crate::openwrt_network_plan::OpenWrtNetworkRolePlan;
use crate::openwrt_single_wan_transaction::OpenWrtSingleWanSystemAdapter;
use crate::provider::RuntimeSource;
use crate::uplink_runtime::{
    OpenWrtUplinkRuntime, UplinkConnectionKind, UplinkReconnectTracker, UplinkRuntimeSnapshot,
};
use crate::uplink_settings::SavedNetwork;
use serde::{Deserialize, Serialize};
use std::fmt;
#[cfg(unix)]
use std::io;
use std::net::Ipv4Addr;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_SOCKET_PATH: &str = "/var/run/elysium/network-control.sock";
pub const DEFAULT_JOURNAL_DIRECTORY: &str = "/etc/elysium/network-transaction.d";
pub const DEFAULT_SNAPSHOT_DIRECTORY: &str = "/etc/elysium/network-config-snapshot.d";
pub const DEFAULT_ROLE_DIRECTORY: &str = "/etc/elysium/network-role-state.d";
pub const DEFAULT_PENDING_PATH: &str = "/etc/elysium/network-role-pending.json";
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;

#[cfg(target_os = "linux")]
mod legacy;
#[cfg(any(target_os = "linux", test))]
mod secondary;

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "camelCase", deny_unknown_fields)]
pub enum NetworkControlRequest {
    Status,
    UplinkStatus,
    ProbeStatus,
    StartProbe {
        #[serde(rename = "stableHardwareId")]
        stable_hardware_id: String,
        #[serde(rename = "speedTest")]
        speed_test: bool,
    },
    CancelProbe {
        id: u64,
    },
    HomeNetworkStatus,
    NetworkAccessStatus,
    ReconnectUplink {
        #[serde(rename = "stableHardwareId")]
        stable_hardware_id: String,
    },
    Apply {
        #[serde(default, rename = "saveImmediately")]
        save_immediately: bool,
        #[serde(rename = "transactionId")]
        transaction_id: String,
        #[serde(rename = "confirmationWindowSeconds")]
        confirmation_window_seconds: u64,
        roles: Vec<RequestedRole>,
        #[serde(default)]
        profile: Option<RequestedUplinkConnectionProfile>,
    },
    ApplyUplinks {
        #[serde(default, rename = "saveImmediately")]
        save_immediately: bool,
        #[serde(rename = "transactionId")]
        transaction_id: String,
        #[serde(rename = "confirmationWindowSeconds")]
        confirmation_window_seconds: u64,
        roles: Vec<RequestedRole>,
        policy: RequestedMultiUplinkPolicy,
        connections: Vec<RequestedUplinkConnectionProfile>,
    },
    ApplyConnection {
        #[serde(default, rename = "saveImmediately")]
        save_immediately: bool,
        #[serde(rename = "transactionId")]
        transaction_id: String,
        #[serde(rename = "confirmationWindowSeconds")]
        confirmation_window_seconds: u64,
        profile: RequestedUplinkConnectionProfile,
    },
    ApplyHomeNetwork {
        #[serde(default, rename = "saveImmediately")]
        save_immediately: bool,
        #[serde(rename = "transactionId")]
        transaction_id: String,
        #[serde(rename = "confirmationWindowSeconds")]
        confirmation_window_seconds: u64,
        settings: HomeNetworkSettings,
    },
    ApplyNetworkAccess {
        #[serde(default, rename = "saveImmediately")]
        save_immediately: bool,
        #[serde(rename = "transactionId")]
        transaction_id: String,
        #[serde(rename = "confirmationWindowSeconds")]
        confirmation_window_seconds: u64,
        settings: NetworkAccessSettings,
    },
    Confirm {
        #[serde(rename = "transactionId")]
        transaction_id: String,
    },
    Undo {
        #[serde(rename = "transactionId")]
        transaction_id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestedRole {
    pub stable_hardware_id: String,
    pub role: PortRole,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "camelCase", deny_unknown_fields)]
pub enum RequestedMultiUplinkPolicy {
    Failover {
        #[serde(rename = "orderedStableHardwareIds")]
        ordered_stable_hardware_ids: Vec<String>,
    },
    LoadBalance {
        uplinks: Vec<RequestedWeightedUplink>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestedWeightedUplink {
    pub stable_hardware_id: String,
    pub weight: u16,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestedUplinkConnectionProfile {
    pub stable_hardware_id: String,
    pub connection: RequestedUplinkConnection,
}

impl fmt::Debug for RequestedUplinkConnectionProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RequestedUplinkConnectionProfile")
            .field("stable_hardware_id", &self.stable_hardware_id)
            .field("connection", &self.connection)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
pub enum RequestedUplinkConnection {
    ReusePppoe,
    ExistingInterface {
        #[serde(rename = "interfaceName")]
        interface_name: String,
    },
    Dhcp,
    Pppoe {
        username: String,
        password: String,
    },
    StaticIpv4 {
        address: Ipv4Addr,
        netmask: Ipv4Addr,
        gateway: Ipv4Addr,
        #[serde(rename = "dnsServers")]
        dns_servers: Vec<Ipv4Addr>,
    },
}

impl fmt::Debug for RequestedUplinkConnection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReusePppoe => formatter.write_str("ReusePppoe"),
            Self::ExistingInterface { interface_name } => formatter
                .debug_struct("ExistingInterface")
                .field("interface_name", interface_name)
                .finish(),
            Self::Dhcp => formatter.write_str("Dhcp"),
            Self::Pppoe { .. } => formatter
                .debug_struct("Pppoe")
                .field("credentials", &"<redacted>")
                .finish(),
            Self::StaticIpv4 {
                address,
                netmask,
                gateway,
                dns_servers,
            } => formatter
                .debug_struct("StaticIpv4")
                .field("address", address)
                .field("netmask", netmask)
                .field("gateway", gateway)
                .field("dns_servers", dns_servers)
                .finish(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkControlResponse {
    pub schema_version: u8,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction: Option<NetworkRoleTransaction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uplinks: Option<UplinkRuntimeSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe: Option<ProbeStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub home_network: Option<HomeNetworkSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_access: Option<NetworkAccessSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<NetworkControlErrorBody>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkControlErrorBody {
    pub code: String,
    pub message: String,
}

pub trait NetworkControlBackend {
    fn probe_status(&self, _cancel: Option<u64>) -> Result<ProbeStatus, String> {
        Err("dial test is unavailable".into())
    }
    fn start_probe(&mut self, _hardware: &str, _speed: bool) -> Result<ProbeStatus, String> {
        Err("dial test is unavailable".into())
    }
    fn status(&mut self) -> Result<Option<NetworkRoleTransaction>, String>;
    fn uplink_status(&mut self) -> Result<UplinkRuntimeSnapshot, String>;
    fn home_network_status(&mut self) -> Result<HomeNetworkSnapshot, String> {
        Err("home network status is unavailable".to_owned())
    }
    fn network_access_status(&mut self) -> Result<NetworkAccessSnapshot, String> {
        Err("network access status is unavailable".to_owned())
    }
    fn reconnect_uplink(
        &mut self,
        stable_hardware_id: &str,
    ) -> Result<UplinkRuntimeSnapshot, String>;
    fn apply(
        &mut self,
        transaction_id: &str,
        confirmation_window_seconds: u64,
        roles: &[RequestedRole],
        profile: Option<&RequestedUplinkConnectionProfile>,
    ) -> Result<NetworkRoleTransaction, String>;
    fn apply_uplinks(
        &mut self,
        transaction_id: &str,
        confirmation_window_seconds: u64,
        roles: &[RequestedRole],
        policy: &RequestedMultiUplinkPolicy,
        connections: &[RequestedUplinkConnectionProfile],
    ) -> Result<NetworkRoleTransaction, String>;
    fn apply_home_network(
        &mut self,
        _transaction_id: &str,
        _confirmation_window_seconds: u64,
        _settings: &HomeNetworkSettings,
    ) -> Result<NetworkRoleTransaction, String> {
        Err("home network changes are unavailable".to_owned())
    }
    fn apply_connection(
        &mut self,
        _transaction_id: &str,
        _confirmation_window_seconds: u64,
        _profile: &RequestedUplinkConnectionProfile,
    ) -> Result<NetworkRoleTransaction, String> {
        Err("single WAN connection changes are unavailable".to_owned())
    }
    fn apply_network_access(
        &mut self,
        _transaction_id: &str,
        _confirmation_window_seconds: u64,
        _settings: &NetworkAccessSettings,
    ) -> Result<NetworkRoleTransaction, String> {
        Err("network access changes are unavailable".to_owned())
    }
    fn confirm(&mut self, transaction_id: &str) -> Result<NetworkRoleTransaction, String>;
    fn undo(&mut self, transaction_id: &str) -> Result<NetworkRoleTransaction, String>;
}

pub fn handle_request<B: NetworkControlBackend>(
    backend: &mut B,
    bytes: &[u8],
) -> NetworkControlResponse {
    enum Outcome {
        Transaction(Option<NetworkRoleTransaction>),
        Uplinks(UplinkRuntimeSnapshot),
        Probe(ProbeStatus),
        HomeNetwork(HomeNetworkSnapshot),
        NetworkAccess(NetworkAccessSnapshot),
    }
    let result = if bytes.is_empty() || bytes.len() > MAX_REQUEST_BYTES {
        Err((
            "invalidRequest",
            format!("request size must be within 1..={MAX_REQUEST_BYTES} bytes"),
        ))
    } else {
        serde_json::from_slice::<NetworkControlRequest>(bytes)
            .map_err(|error| ("invalidRequest", error.to_string()))
            .and_then(|request| {
                match request {
                    NetworkControlRequest::Status => backend.status().map(Outcome::Transaction),
                    NetworkControlRequest::ProbeStatus => {
                        backend.probe_status(None).map(Outcome::Probe)
                    }
                    NetworkControlRequest::CancelProbe { id } => {
                        backend.probe_status(Some(id)).map(Outcome::Probe)
                    }
                    NetworkControlRequest::StartProbe {
                        stable_hardware_id,
                        speed_test,
                    } => backend
                        .start_probe(&stable_hardware_id, speed_test)
                        .map(Outcome::Probe),
                    NetworkControlRequest::UplinkStatus => {
                        backend.uplink_status().map(Outcome::Uplinks)
                    }
                    NetworkControlRequest::HomeNetworkStatus => {
                        backend.home_network_status().map(Outcome::HomeNetwork)
                    }
                    NetworkControlRequest::NetworkAccessStatus => {
                        backend.network_access_status().map(Outcome::NetworkAccess)
                    }
                    NetworkControlRequest::ReconnectUplink { stable_hardware_id } => backend
                        .reconnect_uplink(&stable_hardware_id)
                        .map(Outcome::Uplinks),
                    NetworkControlRequest::Apply {
                        save_immediately,
                        transaction_id,
                        confirmation_window_seconds,
                        roles,
                        profile,
                    } => backend
                        .apply(
                            &transaction_id,
                            confirmation_window_seconds,
                            &roles,
                            profile.as_ref(),
                        )
                        .and_then(|value| finish_change(backend, value, save_immediately))
                        .map(|value| Outcome::Transaction(Some(value))),
                    NetworkControlRequest::ApplyUplinks {
                        save_immediately,
                        transaction_id,
                        confirmation_window_seconds,
                        roles,
                        policy,
                        connections,
                    } => backend
                        .apply_uplinks(
                            &transaction_id,
                            confirmation_window_seconds,
                            &roles,
                            &policy,
                            &connections,
                        )
                        .and_then(|value| finish_change(backend, value, save_immediately))
                        .map(|value| Outcome::Transaction(Some(value))),
                    NetworkControlRequest::ApplyHomeNetwork {
                        save_immediately,
                        transaction_id,
                        confirmation_window_seconds,
                        settings,
                    } => backend
                        .apply_home_network(&transaction_id, confirmation_window_seconds, &settings)
                        .and_then(|value| finish_change(backend, value, save_immediately))
                        .map(|value| Outcome::Transaction(Some(value))),
                    NetworkControlRequest::ApplyConnection {
                        save_immediately,
                        transaction_id,
                        confirmation_window_seconds,
                        profile,
                    } => backend
                        .apply_connection(&transaction_id, confirmation_window_seconds, &profile)
                        .and_then(|value| finish_change(backend, value, save_immediately))
                        .map(|value| Outcome::Transaction(Some(value))),
                    NetworkControlRequest::ApplyNetworkAccess {
                        save_immediately,
                        transaction_id,
                        confirmation_window_seconds,
                        settings,
                    } => backend
                        .apply_network_access(
                            &transaction_id,
                            confirmation_window_seconds,
                            &settings,
                        )
                        .and_then(|value| finish_change(backend, value, save_immediately))
                        .map(|value| Outcome::Transaction(Some(value))),
                    NetworkControlRequest::Confirm { transaction_id } => backend
                        .confirm(&transaction_id)
                        .map(|value| Outcome::Transaction(Some(value))),
                    NetworkControlRequest::Undo { transaction_id } => backend
                        .undo(&transaction_id)
                        .map(|value| Outcome::Transaction(Some(value))),
                }
                .map_err(|message| ("operationFailed", message))
            })
    };
    match result {
        Ok(outcome) => {
            let mut probe = None;
            let (transaction, uplinks, home_network, network_access) = match outcome {
                Outcome::Probe(status) => {
                    probe = Some(status);
                    (None, None, None, None)
                }
                Outcome::Transaction(transaction) => (transaction, None, None, None),
                Outcome::Uplinks(uplinks) => (None, Some(uplinks), None, None),
                Outcome::HomeNetwork(home_network) => (None, None, Some(home_network), None),
                Outcome::NetworkAccess(network_access) => (None, None, None, Some(network_access)),
            };
            NetworkControlResponse {
                schema_version: 1,
                ok: true,
                transaction,
                uplinks,
                probe,
                home_network,
                network_access,
                error: None,
            }
        }
        Err((code, message)) => NetworkControlResponse {
            schema_version: 1,
            ok: false,
            transaction: None,
            uplinks: None,
            probe: None,
            home_network: None,
            network_access: None,
            error: Some(NetworkControlErrorBody {
                code: code.to_owned(),
                message,
            }),
        },
    }
}

fn finish_change<B: NetworkControlBackend>(
    backend: &mut B,
    transaction: NetworkRoleTransaction,
    save_immediately: bool,
) -> Result<NetworkRoleTransaction, String> {
    if save_immediately {
        // Commit in the native process before replying: changing the LAN address may
        // disconnect the browser, which must not cause an otherwise valid change to expire.
        backend.confirm(&transaction.transaction_id)
    } else {
        Ok(transaction)
    }
}

#[derive(Debug, Clone)]
pub struct ProductionNetworkControlBackend {
    journal_directory: PathBuf,
    snapshot_directory: PathBuf,
    role_directory: PathBuf,
    pending_path: PathBuf,
    operation_lock: Arc<Mutex<()>>,
    probe: Probe,
    uplink_runtime: OpenWrtUplinkRuntime,
    reconnect_tracker: Arc<Mutex<UplinkReconnectTracker>>,
    automatic_reconnect_enabled: bool,
}

impl ProductionNetworkControlBackend {
    #[cfg(target_os = "linux")]
    fn mutation_guard(&self) -> std::io::Result<Option<crate::system_mutation::Shared>> {
        if self.pending_path == std::path::Path::new(DEFAULT_PENDING_PATH) {
            crate::system_mutation::Shared::acquire().map(Some)
        } else {
            Ok(None)
        }
    }
    pub fn production() -> Self {
        Self::new(
            DEFAULT_JOURNAL_DIRECTORY,
            DEFAULT_SNAPSHOT_DIRECTORY,
            DEFAULT_ROLE_DIRECTORY,
            DEFAULT_PENDING_PATH,
        )
    }

    pub fn new(
        journal: impl Into<PathBuf>,
        snapshots: impl Into<PathBuf>,
        roles: impl Into<PathBuf>,
        pending: impl Into<PathBuf>,
    ) -> Self {
        Self {
            journal_directory: journal.into(),
            snapshot_directory: snapshots.into(),
            role_directory: roles.into(),
            pending_path: pending.into(),
            operation_lock: Arc::new(Mutex::new(())),
            probe: Probe::default(),
            uplink_runtime: OpenWrtUplinkRuntime::default(),
            reconnect_tracker: Arc::new(Mutex::new(UplinkReconnectTracker::default())),
            automatic_reconnect_enabled: std::env::var("ELYSIUM_NETWORK_AUTO_RECONNECT")
                .map(|value| value == "1")
                .unwrap_or(false),
        }
    }

    pub fn automatic_reconnect_enabled(&self) -> bool {
        self.automatic_reconnect_enabled
    }

    pub fn run_automatic_reconnect_tick(&mut self) -> Result<(), String> {
        if !self.automatic_reconnect_enabled {
            return Ok(());
        }
        let _guard = self
            .operation_lock
            .lock()
            .map_err(|_| "network operation lock is poisoned".to_owned())?;
        if self.network_change_is_active()? {
            return Ok(());
        }
        let now = now_epoch_seconds()?;
        let mut tracker = self
            .reconnect_tracker
            .lock()
            .map_err(|_| "uplink reconnect tracker is poisoned".to_owned())?;
        let snapshot = self.uplink_runtime.snapshot(&mut tracker, now, true)?;
        let due = tracker.due(now);
        let mut errors = Vec::new();
        for stable_hardware_id in due {
            // Runtime observation is read-only and must not occupy the mutation
            // lock on every tick. Coordinate only an actual reconnect command.
            #[cfg(target_os = "linux")]
            let _mutation = match self.mutation_guard() {
                Ok(guard) => guard,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e.to_string()),
            };
            if let Err(error) = self
                .uplink_runtime
                .reconnect(&snapshot, &stable_hardware_id)
            {
                errors.push(format!("{stable_hardware_id}: {error}"));
            }
            tracker.record_attempt(&stable_hardware_id, now);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "one or more fixed reconnect operations failed: {}",
                errors.join("; ")
            ))
        }
    }

    fn network_change_is_active(&self) -> Result<bool, String> {
        if self.probe.active() {
            return Ok(true);
        }
        match self.network_executor().load_current() {
            Ok(transaction) => Ok(matches!(
                transaction.state,
                NetworkRoleTransactionState::Prepared
                    | NetworkRoleTransactionState::AwaitingConfirmation
                    | NetworkRoleTransactionState::RollbackRequired
            )),
            Err(NetworkRoleExecutorError::Journal(
                NetworkRoleTransactionStoreError::NoTransaction,
            )) => Ok(false),
            Err(error) => Err(error.to_string()),
        }
    }

    fn network_executor(&self) -> NetworkRoleExecutor<OpenWrtNetworkSystemAdapter> {
        NetworkRoleExecutor::new(
            &self.journal_directory,
            &self.snapshot_directory,
            OpenWrtNetworkSystemAdapter::production(),
        )
    }

    fn multi_uplink_executor(&self) -> NetworkRoleExecutor<OpenWrtMultiUplinkSystemAdapter> {
        NetworkRoleExecutor::new(
            &self.journal_directory,
            &self.snapshot_directory,
            OpenWrtMultiUplinkSystemAdapter::production(),
        )
    }

    fn single_wan_executor(&self) -> NetworkRoleExecutor<OpenWrtSingleWanSystemAdapter> {
        NetworkRoleExecutor::new(
            &self.journal_directory,
            &self.snapshot_directory,
            OpenWrtSingleWanSystemAdapter::production(),
        )
    }

    fn prepare_pppoe_reconnect(
        &self,
        snapshot: &UplinkRuntimeSnapshot,
        stable_hardware_id: &str,
    ) -> Result<(), String> {
        let [line] = snapshot.uplinks.as_slice() else {
            return Ok(());
        };
        if line.stable_hardware_id != stable_hardware_id
            || !line.can_reconnect
            || line.connection != UplinkConnectionKind::Pppoe
            || line.interface_name.as_deref() != Some("wan")
            || require_private_network_file().is_err()
        {
            return Ok(());
        }
        // Custom firewall ownership keeps its established reconnect behavior.
        // Only the existing single-WAN zone is eligible for this association.
        let candidate = match OpenWrtNetworkCandidateRenderer::production()
            .existing_pppoe_association(&line.kernel_name)
        {
            Ok(Some(candidate)) => candidate.encode(),
            Ok(None) | Err(_) => return Ok(()),
        };
        let detected = self.detected_ports()?;
        let roles = self.current_roles(&detected)?;
        if self.pending()?.is_some() {
            return Ok(());
        }
        let now = now_epoch_seconds()?;
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_nanos();
        let transaction_id = format!("wan-association-{}-{nonce}", std::process::id());
        PendingNetworkRolePlanStore::new(&self.pending_path)
            .create(
                &transaction_id,
                NetworkConfigurationKind::SingleWanBundle,
                &roles,
            )
            .map_err(|error| error.to_string())?;
        let mut executor = NetworkRoleExecutor::new(
            &self.journal_directory,
            &self.snapshot_directory,
            OpenWrtSingleWanSystemAdapter::for_reconnect(),
        );
        if let Err(error) = executor.apply_candidate(ApplyNetworkRoleCandidate {
            transaction_id: &transaction_id,
            candidate_config: &candidate,
            confirmation_window_seconds: 60,
            now_epoch_seconds: now,
        }) {
            self.reconcile_after_apply_failure()?;
            return Err(error.to_string());
        }
        self.spawn_supervisor(transaction_id, NetworkConfigurationKind::SingleWanBundle);
        // This transaction only associates the already selected PPPoE device.
        // Account, addressing and port roles retain their original bytes.
        let transaction = executor
            .confirm(now_epoch_seconds()?)
            .map_err(|error| error.to_string())?;
        self.reconcile_pending(Some(&transaction))
    }

    fn multi_uplink_recovery_executor(
        &self,
    ) -> NetworkRoleExecutor<OpenWrtMultiUplinkSystemAdapter> {
        NetworkRoleExecutor::new(
            &self.journal_directory,
            &self.snapshot_directory,
            OpenWrtMultiUplinkSystemAdapter::startup_recovery(),
        )
    }

    fn home_network_executor(&self) -> NetworkRoleExecutor<OpenWrtHomeNetworkSystemAdapter> {
        NetworkRoleExecutor::new(
            &self.journal_directory,
            &self.snapshot_directory,
            OpenWrtHomeNetworkSystemAdapter::production(),
        )
    }

    fn home_network_recovery_executor(
        &self,
    ) -> NetworkRoleExecutor<OpenWrtHomeNetworkSystemAdapter> {
        NetworkRoleExecutor::new(
            &self.journal_directory,
            &self.snapshot_directory,
            OpenWrtHomeNetworkSystemAdapter::startup_recovery(),
        )
    }

    fn network_access_executor(&self) -> NetworkRoleExecutor<OpenWrtNetworkAccessSystemAdapter> {
        NetworkRoleExecutor::new(
            &self.journal_directory,
            &self.snapshot_directory,
            OpenWrtNetworkAccessSystemAdapter::production(),
        )
    }

    fn network_access_recovery_executor(
        &self,
    ) -> NetworkRoleExecutor<OpenWrtNetworkAccessSystemAdapter> {
        NetworkRoleExecutor::new(
            &self.journal_directory,
            &self.snapshot_directory,
            OpenWrtNetworkAccessSystemAdapter::startup_recovery(),
        )
    }

    fn current_roles(
        &self,
        detected: &[DetectedPhysicalPort],
    ) -> Result<Vec<crate::network_ports::PlannedPortRole>, String> {
        Ok(NetworkRoleStore::new(&self.role_directory)
            .load(detected)
            .map_err(|error| error.to_string())?
            .map(|stored| stored.roles)
            .unwrap_or(default_role_plan(detected).map_err(|error| error.to_string())?))
    }

    fn pending(&self) -> Result<Option<PendingNetworkRolePlan>, String> {
        PendingNetworkRolePlanStore::new(&self.pending_path)
            .load()
            .map_err(|error| error.to_string())
    }

    fn reconcile_after_apply_failure(&self) -> Result<(), String> {
        let transaction = match self.network_executor().load_current() {
            Ok(transaction) => Some(transaction),
            Err(NetworkRoleExecutorError::Journal(
                NetworkRoleTransactionStoreError::NoTransaction,
            )) => None,
            Err(error) => return Err(error.to_string()),
        };
        self.reconcile_pending(transaction.as_ref())
    }

    fn detected_ports(&self) -> Result<Vec<DetectedPhysicalPort>, String> {
        RuntimeSource::Openwrt
            .detected_physical_ports()
            .map_err(|error| error.message().to_owned())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn restore_committed_multiwan_on_startup(&self) -> io::Result<bool> {
        if self.pending().map_err(io::Error::other)?.is_some() {
            return Err(io::Error::other(
                "network transaction still requires recovery",
            ));
        }
        let detected = self.detected_ports().map_err(io::Error::other)?;
        let roles = self.current_roles(&detected).map_err(io::Error::other)?;
        crate::native_network_services::start_committed_multiwan(&roles)
    }

    #[cfg(target_os = "linux")]
    pub fn recover_before_boot(&mut self) -> Result<(), String> {
        self.recover_on_startup()?;
        legacy::park_unverified()
    }

    pub fn recover_on_startup(&mut self) -> Result<Option<NetworkRoleTransaction>, String> {
        self.recover_network(false)
    }

    fn recover_network(&mut self, running: bool) -> Result<Option<NetworkRoleTransaction>, String> {
        #[cfg(target_os = "linux")]
        let _mutation = if self.pending_path.try_exists().map_err(|e| e.to_string())? {
            self.mutation_guard().map_err(|e| e.to_string())?
        } else {
            None
        };
        let _guard = self
            .operation_lock
            .lock()
            .map_err(|_| "network operation lock is poisoned".to_owned())?;
        let pending = self.pending()?;
        let transaction = match pending.as_ref().map(|pending| pending.configuration_kind) {
            Some(NetworkConfigurationKind::SingleWanBundle) => NetworkRoleExecutor::new(
                &self.journal_directory,
                &self.snapshot_directory,
                OpenWrtSingleWanSystemAdapter::startup_recovery(),
            )
            .recover_incomplete(),
            Some(NetworkConfigurationKind::MultiUplinkBundle) => {
                // A daemon restart can leave the transient netifd interfaces
                // running. Only early boot may restore the bundle without reload.
                if running {
                    self.multi_uplink_executor().recover_incomplete()
                } else {
                    self.multi_uplink_recovery_executor().recover_incomplete()
                }
            }
            Some(NetworkConfigurationKind::NetworkOnly) => {
                self.network_executor().recover_incomplete()
            }
            Some(NetworkConfigurationKind::HomeNetworkBundle) => {
                self.home_network_recovery_executor().recover_incomplete()
            }
            Some(NetworkConfigurationKind::NetworkAccessBundle) => {
                self.network_access_recovery_executor().recover_incomplete()
            }
            None => self.network_executor().load_current(),
        };
        let transaction = match transaction {
            Ok(transaction) => Some(transaction),
            Err(NetworkRoleExecutorError::Journal(
                NetworkRoleTransactionStoreError::NoTransaction,
            )) => None,
            Err(error) => return Err(error.to_string()),
        };
        self.reconcile_pending(transaction.as_ref())?;
        Ok(transaction)
    }

    fn reconcile_pending(
        &self,
        transaction: Option<&NetworkRoleTransaction>,
    ) -> Result<(), String> {
        let pending_store = PendingNetworkRolePlanStore::new(&self.pending_path);
        let Some(pending) = pending_store.load().map_err(|error| error.to_string())? else {
            return Ok(());
        };
        match transaction {
            Some(transaction)
                if transaction.transaction_id == pending.transaction_id
                    && transaction.state == NetworkRoleTransactionState::Committed =>
            {
                if matches!(
                    pending.configuration_kind,
                    NetworkConfigurationKind::NetworkOnly
                        | NetworkConfigurationKind::SingleWanBundle
                        | NetworkConfigurationKind::MultiUplinkBundle
                ) {
                    let detected = self.detected_ports()?;
                    let planned = validate_pending_role_plan(&detected, &pending)?;
                    let role_store = NetworkRoleStore::new(&self.role_directory);
                    let already_published = role_store
                        .load(&detected)
                        .map_err(|error| error.to_string())?
                        .is_some_and(|stored| stored.roles == planned);
                    if !already_published {
                        role_store
                            .save(&detected, &pending.roles)
                            .map_err(|error| error.to_string())?;
                    }
                }
                #[cfg(target_os = "linux")]
                if self.pending_path == std::path::Path::new(DEFAULT_PENDING_PATH)
                    && pending.configuration_kind == NetworkConfigurationKind::NetworkAccessBundle
                {
                    crate::native_network_services::ensure_committed_ddns_startup(true)
                        .map_err(|error| error.to_string())?;
                }
                pending_store.clear().map_err(|error| error.to_string())
            }
            Some(transaction)
                if transaction.transaction_id == pending.transaction_id
                    && matches!(
                        transaction.state,
                        NetworkRoleTransactionState::Prepared
                            | NetworkRoleTransactionState::AwaitingConfirmation
                            | NetworkRoleTransactionState::RollbackRequired
                    ) =>
            {
                Ok(())
            }
            _ => pending_store.clear().map_err(|error| error.to_string()),
        }
    }

    fn spawn_supervisor(
        &self,
        transaction_id: String,
        configuration_kind: NetworkConfigurationKind,
    ) {
        let backend = self.clone();
        thread::spawn(move || {
            let mut runtime = SystemNetworkRoleSupervisorRuntime;
            let terminal = match configuration_kind {
                NetworkConfigurationKind::SingleWanBundle => {
                    let mut executor = backend.single_wan_executor();
                    supervise_network_role_transaction(&mut executor, &transaction_id, &mut runtime)
                }
                NetworkConfigurationKind::NetworkOnly => {
                    let mut executor = backend.network_executor();
                    supervise_network_role_transaction(&mut executor, &transaction_id, &mut runtime)
                }
                NetworkConfigurationKind::MultiUplinkBundle => {
                    let mut executor = backend.multi_uplink_executor();
                    supervise_network_role_transaction(&mut executor, &transaction_id, &mut runtime)
                }
                NetworkConfigurationKind::HomeNetworkBundle => {
                    let mut executor = backend.home_network_executor();
                    supervise_network_role_transaction(&mut executor, &transaction_id, &mut runtime)
                }
                NetworkConfigurationKind::NetworkAccessBundle => {
                    let mut executor = backend.network_access_executor();
                    supervise_network_role_transaction(&mut executor, &transaction_id, &mut runtime)
                }
            };
            let terminal = match terminal {
                Ok(transaction) => Some(transaction),
                Err(error) => {
                    eprintln!("network transaction supervisor stopped: {error}");
                    backend.network_executor().load_current().ok()
                }
            };
            if let Ok(_guard) = backend.operation_lock.lock() {
                let _ = backend.reconcile_pending(terminal.as_ref());
            }
        });
    }
}

impl NetworkControlBackend for ProductionNetworkControlBackend {
    fn probe_status(&self, cancel: Option<u64>) -> Result<ProbeStatus, String> {
        self.probe.status(cancel)
    }

    #[cfg(target_os = "linux")]
    fn start_probe(&mut self, hardware: &str, speed: bool) -> Result<ProbeStatus, String> {
        if self.pending_path != Path::new(DEFAULT_PENDING_PATH) {
            return Err("dial test requires native network control".into());
        }
        let mutation = crate::system_mutation::Shared::acquire().map_err(|e| e.to_string())?;
        let _guard = self
            .operation_lock
            .lock()
            .map_err(|_| "network operation unavailable")?;
        if self.network_change_is_active()? || self.pending()?.is_some() {
            return Err("another network operation is active".into());
        }
        require_private_network_file()?;
        let mut tracker = self
            .reconnect_tracker
            .lock()
            .map_err(|_| "uplink status unavailable")?;
        let snapshot = self.uplink_runtime.snapshot(
            &mut tracker,
            now_epoch_seconds()?,
            self.automatic_reconnect_enabled,
        )?;
        self.probe.start(hardware, speed, &snapshot, mutation)
    }

    fn status(&mut self) -> Result<Option<NetworkRoleTransaction>, String> {
        let _guard = self
            .operation_lock
            .lock()
            .map_err(|_| "network operation lock is poisoned".to_owned())?;
        match self.network_executor().load_current() {
            Ok(transaction) => Ok(Some(transaction)),
            Err(NetworkRoleExecutorError::Journal(
                NetworkRoleTransactionStoreError::NoTransaction,
            )) => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }

    fn uplink_status(&mut self) -> Result<UplinkRuntimeSnapshot, String> {
        let _guard = self
            .operation_lock
            .lock()
            .map_err(|_| "network operation lock is poisoned".to_owned())?;
        let now = now_epoch_seconds()?;
        let mut tracker = self
            .reconnect_tracker
            .lock()
            .map_err(|_| "uplink reconnect tracker is poisoned".to_owned())?;
        self.uplink_runtime
            .snapshot(&mut tracker, now, self.automatic_reconnect_enabled)
    }

    fn home_network_status(&mut self) -> Result<HomeNetworkSnapshot, String> {
        let _guard = self
            .operation_lock
            .lock()
            .map_err(|_| "network operation lock is poisoned".to_owned())?;
        let settings = OpenWrtHomeNetworkCandidateRenderer::production()
            .read_current()
            .map_err(|error| error.to_string())?;
        Ok(HomeNetworkSnapshot {
            schema_version: 1,
            source: HomeNetworkSource::Openwrt,
            settings,
        })
    }

    fn network_access_status(&mut self) -> Result<NetworkAccessSnapshot, String> {
        let _guard = self
            .operation_lock
            .lock()
            .map_err(|_| "network operation lock is poisoned".to_owned())?;
        OpenWrtNetworkAccessCandidateRenderer::production()
            .read_current()
            .map_err(|error| error.to_string())
    }

    fn reconnect_uplink(
        &mut self,
        stable_hardware_id: &str,
    ) -> Result<UplinkRuntimeSnapshot, String> {
        #[cfg(target_os = "linux")]
        let _mutation = self.mutation_guard().map_err(|e| e.to_string())?;
        let _guard = self
            .operation_lock
            .lock()
            .map_err(|_| "network operation lock is poisoned".to_owned())?;
        if self.network_change_is_active()? {
            return Err("a network configuration change is still active".to_owned());
        }
        let now = now_epoch_seconds()?;
        let mut tracker = self
            .reconnect_tracker
            .lock()
            .map_err(|_| "uplink reconnect tracker is poisoned".to_owned())?;
        let snapshot =
            self.uplink_runtime
                .snapshot(&mut tracker, now, self.automatic_reconnect_enabled)?;
        self.prepare_pppoe_reconnect(&snapshot, stable_hardware_id)?;
        self.uplink_runtime
            .reconnect(&snapshot, stable_hardware_id)?;
        self.uplink_runtime
            .snapshot(&mut tracker, now, self.automatic_reconnect_enabled)
    }

    fn apply(
        &mut self,
        transaction_id: &str,
        confirmation_window_seconds: u64,
        roles: &[RequestedRole],
        profile: Option<&RequestedUplinkConnectionProfile>,
    ) -> Result<NetworkRoleTransaction, String> {
        #[cfg(target_os = "linux")]
        let _mutation = self.mutation_guard().map_err(|e| e.to_string())?;
        validate_transaction_id(transaction_id)?;
        let (transaction, configuration_kind) = {
            let _guard = self
                .operation_lock
                .lock()
                .map_err(|_| "network operation lock is poisoned".to_owned())?;
            if self.probe.active() {
                return Err("dial test is still active".into());
            }
            let detected = self.detected_ports()?;
            let selections = roles
                .iter()
                .map(|role| RoleSelection {
                    stable_hardware_id: role.stable_hardware_id.clone(),
                    role: role.role,
                })
                .collect::<Vec<_>>();
            let planned = validate_single_wan_execution_plan(&detected, &selections)
                .map_err(|error| error.to_string())?;
            let plan =
                OpenWrtNetworkRolePlan::from_roles(&planned).map_err(|error| error.to_string())?;
            let renderer = OpenWrtNetworkCandidateRenderer::production();
            let saved = SavedNetwork::read()?;
            let (candidate, configuration_kind) = if saved.has_multi() {
                require_management_lan(&planned)?;
                require_private_network_file()?;
                let profile =
                    profile.ok_or("select the connection to keep when returning to one WAN")?;
                let (profiles, _) = saved.resolve(&planned, std::slice::from_ref(profile))?;
                let candidate = OpenWrtMultiUplinkCandidateRenderer::production()
                    .render_single(&planned, &profiles[0])
                    .map_err(|error| error.to_string())?;
                let bundle = OpenWrtMultiUplinkConfigBundle::new(
                    candidate.network,
                    candidate.firewall,
                    candidate.mwan3,
                )
                .map_err(|error| error.to_string())?;
                (bundle.encode(), NetworkConfigurationKind::MultiUplinkBundle)
            } else if let Some(profile) = profile {
                let selected = planned.iter().find(|entry| entry.role == PortRole::Wan);
                if selected
                    .is_none_or(|entry| entry.stable_hardware_id != profile.stable_hardware_id)
                {
                    return Err(
                        "connection profile must match the selected WAN hardware".to_owned()
                    );
                }
                require_private_network_file()?;
                let (profiles, _) = saved.resolve(&planned, std::slice::from_ref(profile))?;
                let network = renderer
                    .render_roles_and_connection(&plan, &profiles[0].connection)
                    .map_err(|error| error.to_string())?;
                let bundle = renderer
                    .with_wan_firewall(network, &profiles[0].connection)
                    .map_err(|error| error.to_string())?;
                (bundle.encode(), NetworkConfigurationKind::SingleWanBundle)
            } else {
                (
                    renderer.render(&plan).map_err(|error| error.to_string())?,
                    NetworkConfigurationKind::NetworkOnly,
                )
            };
            let pending = PendingNetworkRolePlanStore::new(&self.pending_path);
            pending
                .create(transaction_id, configuration_kind, &planned)
                .map_err(|error| error.to_string())?;
            let result = now_epoch_seconds().and_then(|now| {
                let request = ApplyNetworkRoleCandidate {
                    transaction_id,
                    candidate_config: &candidate,
                    confirmation_window_seconds,
                    now_epoch_seconds: now,
                };
                match configuration_kind {
                    NetworkConfigurationKind::MultiUplinkBundle => {
                        self.multi_uplink_executor().apply_candidate(request)
                    }
                    NetworkConfigurationKind::SingleWanBundle => {
                        self.single_wan_executor().apply_candidate(request)
                    }
                    _ => self.network_executor().apply_candidate(request),
                }
                .map_err(|error| error.to_string())
            });
            if result.is_err() {
                self.reconcile_after_apply_failure()?;
            }
            (result?, configuration_kind)
        };
        self.spawn_supervisor(transaction_id.to_owned(), configuration_kind);
        Ok(transaction)
    }

    fn apply_uplinks(
        &mut self,
        transaction_id: &str,
        confirmation_window_seconds: u64,
        roles: &[RequestedRole],
        policy: &RequestedMultiUplinkPolicy,
        connections: &[RequestedUplinkConnectionProfile],
    ) -> Result<NetworkRoleTransaction, String> {
        #[cfg(target_os = "linux")]
        let _mutation = self.mutation_guard().map_err(|e| e.to_string())?;
        validate_transaction_id(transaction_id)?;
        let transaction = {
            let _guard = self
                .operation_lock
                .lock()
                .map_err(|_| "network operation lock is poisoned".to_owned())?;
            if self.probe.active() {
                return Err("dial test is still active".into());
            }
            let detected = self.detected_ports()?;
            let selections = requested_role_selections(roles);
            let planned = validate_user_role_plan(&detected, &selections)
                .map_err(|error| error.to_string())?;
            require_management_lan(&planned)?;
            require_private_network_file()?;
            let saved = SavedNetwork::read()?;
            let (profiles, sessions) = saved.resolve(&planned, connections)?;
            #[cfg(target_os = "linux")]
            let primary = if sessions.is_empty() {
                None
            } else {
                let current = self.current_roles(&detected)?;
                let port = secondary::validate_request(&current, &planned, connections)?;
                let device = &port.kernel_name;
                let (username, password) = saved.probe_login(device)?;
                Some(self.probe.consume_verified(
                    &port.stable_hardware_id,
                    device,
                    username,
                    password,
                )?)
            };
            #[cfg(not(target_os = "linux"))]
            if !sessions.is_empty() {
                return Err("secondary PPPoE requires live verification".into());
            }
            let policy = requested_multi_uplink_policy(policy);
            let plan = OpenWrtMultiUplinkPlan::for_sessions(
                &planned,
                &sessions,
                &policy,
                default_multi_uplink_health(),
            )
            .map_err(|error| error.to_string())?;
            let candidate = OpenWrtMultiUplinkCandidateRenderer::production()
                .render(&plan, &profiles)
                .map_err(|error| error.to_string())?;
            let candidate = OpenWrtMultiUplinkConfigBundle::new(
                candidate.network,
                candidate.firewall,
                candidate.mwan3,
            )
            .map_err(|error| error.to_string())?
            .encode();
            let pending = PendingNetworkRolePlanStore::new(&self.pending_path);
            pending
                .create(
                    transaction_id,
                    NetworkConfigurationKind::MultiUplinkBundle,
                    &planned,
                )
                .map_err(|error| error.to_string())?;
            let result = now_epoch_seconds().and_then(|now| {
                self.multi_uplink_executor()
                    .apply_candidate(ApplyNetworkRoleCandidate {
                        transaction_id,
                        candidate_config: &candidate,
                        confirmation_window_seconds,
                        now_epoch_seconds: now,
                    })
                    .map_err(|error| error.to_string())
            });
            if result.is_err() {
                self.reconcile_after_apply_failure()?;
            }
            #[cfg(target_os = "linux")]
            if result.is_ok()
                && let Some(index) = primary
            {
                // Keep the transaction unconfirmed until the actual persistent
                // sibling and the original PPP session have both passed.
                if !secondary::enable(index, true) || !secondary::activate_policy(index) {
                    secondary::stop();
                    let rollback = self
                        .multi_uplink_executor()
                        .rollback()
                        .map_err(|e| e.to_string())?;
                    self.reconcile_pending(Some(&rollback))?;
                    return Err(secondary::recovery_message().into());
                }
            }
            result?
        };
        self.spawn_supervisor(
            transaction_id.to_owned(),
            NetworkConfigurationKind::MultiUplinkBundle,
        );
        Ok(transaction)
    }

    fn apply_connection(
        &mut self,
        transaction_id: &str,
        confirmation_window_seconds: u64,
        profile: &RequestedUplinkConnectionProfile,
    ) -> Result<NetworkRoleTransaction, String> {
        #[cfg(target_os = "linux")]
        let _mutation = self.mutation_guard().map_err(|e| e.to_string())?;
        validate_transaction_id(transaction_id)?;
        let transaction = {
            let _guard = self
                .operation_lock
                .lock()
                .map_err(|_| "network operation lock is poisoned".to_owned())?;
            if self.network_change_is_active()? {
                return Err("a network configuration change is still active".to_owned());
            }
            let detected = self.detected_ports()?;
            let roles = self.current_roles(&detected)?;
            let selections = roles
                .iter()
                .map(|role| RoleSelection {
                    stable_hardware_id: role.stable_hardware_id.clone(),
                    role: role.role,
                })
                .collect::<Vec<_>>();
            let planned = validate_single_wan_execution_plan(&detected, &selections)
                .map_err(|e| e.to_string())?;
            let wan = planned
                .iter()
                .find(|p| p.role == PortRole::Wan)
                .ok_or("single WAN not found")?;
            if wan.stable_hardware_id != profile.stable_hardware_id {
                return Err(
                    "connection changes require the current WAN hardware identity".to_owned(),
                );
            }
            require_private_network_file()?;
            let saved = SavedNetwork::read()?;
            if saved.has_multi() {
                return Err("edit all active WAN sessions together".into());
            }
            let (profiles, _) = saved.resolve(&planned, std::slice::from_ref(profile))?;
            let renderer = OpenWrtNetworkCandidateRenderer::production();
            let network = renderer
                .render_connection(&wan.kernel_name, &profiles[0].connection)
                .map_err(|e| e.to_string())?;
            let candidate = renderer
                .with_wan_firewall(network, &profiles[0].connection)
                .map_err(|e| e.to_string())?
                .encode();
            PendingNetworkRolePlanStore::new(&self.pending_path)
                .create(
                    transaction_id,
                    NetworkConfigurationKind::SingleWanBundle,
                    &planned,
                )
                .map_err(|e| e.to_string())?;
            let result = now_epoch_seconds().and_then(|now| {
                self.single_wan_executor()
                    .apply_candidate(ApplyNetworkRoleCandidate {
                        transaction_id,
                        candidate_config: &candidate,
                        confirmation_window_seconds,
                        now_epoch_seconds: now,
                    })
                    .map_err(|e| e.to_string())
            });
            if result.is_err() {
                self.reconcile_after_apply_failure()?;
            }
            result?
        };
        self.spawn_supervisor(
            transaction_id.to_owned(),
            NetworkConfigurationKind::SingleWanBundle,
        );
        Ok(transaction)
    }

    fn apply_home_network(
        &mut self,
        transaction_id: &str,
        confirmation_window_seconds: u64,
        settings: &HomeNetworkSettings,
    ) -> Result<NetworkRoleTransaction, String> {
        #[cfg(target_os = "linux")]
        let _mutation = self.mutation_guard().map_err(|e| e.to_string())?;
        validate_transaction_id(transaction_id)?;
        let transaction = {
            let _guard = self
                .operation_lock
                .lock()
                .map_err(|_| "network operation lock is poisoned".to_owned())?;
            if self.network_change_is_active()? {
                return Err("a network configuration change is still active".to_owned());
            }
            let candidate = OpenWrtHomeNetworkCandidateRenderer::production()
                .render(settings)
                .map_err(|error| error.to_string())?
                .encode();
            let detected = self.detected_ports()?;
            let current_roles = self.current_roles(&detected)?;
            let pending = PendingNetworkRolePlanStore::new(&self.pending_path);
            pending
                .create(
                    transaction_id,
                    NetworkConfigurationKind::HomeNetworkBundle,
                    &current_roles,
                )
                .map_err(|error| error.to_string())?;
            let result = now_epoch_seconds().and_then(|now| {
                self.home_network_executor()
                    .apply_candidate(ApplyNetworkRoleCandidate {
                        transaction_id,
                        candidate_config: &candidate,
                        confirmation_window_seconds,
                        now_epoch_seconds: now,
                    })
                    .map_err(|error| error.to_string())
            });
            if result.is_err() {
                self.reconcile_after_apply_failure()?;
            }
            result?
        };
        self.spawn_supervisor(
            transaction_id.to_owned(),
            NetworkConfigurationKind::HomeNetworkBundle,
        );
        Ok(transaction)
    }

    fn apply_network_access(
        &mut self,
        transaction_id: &str,
        confirmation_window_seconds: u64,
        settings: &NetworkAccessSettings,
    ) -> Result<NetworkRoleTransaction, String> {
        #[cfg(target_os = "linux")]
        let _mutation = self.mutation_guard().map_err(|e| e.to_string())?;
        validate_transaction_id(transaction_id)?;
        let transaction = {
            let _guard = self
                .operation_lock
                .lock()
                .map_err(|_| "network operation lock is poisoned".to_owned())?;
            if self.network_change_is_active()? {
                return Err("a network configuration change is still active".to_owned());
            }
            let candidate = OpenWrtNetworkAccessCandidateRenderer::production()
                .render(settings)
                .map_err(|error| error.to_string())?
                .encode();
            let detected = self.detected_ports()?;
            let current_roles = self.current_roles(&detected)?;
            let pending = PendingNetworkRolePlanStore::new(&self.pending_path);
            pending
                .create(
                    transaction_id,
                    NetworkConfigurationKind::NetworkAccessBundle,
                    &current_roles,
                )
                .map_err(|error| error.to_string())?;
            let result = now_epoch_seconds().and_then(|now| {
                self.network_access_executor()
                    .apply_candidate(ApplyNetworkRoleCandidate {
                        transaction_id,
                        candidate_config: &candidate,
                        confirmation_window_seconds,
                        now_epoch_seconds: now,
                    })
                    .map_err(|error| error.to_string())
            });
            if result.is_err() {
                self.reconcile_after_apply_failure()?;
            }
            result?
        };
        self.spawn_supervisor(
            transaction_id.to_owned(),
            NetworkConfigurationKind::NetworkAccessBundle,
        );
        Ok(transaction)
    }

    fn confirm(&mut self, transaction_id: &str) -> Result<NetworkRoleTransaction, String> {
        #[cfg(target_os = "linux")]
        let _mutation = self.mutation_guard().map_err(|e| e.to_string())?;
        validate_transaction_id(transaction_id)?;
        let _guard = self
            .operation_lock
            .lock()
            .map_err(|_| "network operation lock is poisoned".to_owned())?;
        let current = self
            .network_executor()
            .load_current()
            .map_err(|error| error.to_string())?;
        if current.transaction_id != transaction_id {
            return Err("transaction ID does not match the active transaction".to_owned());
        }
        let pending = PendingNetworkRolePlanStore::new(&self.pending_path)
            .load()
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "the active transaction has no pending role plan".to_owned())?;
        if pending.transaction_id != transaction_id {
            return Err("pending role plan does not match the active transaction".to_owned());
        }
        let detected = self.detected_ports()?;
        validate_pending_role_plan(&detected, &pending)?;
        let now = now_epoch_seconds()?;
        let transaction = match pending.configuration_kind {
            NetworkConfigurationKind::SingleWanBundle => self
                .single_wan_executor()
                .confirm(now)
                .map_err(|error| error.to_string())?,
            NetworkConfigurationKind::NetworkOnly => self
                .network_executor()
                .confirm(now)
                .map_err(|error| error.to_string())?,
            NetworkConfigurationKind::MultiUplinkBundle => self
                .multi_uplink_executor()
                .confirm(now)
                .map_err(|error| error.to_string())?,
            NetworkConfigurationKind::HomeNetworkBundle => self
                .home_network_executor()
                .confirm(now)
                .map_err(|error| error.to_string())?,
            NetworkConfigurationKind::NetworkAccessBundle => self
                .network_access_executor()
                .confirm(now)
                .map_err(|error| error.to_string())?,
        };
        self.reconcile_pending(Some(&transaction))?;
        Ok(transaction)
    }

    fn undo(&mut self, transaction_id: &str) -> Result<NetworkRoleTransaction, String> {
        #[cfg(target_os = "linux")]
        let _mutation = self.mutation_guard().map_err(|e| e.to_string())?;
        validate_transaction_id(transaction_id)?;
        let _guard = self
            .operation_lock
            .lock()
            .map_err(|_| "network operation lock is poisoned".to_owned())?;
        let current = self
            .network_executor()
            .load_current()
            .map_err(|error| error.to_string())?;
        if current.transaction_id != transaction_id {
            return Err("transaction ID does not match the active transaction".to_owned());
        }
        let pending = PendingNetworkRolePlanStore::new(&self.pending_path)
            .load()
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "the active transaction has no pending role plan".to_owned())?;
        if pending.transaction_id != transaction_id {
            return Err("pending role plan does not match the active transaction".to_owned());
        }
        let transaction = match pending.configuration_kind {
            NetworkConfigurationKind::SingleWanBundle => self
                .single_wan_executor()
                .rollback()
                .map_err(|error| error.to_string())?,
            NetworkConfigurationKind::NetworkOnly => self
                .network_executor()
                .rollback()
                .map_err(|error| error.to_string())?,
            NetworkConfigurationKind::MultiUplinkBundle => self
                .multi_uplink_executor()
                .rollback()
                .map_err(|error| error.to_string())?,
            NetworkConfigurationKind::HomeNetworkBundle => self
                .home_network_executor()
                .rollback()
                .map_err(|error| error.to_string())?,
            NetworkConfigurationKind::NetworkAccessBundle => self
                .network_access_executor()
                .rollback()
                .map_err(|error| error.to_string())?,
        };
        self.reconcile_pending(Some(&transaction))?;
        Ok(transaction)
    }
}

fn requested_role_selections(roles: &[RequestedRole]) -> Vec<RoleSelection> {
    roles
        .iter()
        .map(|role| RoleSelection {
            stable_hardware_id: role.stable_hardware_id.clone(),
            role: role.role,
        })
        .collect()
}

fn validate_pending_role_plan(
    detected: &[DetectedPhysicalPort],
    pending: &PendingNetworkRolePlan,
) -> Result<Vec<crate::network_ports::PlannedPortRole>, String> {
    match pending.configuration_kind {
        NetworkConfigurationKind::NetworkOnly | NetworkConfigurationKind::SingleWanBundle => {
            validate_single_wan_execution_plan(detected, &pending.roles)
                .map_err(|error| error.to_string())
        }
        NetworkConfigurationKind::MultiUplinkBundle => {
            let planned = validate_user_role_plan(detected, &pending.roles)
                .map_err(|error| error.to_string())?;
            // Both multiple sessions on a port and leaving multi-WAN use
            // the three-file transaction. Only physical roles are journaled.
            require_management_lan(&planned)?;
            Ok(planned)
        }
        NetworkConfigurationKind::HomeNetworkBundle => {
            validate_user_role_plan(detected, &pending.roles).map_err(|error| error.to_string())
        }
        NetworkConfigurationKind::NetworkAccessBundle => {
            validate_user_role_plan(detected, &pending.roles).map_err(|error| error.to_string())
        }
    }
}

fn requested_multi_uplink_policy(policy: &RequestedMultiUplinkPolicy) -> MultiUplinkPolicy {
    match policy {
        RequestedMultiUplinkPolicy::Failover {
            ordered_stable_hardware_ids,
        } => MultiUplinkPolicy::Failover {
            ordered_stable_hardware_ids: ordered_stable_hardware_ids.clone(),
        },
        RequestedMultiUplinkPolicy::LoadBalance { uplinks } => MultiUplinkPolicy::LoadBalance {
            uplinks: uplinks
                .iter()
                .map(|uplink| WeightedUplink {
                    stable_hardware_id: uplink.stable_hardware_id.clone(),
                    weight: uplink.weight,
                })
                .collect(),
        },
    }
}

fn require_private_network_file() -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata("/etc/config/network").map_err(|e| e.to_string())?;
        if !meta.is_file() || meta.uid() != 0 || meta.gid() != 0 || meta.mode() & 0o077 != 0 {
            return Err("WAN configuration requires a private root-owned file".to_owned());
        }
    }
    Ok(())
}

fn require_management_lan(planned: &[crate::network_ports::PlannedPortRole]) -> Result<(), String> {
    if planned.iter().any(|p| p.role == PortRole::Lan) {
        Ok(())
    } else {
        Err("keep at least one LAN port for management".into())
    }
}

fn default_multi_uplink_health() -> HealthCheckProfile {
    HealthCheckProfile {
        targets: vec![
            Ipv4Addr::new(1, 0, 0, 1),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(208, 67, 222, 222),
            Ipv4Addr::new(208, 67, 220, 220),
        ],
        required_successes: 2,
    }
}

fn validate_transaction_id(id: &str) -> Result<(), String> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(
            "transaction ID must contain 1..=64 ASCII letters, digits, '.', '_' or '-'".to_owned(),
        );
    }
    Ok(())
}

fn now_epoch_seconds() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|error| format!("system clock is before Unix epoch: {error}"))
}

#[cfg(unix)]
pub fn serve_unix_socket(
    socket_path: impl AsRef<Path>,
    mut backend: ProductionNetworkControlBackend,
) -> io::Result<()> {
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::UnixListener;

    backend.recover_network(true).map_err(io::Error::other)?;
    let socket_path = socket_path.as_ref();
    let parent = socket_path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket path has no parent"))?;
    fs::create_dir_all(parent)?;
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    #[cfg(target_os = "linux")]
    if socket_path == Path::new(DEFAULT_SOCKET_PATH) {
        crate::dial_probe::recover_rule();
        secondary::recover_return_rule();
        secondary::supervise(backend.clone());
    }
    match fs::symlink_metadata(socket_path) {
        Ok(metadata) if metadata.file_type().is_socket() => fs::remove_file(socket_path)?,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "refusing to replace a non-socket path",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(socket_path)?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
    if backend.automatic_reconnect_enabled() {
        let mut reconnect_backend = backend.clone();
        thread::spawn(move || {
            let mut last_error: Option<String> = None;
            loop {
                match reconnect_backend.run_automatic_reconnect_tick() {
                    Ok(()) => last_error = None,
                    Err(error) if last_error.as_ref() != Some(&error) => {
                        eprintln!("automatic uplink reconnect is waiting: {error}");
                        last_error = Some(error);
                    }
                    Err(_) => {}
                }
                thread::sleep(std::time::Duration::from_secs(5));
            }
        });
    }
    for connection in listener.incoming() {
        let mut stream = connection?;
        if let Err(error) = serve_connection(&mut stream, &mut backend) {
            eprintln!("network control connection failed: {error}");
        }
    }
    Ok(())
}

#[cfg(unix)]
fn serve_connection(
    stream: &mut std::os::unix::net::UnixStream,
    backend: &mut ProductionNetworkControlBackend,
) -> io::Result<()> {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::time::Duration;

    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut bytes = Vec::new();
    BufReader::new(&*stream)
        .take((MAX_REQUEST_BYTES + 1) as u64)
        .read_until(b'\n', &mut bytes)?;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    let response = handle_request(backend, &bytes);
    serde_json::to_writer(&mut *stream, &response)?;
    stream.write_all(b"\n")?;
    Ok(())
}

impl From<PendingNetworkRolePlanStoreError> for NetworkControlErrorBody {
    fn from(error: PendingNetworkRolePlanStoreError) -> Self {
        Self {
            code: "operationFailed".to_owned(),
            message: error.to_string(),
        }
    }
}

impl fmt::Display for NetworkControlResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "network control response (ok={})", self.ok)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Backend {
        calls: Vec<&'static str>,
        transaction: Option<NetworkRoleTransaction>,
    }
    impl NetworkControlBackend for Backend {
        fn status(&mut self) -> Result<Option<NetworkRoleTransaction>, String> {
            self.calls.push("status");
            Ok(None)
        }
        fn uplink_status(&mut self) -> Result<UplinkRuntimeSnapshot, String> {
            self.calls.push("uplinkStatus");
            Err("fixture".into())
        }
        fn reconnect_uplink(
            &mut self,
            _stable_hardware_id: &str,
        ) -> Result<UplinkRuntimeSnapshot, String> {
            self.calls.push("reconnectUplink");
            Err("fixture".into())
        }
        fn apply(
            &mut self,
            _id: &str,
            _window: u64,
            _roles: &[RequestedRole],
            _profile: Option<&RequestedUplinkConnectionProfile>,
        ) -> Result<NetworkRoleTransaction, String> {
            self.calls.push("apply");
            self.transaction.clone().ok_or_else(|| "fixture".into())
        }
        fn apply_uplinks(
            &mut self,
            _id: &str,
            _window: u64,
            _roles: &[RequestedRole],
            _policy: &RequestedMultiUplinkPolicy,
            _connections: &[RequestedUplinkConnectionProfile],
        ) -> Result<NetworkRoleTransaction, String> {
            self.calls.push("applyUplinks");
            Err("fixture".into())
        }
        fn confirm(&mut self, _id: &str) -> Result<NetworkRoleTransaction, String> {
            self.calls.push("confirm");
            let transaction = self
                .transaction
                .as_mut()
                .ok_or_else(|| "fixture".to_owned())?;
            transaction
                .confirm(100)
                .map_err(|error| error.to_string())?;
            Ok(transaction.clone())
        }
        fn undo(&mut self, _id: &str) -> Result<NetworkRoleTransaction, String> {
            self.calls.push("undo");
            Err("fixture".into())
        }
    }

    #[test]
    fn immediate_save_commits_inside_native_request_without_browser_confirmation() {
        let mut transaction =
            NetworkRoleTransaction::prepare("tx", "a".repeat(64), "b".repeat(64), 65).unwrap();
        transaction.mark_candidate_applied(100).unwrap();
        let mut backend = Backend {
            transaction: Some(transaction),
            ..Backend::default()
        };
        let response = handle_request(&mut backend, br#"{"operation":"apply","transactionId":"tx","confirmationWindowSeconds":65,"saveImmediately":true,"roles":[]}"#);
        assert!(response.ok);
        assert_eq!(
            response.transaction.unwrap().state,
            NetworkRoleTransactionState::Committed
        );
        assert_eq!(backend.calls, ["apply", "confirm"]);
        let mut failed = Backend::default();
        let response = handle_request(&mut failed, br#"{"operation":"apply","transactionId":"tx","confirmationWindowSeconds":65,"saveImmediately":true,"roles":[]}"#);
        assert!(!response.ok);
        assert_eq!(failed.calls, ["apply"]);
    }

    #[test]
    fn protocol_accepts_only_declared_typed_operations() {
        let mut backend = Backend::default();
        assert!(handle_request(&mut backend, br#"{"operation":"status"}"#).ok);
        assert!(!handle_request(&mut backend, br#"{"operation":"shell","command":"reboot"}"#).ok);
        assert!(!handle_request(&mut backend, br#"{"operation":"apply","transactionId":"x","confirmationWindowSeconds":10,"roles":[],"config":"raw"}"#).ok);
        assert_eq!(backend.calls, ["status"]);

        let uplinks = handle_request(&mut backend, br#"{"operation":"uplinkStatus"}"#);
        assert!(!uplinks.ok);
        let reconnect = handle_request(
            &mut backend,
            br#"{"operation":"reconnectUplink","stableHardwareId":"pci:0"}"#,
        );
        assert!(!reconnect.ok);
        assert_eq!(backend.calls, ["status", "uplinkStatus", "reconnectUplink"]);

        let unsafe_reconnect = handle_request(
            &mut backend,
            br#"{"operation":"reconnectUplink","stableHardwareId":"pci:0","command":"reboot"}"#,
        );
        assert!(!unsafe_reconnect.ok);
        assert_eq!(backend.calls, ["status", "uplinkStatus", "reconnectUplink"]);

        let valid_apply = handle_request(
            &mut backend,
            br#"{"operation":"apply","transactionId":"x","confirmationWindowSeconds":10,"roles":[]}"#,
        );
        assert!(!valid_apply.ok);
        assert_eq!(valid_apply.error.unwrap().code, "operationFailed");
        assert_eq!(
            backend.calls,
            ["status", "uplinkStatus", "reconnectUplink", "apply"]
        );

        let valid_multi = handle_request(
            &mut backend,
            br#"{"operation":"applyUplinks","transactionId":"multi","confirmationWindowSeconds":65,"roles":[{"stableHardwareId":"pci:0","role":"WAN"},{"stableHardwareId":"pci:1","role":"WAN"}],"policy":{"mode":"failover","orderedStableHardwareIds":["pci:0","pci:1"]},"connections":[{"stableHardwareId":"pci:0","connection":{"type":"dhcp"}},{"stableHardwareId":"pci:1","connection":{"type":"pppoe","username":"subscriber","password":"secret"}}]}"#,
        );
        assert!(!valid_multi.ok);
        assert_eq!(valid_multi.error.unwrap().code, "operationFailed");
        assert_eq!(
            backend.calls,
            [
                "status",
                "uplinkStatus",
                "reconnectUplink",
                "apply",
                "applyUplinks"
            ]
        );

        let undo = handle_request(&mut backend, br#"{"operation":"undo","transactionId":"x"}"#);
        assert!(!undo.ok);
        assert_eq!(
            backend.calls,
            [
                "status",
                "uplinkStatus",
                "reconnectUplink",
                "apply",
                "applyUplinks",
                "undo"
            ]
        );
    }

    #[test]
    fn multi_uplink_protocol_rejects_raw_configuration_and_redacts_pppoe() {
        let mut backend = Backend::default();
        let raw = handle_request(
            &mut backend,
            br#"{"operation":"applyUplinks","transactionId":"multi","confirmationWindowSeconds":65,"roles":[],"policy":{"mode":"failover","orderedStableHardwareIds":[]},"connections":[],"uci":"network.wan.proto=dhcp"}"#,
        );
        assert!(!raw.ok);
        assert_eq!(raw.error.unwrap().code, "invalidRequest");
        assert!(backend.calls.is_empty());

        let request: NetworkControlRequest = serde_json::from_slice(
            br#"{"operation":"applyUplinks","transactionId":"multi","confirmationWindowSeconds":65,"roles":[{"stableHardwareId":"pci:0","role":"WAN"},{"stableHardwareId":"pci:1","role":"WAN"}],"policy":{"mode":"loadBalance","uplinks":[{"stableHardwareId":"pci:0","weight":3},{"stableHardwareId":"pci:1","weight":1}]},"connections":[{"stableHardwareId":"pci:0","connection":{"type":"dhcp"}},{"stableHardwareId":"pci:1","connection":{"type":"pppoe","username":"subscriber","password":"do-not-print"}}]}"#,
        )
        .unwrap();
        let NetworkControlRequest::ApplyUplinks { connections, .. } = request else {
            panic!("expected multi-uplink request");
        };
        let debug = format!("{connections:?}");
        assert!(!debug.contains("subscriber"));
        assert!(!debug.contains("do-not-print"));
    }

    #[test]
    fn transaction_ids_are_bounded_and_path_neutral() {
        assert!(validate_transaction_id("role-change_01.ok").is_ok());
        assert!(validate_transaction_id("../../etc/shadow").is_err());
        assert!(validate_transaction_id(&"x".repeat(65)).is_err());
    }
}
