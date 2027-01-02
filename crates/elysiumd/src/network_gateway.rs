use crate::home_network::HomeNetworkSettings;
use crate::network_access::NetworkAccessSettings;
use crate::network_control::{
    NetworkControlResponse, RequestedMultiUplinkPolicy, RequestedRole,
    RequestedUplinkConnectionProfile,
};
use crate::network_role_transaction::{NetworkRoleTransaction, NetworkRoleTransactionState};
use serde::Deserialize;
use serde_json::{Value, json};
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

// Internal crash-recovery deadline; successful web changes commit before replying.
pub const CONTROL_COMMIT_DEADLINE_SECONDS: u64 = 65;
pub const CONTROL_RESPONSE_TIMEOUT_SECONDS: u64 = 30;

pub trait NetworkControlTransport: Send + Sync {
    fn send(&self, request: &[u8]) -> io::Result<Vec<u8>>;
}

pub trait NetworkGatewayClock: Send + Sync {
    fn now_epoch_seconds(&self) -> Result<u64, String>;
}

#[derive(Debug, Default)]
pub struct SystemNetworkGatewayClock;

impl NetworkGatewayClock for SystemNetworkGatewayClock {
    fn now_epoch_seconds(&self) -> Result<u64, String> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .map_err(|error| format!("system clock is before Unix epoch: {error}"))
    }
}

#[cfg(unix)]
#[derive(Debug, Clone)]
pub struct UnixNetworkControlTransport {
    socket_path: std::path::PathBuf,
}

#[cfg(unix)]
impl UnixNetworkControlTransport {
    pub fn new(socket_path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }
}

#[cfg(unix)]
impl NetworkControlTransport for UnixNetworkControlTransport {
    fn send(&self, request: &[u8]) -> io::Result<Vec<u8>> {
        use std::io::{Read, Write};
        use std::net::Shutdown;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        let mut stream = UnixStream::connect(&self.socket_path)?;
        stream.set_read_timeout(Some(Duration::from_secs(CONTROL_RESPONSE_TIMEOUT_SECONDS)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        stream.write_all(request)?;
        stream.write_all(b"\n")?;
        stream.shutdown(Shutdown::Write)?;
        let mut response = Vec::new();
        stream
            .take((crate::network_control::MAX_REQUEST_BYTES + 1) as u64)
            .read_to_end(&mut response)?;
        if response.len() > crate::network_control::MAX_REQUEST_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "network control response is too large",
            ));
        }
        Ok(response)
    }
}

#[derive(Debug)]
pub struct GatewayHttpResponse {
    pub status: u16,
    pub body: Value,
}

pub trait NetworkBusinessGateway: Send + Sync {
    fn enabled(&self) -> bool;
    fn handle(&self, method: &str, path: &str, body: &[u8]) -> GatewayHttpResponse;
}

#[derive(Debug, Default)]
pub struct DisabledNetworkBusinessGateway;

impl NetworkBusinessGateway for DisabledNetworkBusinessGateway {
    fn enabled(&self) -> bool {
        false
    }

    fn handle(&self, _method: &str, _path: &str, _body: &[u8]) -> GatewayHttpResponse {
        response(
            503,
            json!({
                "error": "network_changes_unavailable",
                "message": "network changes are disabled on this device"
            }),
        )
    }
}

pub struct LocalNetworkBusinessGateway<T, C> {
    transport: T,
    clock: C,
    sequence: AtomicU64,
}

impl<T, C> fmt::Debug for LocalNetworkBusinessGateway<T, C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LocalNetworkBusinessGateway")
            .finish_non_exhaustive()
    }
}

impl<T, C> LocalNetworkBusinessGateway<T, C> {
    pub fn new(transport: T, clock: C) -> Self {
        Self {
            transport,
            clock,
            sequence: AtomicU64::new(0),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApplyChangeBody {
    roles: Vec<RequestedRole>,
    profile: Option<RequestedUplinkConnectionProfile>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApplyUplinksBody {
    roles: Vec<RequestedRole>,
    policy: RequestedMultiUplinkPolicy,
    connections: Vec<RequestedUplinkConnectionProfile>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApplyConnectionBody {
    profile: RequestedUplinkConnectionProfile,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReconnectUplinkBody {
    stable_hardware_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StartProbeBody {
    stable_hardware_id: String,
    speed_test: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StopProbeBody {
    id: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApplyHomeNetworkBody {
    settings: HomeNetworkSettings,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApplyNetworkAccessBody {
    settings: NetworkAccessSettings,
}

impl<T, C> NetworkBusinessGateway for LocalNetworkBusinessGateway<T, C>
where
    T: NetworkControlTransport,
    C: NetworkGatewayClock,
{
    fn enabled(&self) -> bool {
        true
    }

    fn handle(&self, method: &str, path: &str, body: &[u8]) -> GatewayHttpResponse {
        if path == "/api/v1/network/uplinks/probe" {
            match method {
                "GET" => return self.probe(json!({"operation": "probeStatus"})),
                "POST" => return match serde_json::from_slice::<StartProbeBody>(body) {
                    Ok(req) if (1..=256).contains(&req.stable_hardware_id.len()) =>
                        self.probe(json!({"operation":"startProbe","stableHardwareId":req.stable_hardware_id,"speedTest":req.speed_test})),
                    _ => response(400, json!({"error":"invalid_request"})),
                },
                _ => return not_found()
            }
        }
        if method == "POST" && path == "/api/v1/network/uplinks/probe/cancel" {
            return match serde_json::from_slice::<StopProbeBody>(body) {
                Ok(req) if req.id > 0 => self.probe(json!({"operation":"cancelProbe","id":req.id})),
                _ => response(400, json!({"error":"invalid_request"})),
            };
        }
        if method == "GET" && path == "/api/v1/network/uplinks" {
            return self.uplink_status();
        }
        if method == "GET" && path == "/api/v1/network/home" {
            return self.home_network_status();
        }
        if method == "POST" && path == "/api/v1/network/home" {
            return self.apply_home_network(body);
        }
        if method == "GET" && path == "/api/v1/network/access" {
            return self.network_access_status();
        }
        if method == "POST" && path == "/api/v1/network/access" {
            return self.apply_network_access(body);
        }
        if method == "POST" && path == "/api/v1/network/uplinks/reconnect" {
            return self.reconnect_uplink(body);
        }
        if method == "GET" && path == "/api/v1/network/change" {
            return self.status();
        }
        if method == "POST" && path == "/api/v1/network/change" {
            return self.apply(body);
        }
        if method == "POST" && path == "/api/v1/network/change/uplinks" {
            return self.apply_uplinks(body);
        }
        if method == "POST" && path == "/api/v1/network/change/connection" {
            return self.apply_connection(body);
        }
        if method == "POST"
            && let Some((transaction_id, action)) = parse_change_action(path)
        {
            return match action {
                "complete" => self.complete(transaction_id),
                _ => not_found(),
            };
        }
        not_found()
    }
}

impl<T, C> LocalNetworkBusinessGateway<T, C>
where
    T: NetworkControlTransport,
    C: NetworkGatewayClock,
{
    fn home_network_status(&self) -> GatewayHttpResponse {
        self.call(json!({ "operation": "homeNetworkStatus" }))
            .and_then(|internal| {
                internal
                    .home_network
                    .ok_or_else(|| "network control omitted the home network status".to_owned())
            })
            .and_then(|value| serde_json::to_value(value).map_err(|error| error.to_string()))
            .map(|body| response(200, body))
            .unwrap_or_else(gateway_error)
    }

    fn apply_home_network(&self, body: &[u8]) -> GatewayHttpResponse {
        let request = match serde_json::from_slice::<ApplyHomeNetworkBody>(body) {
            Ok(request) => request,
            Err(error) => {
                return response(
                    400,
                    json!({ "error": "invalid_request", "message": error.to_string() }),
                );
            }
        };
        if let Err(error) = request.settings.validate() {
            return response(
                400,
                json!({ "error": "invalid_request", "message": error.to_string() }),
            );
        }
        let now = match self.clock.now_epoch_seconds() {
            Ok(now) => now,
            Err(message) => return gateway_error(message),
        };
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        let transaction_id = format!("web-home-{now}-{}-{sequence}", std::process::id());
        self.call(json!({
            "operation": "applyHomeNetwork",
            "transactionId": transaction_id,
            "confirmationWindowSeconds": CONTROL_COMMIT_DEADLINE_SECONDS,
            "saveImmediately": true,
            "settings": request.settings,
        }))
        .and_then(|internal| {
            internal
                .transaction
                .ok_or_else(|| "network control omitted the applied transaction".to_owned())
        })
        .map(|transaction| self.present(Some(&transaction)))
        .unwrap_or_else(operation_error)
    }

    fn network_access_status(&self) -> GatewayHttpResponse {
        self.call(json!({ "operation": "networkAccessStatus" }))
            .and_then(|internal| {
                internal
                    .network_access
                    .ok_or_else(|| "network control omitted the network access status".to_owned())
            })
            .and_then(|value| serde_json::to_value(value).map_err(|error| error.to_string()))
            .map(|body| response(200, body))
            .unwrap_or_else(gateway_error)
    }

    fn apply_network_access(&self, body: &[u8]) -> GatewayHttpResponse {
        let request = match serde_json::from_slice::<ApplyNetworkAccessBody>(body) {
            Ok(request) => request,
            Err(error) => {
                return response(
                    400,
                    json!({ "error": "invalid_request", "message": error.to_string() }),
                );
            }
        };
        let current = match self.call(json!({ "operation": "networkAccessStatus" })) {
            Ok(current) => current,
            Err(message) => return gateway_error(message),
        };
        let existing_ids = current
            .network_access
            .map(|snapshot| {
                snapshot
                    .dynamic_dns
                    .into_iter()
                    .map(|value| value.id)
                    .chain(snapshot.vpn.into_iter().map(|value| value.id))
                    .collect()
            })
            .unwrap_or_default();
        if let Err(error) = request.settings.validate(&existing_ids) {
            return response(
                400,
                json!({ "error": "invalid_request", "message": error.to_string() }),
            );
        }
        let now = match self.clock.now_epoch_seconds() {
            Ok(now) => now,
            Err(message) => return gateway_error(message),
        };
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        let transaction_id = format!("web-access-{now}-{}-{sequence}", std::process::id());
        self.call(json!({
            "operation": "applyNetworkAccess",
            "transactionId": transaction_id,
            "confirmationWindowSeconds": CONTROL_COMMIT_DEADLINE_SECONDS,
            "saveImmediately": true,
            "settings": request.settings,
        }))
        .and_then(|internal| {
            internal
                .transaction
                .ok_or_else(|| "network control omitted the applied transaction".to_owned())
        })
        .map(|transaction| self.present(Some(&transaction)))
        .unwrap_or_else(operation_error)
    }

    fn probe(&self, request: serde_json::Value) -> GatewayHttpResponse {
        self.call(request)
            .and_then(|internal| {
                internal
                    .probe
                    .ok_or_else(|| "missing dial probe status".to_owned())
            })
            .and_then(|probe| serde_json::to_value(probe).map_err(|error| error.to_string()))
            .map(|body| response(200, body))
            .unwrap_or_else(operation_error)
    }

    fn uplink_status(&self) -> GatewayHttpResponse {
        self.call(json!({ "operation": "uplinkStatus" }))
            .and_then(|internal| {
                internal
                    .uplinks
                    .ok_or_else(|| "network control omitted the uplink status".to_owned())
            })
            .and_then(|uplinks| serde_json::to_value(uplinks).map_err(|error| error.to_string()))
            .map(|body| response(200, body))
            .unwrap_or_else(gateway_error)
    }

    fn reconnect_uplink(&self, body: &[u8]) -> GatewayHttpResponse {
        let request = match serde_json::from_slice::<ReconnectUplinkBody>(body) {
            Ok(request)
                if !request.stable_hardware_id.is_empty()
                    && request.stable_hardware_id.len() <= 256 =>
            {
                request
            }
            Ok(_) => {
                return response(
                    400,
                    json!({ "error": "invalid_request", "message": "stableHardwareId is required" }),
                );
            }
            Err(error) => {
                return response(
                    400,
                    json!({ "error": "invalid_request", "message": error.to_string() }),
                );
            }
        };
        self.call(json!({
            "operation": "reconnectUplink",
            "stableHardwareId": request.stable_hardware_id,
        }))
        .and_then(|internal| {
            internal
                .uplinks
                .ok_or_else(|| "network control omitted the uplink status".to_owned())
        })
        .and_then(|uplinks| serde_json::to_value(uplinks).map_err(|error| error.to_string()))
        .map(|body| response(200, body))
        .unwrap_or_else(operation_error)
    }

    fn status(&self) -> GatewayHttpResponse {
        self.call(json!({ "operation": "status" }))
            .map(|internal| self.present(internal.transaction.as_ref()))
            .unwrap_or_else(gateway_error)
    }

    fn apply(&self, body: &[u8]) -> GatewayHttpResponse {
        let request = match serde_json::from_slice::<ApplyChangeBody>(body) {
            Ok(request) if !request.roles.is_empty() => request,
            Ok(_) => {
                return response(
                    400,
                    json!({ "error": "invalid_request", "message": "roles must not be empty" }),
                );
            }
            Err(error) => {
                return response(
                    400,
                    json!({ "error": "invalid_request", "message": error.to_string() }),
                );
            }
        };
        if let Some(profile) = &request.profile {
            let mut wan = request
                .roles
                .iter()
                .filter(|role| role.role == crate::contract::PortRole::Wan);
            if wan
                .next()
                .is_none_or(|role| role.stable_hardware_id != profile.stable_hardware_id)
                || wan.next().is_some()
                || profile.stable_hardware_id.is_empty()
                || profile.stable_hardware_id.len() > 256
            {
                return response(
                    400,
                    json!({"error":"invalid_request","message":"the connection profile must match the single selected WAN"}),
                );
            }
        }
        let now = match self.clock.now_epoch_seconds() {
            Ok(now) => now,
            Err(message) => return gateway_error(message),
        };
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        let transaction_id = format!("web-{now}-{}-{sequence}", std::process::id());
        let mut operation = json!({
            "operation": "apply",
            "transactionId": transaction_id,
            "confirmationWindowSeconds": CONTROL_COMMIT_DEADLINE_SECONDS,
            "saveImmediately": true,
            "roles": request.roles,
        });
        if let Some(profile) = request.profile {
            operation["profile"] = json!(profile);
        }
        self.call(operation)
            .and_then(|internal| {
                internal
                    .transaction
                    .ok_or_else(|| "network control omitted the applied transaction".to_owned())
            })
            .map(|transaction| self.present(Some(&transaction)))
            .unwrap_or_else(operation_error)
    }

    fn apply_uplinks(&self, body: &[u8]) -> GatewayHttpResponse {
        let request = match serde_json::from_slice::<ApplyUplinksBody>(body) {
            Ok(request)
                if !request.roles.is_empty()
                    && request
                        .roles
                        .iter()
                        .any(|role| role.role == crate::contract::PortRole::Wan)
                    && request.connections.len() >= 2 =>
            {
                request
            }
            Ok(_) => {
                return response(
                    400,
                    json!({ "error": "invalid_request", "message": "multi-uplink changes require complete roles, at least two uplinks, and connection profiles" }),
                );
            }
            Err(error) => {
                return response(
                    400,
                    json!({ "error": "invalid_request", "message": error.to_string() }),
                );
            }
        };
        let now = match self.clock.now_epoch_seconds() {
            Ok(now) => now,
            Err(message) => return gateway_error(message),
        };
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        let transaction_id = format!("web-{now}-{}-{sequence}", std::process::id());
        self.call(json!({
            "operation": "applyUplinks",
            "transactionId": transaction_id,
            "confirmationWindowSeconds": CONTROL_COMMIT_DEADLINE_SECONDS,
            "saveImmediately": true,
            "roles": request.roles,
            "policy": request.policy,
            "connections": request.connections,
        }))
        .and_then(|internal| {
            internal
                .transaction
                .ok_or_else(|| "network control omitted the applied transaction".to_owned())
        })
        .map(|transaction| self.present(Some(&transaction)))
        .unwrap_or_else(operation_error)
    }

    fn apply_connection(&self, body: &[u8]) -> GatewayHttpResponse {
        let request = match serde_json::from_slice::<ApplyConnectionBody>(body) {
            Ok(value)
                if !value.profile.stable_hardware_id.is_empty()
                    && value.profile.stable_hardware_id.len() <= 256 =>
            {
                value
            }
            _ => {
                return response(
                    400,
                    json!({"error":"invalid_request", "message":"a typed WAN connection and hardware identity are required"}),
                );
            }
        };
        let now = match self.clock.now_epoch_seconds() {
            Ok(now) => now,
            Err(error) => return gateway_error(error),
        };
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        self.call(json!({
            "operation":"applyConnection",
            "transactionId":format!("web-connection-{now}-{}-{sequence}",std::process::id()),
            "confirmationWindowSeconds":CONTROL_COMMIT_DEADLINE_SECONDS,
            "saveImmediately":true,
            "profile":request.profile,
        }))
        .and_then(|r| {
            r.transaction
                .ok_or_else(|| "network control omitted the applied transaction".to_owned())
        })
        .map(|t| self.present(Some(&t)))
        .unwrap_or_else(operation_error)
    }

    fn complete(&self, transaction_id: &str) -> GatewayHttpResponse {
        if !valid_path_transaction_id(transaction_id) {
            return not_found();
        }
        let current = match self.call(json!({ "operation": "status" })) {
            Ok(response) => response.transaction,
            Err(message) => return gateway_error(message),
        };
        let Some(current) = current else {
            return response(
                409,
                json!({ "error": "no_active_change", "message": "no network change exists" }),
            );
        };
        if current.transaction_id != transaction_id {
            return response(
                409,
                json!({ "error": "change_replaced", "message": "the active network change has a different ID" }),
            );
        }
        if current.state != NetworkRoleTransactionState::AwaitingConfirmation {
            return self.present(Some(&current));
        }
        self.call(json!({
            "operation": "confirm",
            "transactionId": transaction_id,
        }))
        .and_then(|internal| {
            internal
                .transaction
                .ok_or_else(|| "network control omitted the saved transaction".to_owned())
        })
        .map(|transaction| self.present(Some(&transaction)))
        .unwrap_or_else(operation_error)
    }

    fn call(&self, request: Value) -> Result<NetworkControlResponse, String> {
        let request = serde_json::to_vec(&request).map_err(|error| error.to_string())?;
        let bytes = self
            .transport
            .send(&request)
            .map_err(|error| format!("network control is unavailable: {error}"))?;
        let response: NetworkControlResponse = serde_json::from_slice(&bytes)
            .map_err(|error| format!("network control returned an invalid response: {error}"))?;
        if response.ok {
            Ok(response)
        } else {
            Err(response
                .error
                .map(|error| error.message)
                .unwrap_or_else(|| "network control rejected the request".to_owned()))
        }
    }

    fn present(&self, transaction: Option<&NetworkRoleTransaction>) -> GatewayHttpResponse {
        let change = transaction.map(|transaction| {
            let state = match transaction.state {
                NetworkRoleTransactionState::Prepared
                | NetworkRoleTransactionState::AwaitingConfirmation => "stabilizing",
                NetworkRoleTransactionState::Committed => "saved",
                NetworkRoleTransactionState::RollbackRequired => "reverting",
                NetworkRoleTransactionState::RolledBack => "reverted",
            };
            json!({
                "transactionId": transaction.transaction_id,
                "state": state,
                "secondsRemaining": 0,
                "canUndo": false,
                "automaticSaveAt": null,
            })
        });
        response(
            200,
            json!({ "schemaVersion": 1, "source": "device", "change": change }),
        )
    }
}

fn parse_change_action(path: &str) -> Option<(&str, &str)> {
    let remainder = path.strip_prefix("/api/v1/network/change/")?;
    let (transaction_id, action) = remainder.split_once('/')?;
    if transaction_id.is_empty() || action.contains('/') {
        return None;
    }
    Some((transaction_id, action))
}

fn valid_path_transaction_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn response(status: u16, body: Value) -> GatewayHttpResponse {
    GatewayHttpResponse { status, body }
}

fn not_found() -> GatewayHttpResponse {
    response(
        404,
        json!({ "error": "not_found", "message": "unknown network change endpoint" }),
    )
}

fn gateway_error(message: String) -> GatewayHttpResponse {
    response(
        503,
        json!({ "error": "network_control_unavailable", "message": message }),
    )
}

fn operation_error(message: String) -> GatewayHttpResponse {
    response(
        409,
        json!({ "error": "network_change_rejected", "message": message }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Transport {
        requests: Mutex<Vec<Value>>,
        responses: Mutex<Vec<Vec<u8>>>,
    }

    impl Transport {
        fn with_responses(responses: Vec<Value>) -> Self {
            Self {
                requests: Mutex::new(Vec::new()),
                responses: Mutex::new(
                    responses
                        .into_iter()
                        .rev()
                        .map(|value| serde_json::to_vec(&value).unwrap())
                        .collect(),
                ),
            }
        }
    }

    impl NetworkControlTransport for Transport {
        fn send(&self, request: &[u8]) -> io::Result<Vec<u8>> {
            self.requests
                .lock()
                .unwrap()
                .push(serde_json::from_slice(request).unwrap());
            self.responses
                .lock()
                .unwrap()
                .pop()
                .ok_or_else(|| io::Error::other("missing fixture response"))
        }
    }

    struct Clock(u64);
    impl NetworkGatewayClock for Clock {
        fn now_epoch_seconds(&self) -> Result<u64, String> {
            Ok(self.0)
        }
    }

    fn transaction(state: &str, deadline: u64) -> Value {
        json!({
            "schemaVersion": 1,
            "ok": true,
            "transaction": {
                "transactionId": "tx-1",
                "previousConfigSha256": "a".repeat(64),
                "candidateConfigSha256": "b".repeat(64),
                "confirmationWindowSeconds": 65,
                "confirmationDeadlineEpochSeconds": deadline,
                "state": state,
            }
        })
    }

    #[test]
    fn probe_allows_only_typed_operations_without_login_or_target_overrides() {
        let status =
            json!({"schemaVersion":1,"ok":true,"probe":crate::dial_probe::ProbeStatus::default()});
        let transport = Transport::with_responses(vec![status.clone(), status.clone(), status]);
        let gateway = LocalNetworkBusinessGateway::new(transport, Clock(100));
        let path = "/api/v1/network/uplinks/probe";
        for body in [
            r#"{"stableHardwareId":"a","speedTest":true,"url":"file:///"}"#,
            r#"{"stableHardwareId":"a","speedTest":true,"password":"ignored"}"#,
            r#"{"stableHardwareId":"a"}"#,
            r#"{"stableHardwareId":"","speedTest":false}"#,
        ] {
            assert_eq!(gateway.handle("POST", path, body.as_bytes()).status, 400);
        }
        assert_eq!(gateway.handle("GET", path, b"").body["phase"], "idle");
        assert_eq!(
            gateway
                .handle(
                    "POST",
                    path,
                    br#"{"stableHardwareId":"a","speedTest":false}"#
                )
                .status,
            200
        );
        assert_eq!(
            gateway
                .handle("POST", &format!("{path}/cancel"), br#"{"id":0}"#)
                .status,
            400
        );
        assert_eq!(
            gateway
                .handle("POST", &format!("{path}/cancel"), br#"{"id":7}"#)
                .status,
            200
        );
        let sent = gateway.transport.requests.lock().unwrap();
        assert_eq!(sent[0], json!({"operation":"probeStatus"}));
        assert_eq!(
            sent[1],
            json!({"operation":"startProbe","stableHardwareId":"a","speedTest":false})
        );
        assert_eq!(sent[2], json!({"operation":"cancelProbe","id":7}));
    }

    #[test]
    fn apply_requests_native_immediate_save_and_never_accepts_raw_config() {
        let transport = Transport::with_responses(vec![transaction("awaitingConfirmation", 165)]);
        let gateway = LocalNetworkBusinessGateway::new(transport, Clock(100));
        let result = gateway.handle(
            "POST",
            "/api/v1/network/change",
            br#"{"roles":[{"stableHardwareId":"pci:0","role":"WAN"}],"confirmationWindowSeconds":1}"#,
        );
        assert_eq!(result.status, 400);

        let result = gateway.handle(
            "POST",
            "/api/v1/network/change",
            br#"{"roles":[{"stableHardwareId":"pci:0","role":"WAN"}]}"#,
        );
        assert_eq!(result.status, 200, "{:?}", result.body);
        assert_eq!(result.body["change"]["secondsRemaining"], 0);
        assert_eq!(result.body["change"]["canUndo"], false);
        assert!(result.body["change"]["automaticSaveAt"].is_null());
        let request = gateway.transport.requests.lock().unwrap()[0].clone();
        assert_eq!(
            request["confirmationWindowSeconds"],
            CONTROL_COMMIT_DEADLINE_SECONDS
        );
        assert!(request.get("config").is_none());
        assert_eq!(request["saveImmediately"], true);
    }

    #[test]
    fn combined_wan_change_requires_profile_for_the_selected_port() {
        let transport = Transport::with_responses(vec![transaction("awaitingConfirmation", 165)]);
        let gateway = LocalNetworkBusinessGateway::new(transport, Clock(100));
        let request = |id: &str| {
            json!({
                "roles":[{"stableHardwareId":"pci:0","role":"LAN"},{"stableHardwareId":"pci:1","role":"WAN"}],
                "profile":{"stableHardwareId":id,"connection":{"type":"dhcp"}},
            })
            .to_string()
        };
        assert_eq!(
            gateway
                .handle(
                    "POST",
                    "/api/v1/network/change",
                    request("pci:0").as_bytes()
                )
                .status,
            400
        );
        assert_eq!(
            gateway
                .handle(
                    "POST",
                    "/api/v1/network/change",
                    request("pci:1").as_bytes()
                )
                .status,
            200
        );
        let requests = gateway.transport.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0]["operation"], "apply");
        assert_eq!(requests[0]["profile"]["stableHardwareId"], "pci:1");
        assert_eq!(
            requests[0]["confirmationWindowSeconds"],
            CONTROL_COMMIT_DEADLINE_SECONDS
        );
    }

    #[test]
    fn single_wan_gateway_requires_typed_profile_and_immediate_save() {
        let transport = Transport::with_responses(vec![transaction("awaitingConfirmation", 165)]);
        let gateway = LocalNetworkBusinessGateway::new(transport, Clock(100));
        for body in [
            br#"{"profile":{"stableHardwareId":"pci:0","connection":{"type":"dhcp"}},"config":"raw"}"#.as_slice(),
            br#"{"profile":{"stableHardwareId":"pci:0","connection":{"type":"dhcp"}},"confirmationWindowSeconds":1}"#.as_slice(),
            br#"{"profile":{"stableHardwareId":"pci:0","connection":{"type":"shell","command":"reboot"}}}"#.as_slice(),
        ] {
            assert_eq!(gateway.handle("POST", "/api/v1/network/change/connection", body).status, 400);
        }
        let result = gateway.handle(
            "POST",
            "/api/v1/network/change/connection",
            br#"{"profile":{"stableHardwareId":"pci:0","connection":{"type":"dhcp"}}}"#,
        );
        assert_eq!(result.status, 200);
        let requests = gateway.transport.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0]["operation"], "applyConnection");
        assert_eq!(
            requests[0]["confirmationWindowSeconds"],
            CONTROL_COMMIT_DEADLINE_SECONDS
        );
        assert!(requests[0].get("roles").is_none());
    }

    #[test]
    fn multi_session_request_uses_one_wan_role_and_multiple_typed_sessions() {
        let transport = Transport::with_responses(vec![transaction("awaitingConfirmation", 165)]);
        let gateway = LocalNetworkBusinessGateway::new(transport, Clock(100));
        let result = gateway.handle("POST","/api/v1/network/change/uplinks",
            br##"{"roles":[{"stableHardwareId":"pci:0","role":"WAN"},{"stableHardwareId":"pci:1","role":"LAN"}],"policy":{"mode":"failover","orderedStableHardwareIds":["pci:0","pci:0#2"]},"connections":[{"stableHardwareId":"pci:0","connection":{"type":"existingInterface","interfaceName":"wan"}},{"stableHardwareId":"pci:0#2","connection":{"type":"reusePppoe"}}]}"##);
        assert_eq!(result.status, 200);
        let request = gateway.transport.requests.lock().unwrap()[0].clone();
        assert_eq!(
            request["connections"][1]["connection"]["type"],
            "reusePppoe"
        );
    }

    #[test]
    fn multi_uplink_gateway_forwards_only_typed_profiles_and_immediate_save() {
        let transport = Transport::with_responses(vec![transaction("awaitingConfirmation", 165)]);
        let gateway = LocalNetworkBusinessGateway::new(transport, Clock(100));
        let result = gateway.handle(
            "POST",
            "/api/v1/network/change/uplinks",
            br#"{"roles":[{"stableHardwareId":"pci:0","role":"WAN"},{"stableHardwareId":"pci:1","role":"WAN"}],"policy":{"mode":"failover","orderedStableHardwareIds":["pci:0","pci:1"]},"connections":[{"stableHardwareId":"pci:0","connection":{"type":"dhcp"}},{"stableHardwareId":"pci:1","connection":{"type":"pppoe","username":"subscriber","password":"secret"}}]}"#,
        );
        assert_eq!(result.status, 200);
        let request = gateway.transport.requests.lock().unwrap()[0].clone();
        assert_eq!(request["operation"], "applyUplinks");
        assert_eq!(
            request["confirmationWindowSeconds"],
            CONTROL_COMMIT_DEADLINE_SECONDS
        );
        assert_eq!(request["connections"][1]["connection"]["type"], "pppoe");
        assert!(request.get("uci").is_none());
        assert!(request.get("path").is_none());

        let rejected = gateway.handle(
            "POST",
            "/api/v1/network/change/uplinks",
            br#"{"roles":[],"policy":{"mode":"failover","orderedStableHardwareIds":[]},"connections":[],"uci":"network.wan.proto=dhcp"}"#,
        );
        assert_eq!(rejected.status, 400);
    }

    #[test]
    fn undo_is_no_longer_a_public_network_action() {
        let gateway =
            LocalNetworkBusinessGateway::new(Transport::with_responses(vec![]), Clock(110));
        assert_eq!(
            gateway
                .handle("POST", "/api/v1/network/change/tx-1/undo", b"")
                .status,
            404
        );
        assert!(gateway.transport.requests.lock().unwrap().is_empty());
    }

    #[test]
    fn legacy_pending_change_can_complete_without_waiting_sixty_seconds() {
        let transport = Transport::with_responses(vec![
            transaction("awaitingConfirmation", 165),
            transaction("committed", 165),
        ]);
        let gateway = LocalNetworkBusinessGateway::new(transport, Clock(100));
        let result = gateway.handle("POST", "/api/v1/network/change/tx-1/complete", b"");
        assert_eq!(result.status, 200);
        assert_eq!(result.body["change"]["state"], "saved");
        let requests = gateway.transport.requests.lock().unwrap();
        assert_eq!(requests[0]["operation"], "status");
        assert_eq!(requests[1]["operation"], "confirm");
    }

    #[test]
    fn disabled_gateway_fails_closed() {
        let result = DisabledNetworkBusinessGateway.handle(
            "POST",
            "/api/v1/network/change",
            br#"{"roles":[]}"#,
        );
        assert_eq!(result.status, 503);
    }

    #[test]
    fn uplink_status_and_reconnect_use_stable_hardware_identity_only() {
        let uplinks = json!({
            "schemaVersion": 1,
            "source": "openwrt",
            "observedAtEpochSeconds": 100,
            "uplinks": [{
                "stableHardwareId": "pci:0000:02:00.0|vendor:8086|device:15f3",
                "kernelName": "eth1",
                "interfaceName": "wan",
                "connection": "dhcp",
                "state": "offline",
                "reason": "addressUnavailable",
                "physicalLink": "connected",
                "health": "offline",
                "ipv4Address": null,
                "uptimeSeconds": null,
                "canReconnect": true,
                "automaticReconnect": {
                    "enabled": true,
                    "state": "scheduled",
                    "attempts": 1,
                    "nextAttemptAt": 105
                }
            }]
        });
        let transport = Transport::with_responses(vec![
            json!({ "schemaVersion": 1, "ok": true, "uplinks": uplinks }),
            json!({ "schemaVersion": 1, "ok": true, "uplinks": uplinks }),
        ]);
        let gateway = LocalNetworkBusinessGateway::new(transport, Clock(100));
        let status = gateway.handle("GET", "/api/v1/network/uplinks", b"");
        assert_eq!(status.status, 200);
        let reconnect = gateway.handle(
            "POST",
            "/api/v1/network/uplinks/reconnect",
            br#"{"stableHardwareId":"pci:0000:02:00.0|vendor:8086|device:15f3"}"#,
        );
        assert_eq!(reconnect.status, 200);
        let requests = gateway.transport.requests.lock().unwrap();
        assert_eq!(requests[0], json!({ "operation": "uplinkStatus" }));
        assert_eq!(requests[1]["operation"], "reconnectUplink");
        assert!(requests[1].get("interfaceName").is_none());

        let rejected = gateway.handle(
            "POST",
            "/api/v1/network/uplinks/reconnect",
            br#"{"stableHardwareId":"pci:1","command":"reboot"}"#,
        );
        assert_eq!(rejected.status, 400);
    }

    #[test]
    fn home_network_gateway_forwards_only_valid_product_settings() {
        let transport = Transport::with_responses(vec![transaction("awaitingConfirmation", 165)]);
        let gateway = LocalNetworkBusinessGateway::new(transport, Clock(100));
        let result = gateway.handle(
            "POST",
            "/api/v1/network/home",
            br#"{"settings":{"routerAddress":"192.168.8.1","prefixLength":24,"addressAssignment":{"mode":"automatic","start":"192.168.8.20","end":"192.168.8.119","leaseHours":12},"dns":{"mode":"custom","servers":["1.1.1.1","2606:4700:4700::1111"]},"ipv6":"automatic"}}"#,
        );
        assert_eq!(result.status, 200, "{:?}", result.body);
        let request = gateway.transport.requests.lock().unwrap()[0].clone();
        assert_eq!(request["operation"], "applyHomeNetwork");
        assert_eq!(
            request["confirmationWindowSeconds"],
            CONTROL_COMMIT_DEADLINE_SECONDS
        );
        assert!(request.get("uci").is_none());
        assert!(request.get("path").is_none());

        let rejected = gateway.handle(
            "POST",
            "/api/v1/network/home",
            br#"{"settings":{"routerAddress":"8.8.8.8","prefixLength":24,"addressAssignment":{"mode":"manual"},"dns":{"mode":"router"},"ipv6":"automatic"},"command":"reboot"}"#,
        );
        assert_eq!(rejected.status, 400);
    }

    #[test]
    fn network_access_gateway_keeps_firewall_defaults_and_forwards_only_typed_settings() {
        let current = json!({
            "schemaVersion": 1,
            "source": "openwrt",
            "firewallProtection": "standard",
            "routes": [],
            "portForwards": [],
            "dynamicDns": [],
            "vpn": []
        });
        let transport = Transport::with_responses(vec![
            json!({ "schemaVersion": 1, "ok": true, "networkAccess": current }),
            transaction("awaitingConfirmation", 165),
        ]);
        let gateway = LocalNetworkBusinessGateway::new(transport, Clock(100));
        let result = gateway.handle(
            "POST",
            "/api/v1/network/access",
            br#"{"settings":{"routes":[],"portForwards":[{"id":"nas","label":"NAS","enabled":true,"protocol":"tcp","externalPort":8443,"internalAddress":"192.168.1.20","internalPort":443}],"dynamicDns":[],"vpn":[]}}"#,
        );
        assert_eq!(result.status, 200, "{:?}", result.body);
        let requests = gateway.transport.requests.lock().unwrap();
        assert_eq!(requests[0]["operation"], "networkAccessStatus");
        assert_eq!(requests[1]["operation"], "applyNetworkAccess");
        assert_eq!(
            requests[1]["confirmationWindowSeconds"],
            CONTROL_COMMIT_DEADLINE_SECONDS
        );
        assert!(requests[1].get("uci").is_none());
        assert!(requests[1].get("firewallDefault").is_none());
    }
}
