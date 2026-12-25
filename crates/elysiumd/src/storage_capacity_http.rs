//! Physical capacity operations use the existing administrator session and native executor.
//! A delivered 202 only accepts work; filesystem growth must be verified before success.
use super::*;
use crate::auth::{SecureRandom, SystemSecureRandom};
use serde::{Deserialize, Serialize};
use std::sync::{Mutex, mpsc};

pub(super) const PATH: &str = "/api/v1/storage/capacity";
const MAX_INTENT_BYTES: usize = 512;
static LATEST: Mutex<SnapshotState> = Mutex::new(SnapshotState {
    plan: None,
    task: None,
});

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Intent {
    action: Action,
    plan_id: String,
    #[serde(default, deserialize_with = "specified_bytes")]
    target_partition_bytes: Option<u64>,
}

fn specified_bytes<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Option<u64>, D::Error> {
    u64::deserialize(input).map(Some)
}
#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
enum Action {
    ExpandApplications,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
enum State {
    Accepted,
    Running,
    RebootRequired,
    Failed,
    Succeeded,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Task {
    id: String,
    action: Action,
    plan_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_partition_bytes: Option<u64>,
    state: State,
    error: Option<&'static str>,
}

impl Task {
    fn active(&self) -> bool {
        matches!(self.state, State::Accepted | State::Running)
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Plan {
    schema_version: u32,
    plan_id: String,
    status: String,
    disk_guid: String,
    data_partuuid: String,
    current_partition_bytes: u64,
    target_partition_bytes: u64,
    filesystem_bytes: u64,
    kernel_partition_bytes: u64,
    reboot_required: bool,
    stale_backup_gpt_detected: bool,
    data_start_sector: u64,
    partition_move_required: bool,
    power_loss_atomic: bool,
}

fn plan_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl Plan {
    fn parse(value: serde_json::Value) -> io::Result<Self> {
        let plan: Self = serde_json::from_value(value).map_err(io::Error::other)?;
        if plan.schema_version != 1
            || !plan_id(&plan.plan_id)
            || !matches!(
                plan.status.as_str(),
                "EXPANSION_AVAILABLE" | "PARTITION_READY" | "READY"
            )
            || plan.disk_guid.len() != 36
            || plan.data_partuuid.len() != 36
            || plan.current_partition_bytes == 0
            || plan.target_partition_bytes < plan.current_partition_bytes
            || plan.kernel_partition_bytes != plan.current_partition_bytes
            || plan.filesystem_bytes == 0
            || plan.filesystem_bytes > plan.current_partition_bytes
            || plan.target_partition_bytes > (1_u64 << 44)
            || plan.data_start_sector == 0
            || plan.partition_move_required
            || plan.power_loss_atomic
            || plan.reboot_required
        {
            return Err(io::Error::other("invalid native capacity plan"));
        }
        Ok(plan)
    }
}

struct SnapshotState {
    plan: Option<Plan>,
    task: Option<Task>,
}

fn snapshot(state: &SnapshotState, busy: bool) -> serde_json::Value {
    // These capabilities describe this online endpoint. The offline endpoint
    // inspects the installed boot layout independently before offering changes.
    json!({"schemaVersion":1,"busy":busy,"plan":state.plan,"task":state.task,
    "capabilities":{
        "expandApplications":{"available":state.plan.is_some() && !busy,"requiresMaintenance":false},
        "resizeSystem":{"available":false,"requiresMaintenance":true},
        "shrinkApplications":{"available":false,"requiresMaintenance":true},
        "movePartitions":{"available":false,"requiresMaintenance":true}
    }})
}

pub(super) fn route(
    request: &Request,
    source: RuntimeSource,
    authentication: &Arc<dyn AuthenticationService>,
) -> (Response, Option<mpsc::Sender<()>>) {
    route_with(
        request,
        source,
        authentication,
        crate::system_update_install::data_partition_plan,
        |intent| {
            crate::system_update_install::expand_data_partition_to(
                &intent.plan_id,
                intent.target_partition_bytes,
            )
        },
    )
}

fn route_with(
    request: &Request,
    source: RuntimeSource,
    authentication: &Arc<dyn AuthenticationService>,
    inspect: impl FnOnce() -> io::Result<serde_json::Value>,
    execute: impl FnOnce(Intent) -> io::Result<serde_json::Value> + Send + 'static,
) -> (Response, Option<mpsc::Sender<()>>) {
    let fail = |status, code| {
        (
            auth_response(crate::package_submission::refuse(status, code)),
            None,
        )
    };
    if !authentication.enabled() {
        return fail(503, "authentication_required");
    }
    if !matches!(request.method.as_str(), "GET" | "POST") {
        return fail(405, "method_not_allowed");
    }
    let capability = if request.method == "GET" {
        Capability::SystemRead
    } else {
        Capability::SystemUpdateWrite
    };
    if let Err(response) = authentication.authorize(auth_request(request), capability) {
        return (auth_response(response), None);
    }
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return fail(503, "live_source_required");
    }
    let intent = if request.method == "GET" {
        if !request.body.is_empty() {
            return fail(400, "unexpected_request_body");
        }
        None
    } else {
        if !request.content_type.as_deref().is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"))
        }) {
            return fail(415, "json_required");
        }
        if request.body.len() > MAX_INTENT_BYTES {
            return fail(413, "capacity_intent_too_large");
        }
        let Ok(intent) = serde_json::from_slice::<Intent>(&request.body) else {
            return fail(400, "invalid_capacity_intent");
        };
        if !plan_id(&intent.plan_id)
            || intent.target_partition_bytes.is_some_and(|target| {
                target == 0 || target > (1_u64 << 44) || !target.is_multiple_of(1024 * 1024)
            })
        {
            return fail(400, "invalid_capacity_intent");
        }
        Some(intent)
    };
    let Ok(mut latest) = LATEST.lock() else {
        return fail(503, "capacity_unavailable");
    };
    if latest.task.as_ref().is_some_and(Task::active) {
        // No native disk inspection while a capacity worker owns the disk barrier.
        return if intent.is_none() {
            (json_response(200, "OK", snapshot(&latest, true)), None)
        } else {
            fail(409, "capacity_busy")
        };
    }
    latest.plan = match inspect().and_then(Plan::parse) {
        Ok(plan) => Some(plan),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            if intent.is_some() {
                return fail(409, "system_mutation_busy");
            }
            return (json_response(200, "OK", snapshot(&latest, true)), None);
        }
        Err(_) => {
            latest.plan = None;
            return fail(503, "capacity_unavailable");
        }
    };
    let Some(intent) = intent else {
        return (json_response(200, "OK", snapshot(&latest, false)), None);
    };
    let Some(plan) = latest
        .plan
        .as_ref()
        .filter(|plan| plan.plan_id == intent.plan_id)
    else {
        return fail(409, "capacity_plan_changed");
    };
    if intent.target_partition_bytes.is_some_and(|target| {
        target < plan.current_partition_bytes
            || target > plan.target_partition_bytes
            || (target == plan.current_partition_bytes && plan.filesystem_bytes == target)
    }) {
        return fail(400, "capacity_target_out_of_range");
    }
    let mut nonce = [0; 16];
    if SystemSecureRandom.fill(&mut nonce).is_err() {
        return fail(503, "capacity_unavailable");
    }
    let task = Task {
        id: crate::system_update_bundle::hex_sha256(&nonce),
        action: intent.action,
        plan_id: intent.plan_id.clone(),
        target_partition_bytes: intent.target_partition_bytes,
        state: State::Accepted,
        error: None,
    };
    let id = task.id.clone();
    let auth = Arc::clone(authentication);
    let request = request.clone();
    let (start, wait) = mpsc::channel();
    if std::thread::Builder::new()
        .name("storage-capacity".into())
        .spawn(move || {
            if wait.recv_timeout(Duration::from_secs(5)).is_err() {
                set_state(&id, State::Failed, Some("submission_not_delivered"));
                return;
            }
            if auth
                .authorize(auth_request(&request), Capability::SystemUpdateWrite)
                .is_err()
            {
                set_state(&id, State::Failed, Some("authorization_expired"));
                return;
            }
            set_state(&id, State::Running, None);
            // The native helper revalidates the plan while holding its own exclusive mutation barrier.
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| execute(intent)));
            let (state, error) = match result {
                Ok(Ok(value)) => match value.get("status").and_then(serde_json::Value::as_str) {
                    Some("READY")
                        if value
                            .get("rebootRequired")
                            .and_then(serde_json::Value::as_bool)
                            == Some(false) =>
                    {
                        (State::Succeeded, None)
                    }
                    Some("PARTITION_READY_REBOOT_REQUIRED") => (State::RebootRequired, None),
                    Some(
                        "PARTITION_READY_FILESYSTEM_GROWTH_PENDING" | "FILESYSTEM_GROWTH_PENDING",
                    ) => (State::Failed, Some("filesystem_growth_pending")),
                    _ => (State::Failed, Some("capacity_action_refused")),
                },
                Ok(Err(error)) if error.kind() == io::ErrorKind::WouldBlock => {
                    (State::Failed, Some("capacity_plan_changed_or_busy"))
                }
                _ => (State::Failed, Some("capacity_action_refused")),
            };
            // Raw helper results can contain local recovery paths and are never exposed over HTTP.
            set_state(&id, state, error);
        })
        .is_err()
    {
        return fail(503, "capacity_unavailable");
    }
    latest.task = Some(task);
    (
        json_response(202, "Accepted", snapshot(&latest, true)),
        Some(start),
    )
}

fn auth_request(request: &Request) -> AuthRequest<'_> {
    AuthRequest {
        method: &request.method,
        path: &request.path,
        content_type: request.content_type.as_deref(),
        host: request.host.as_deref(),
        origin: request.origin.as_deref(),
        cookie: request.cookie.as_deref(),
        csrf_token: request.csrf_token.as_deref(),
        body: &request.body,
    }
}

pub(super) fn release(
    request: &Request,
    authentication: &dyn AuthenticationService,
    start: mpsc::Sender<()>,
) {
    if authentication
        .authorize(auth_request(request), Capability::SystemUpdateWrite)
        .is_ok()
    {
        let _ = start.send(());
    }
}

fn set_state(id: &str, state: State, error: Option<&'static str>) {
    if let Ok(mut latest) = LATEST.lock()
        && let Some(task) = latest.task.as_mut().filter(|task| task.id == id)
    {
        task.state = state;
        task.error = error;
    }
}

#[cfg(test)]
#[path = "storage_capacity_http_tests.rs"]
mod tests;
