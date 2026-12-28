//! One admitted update action at a time. Durable installation state is observed separately.
use super::*;
use crate::auth::{
    AuthRequest, AuthenticationService, Capability, SecureRandom, SystemSecureRandom,
};
use crate::system_update_install::{Download, DownloadControl, DownloadRoute};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, mpsc};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DownloadIntent {
    action: DownloadControl,
    task_id: String,
    manifest_sha256: String,
}

pub(super) const PATH: &str = "/api/v1/system/update/task";
pub(super) const RESTORE_PATH: &str = "/api/v1/system/configuration/restore-task";
pub(super) const RESTORE_STATUS_PATH: &str = "/api/v1/system/configuration/restore-status";
static LATEST: Mutex<Option<Task>> = Mutex::new(None);

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
enum Action {
    Download,
    Install,
    Prepare,
    Schedule,
    Cancel,
    Restart,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Intent {
    action: Action,
    manifest_sha256: String,
    #[serde(default, deserialize_with = "explicit_route")]
    route: Option<DownloadRoute>,
}

// Only an omitted field is a legacy request. Reject null and unknown routes.
fn explicit_route<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<DownloadRoute>, D::Error> {
    DownloadRoute::deserialize(d).map(Some)
}

struct ParsedIntent {
    action: Action,
    manifest_sha256: String,
    recovery_point_id: Option<String>,
    route: Option<DownloadRoute>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RestoreIntent {
    action: Action,
    manifest_sha256: String,
    recovery_point_id: String,
}

#[derive(Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
enum State {
    Accepted,
    Running,
    Succeeded,
    Cancelled,
    Failed,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Task {
    id: String,
    action: Action,
    manifest_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_point_id: Option<String>,
    #[serde(skip)]
    download: Option<Arc<Download>>,
    state: State,
    error: Option<&'static str>,
}

impl Task {
    fn snapshot(&self) -> serde_json::Value {
        let mut value = json!(self);
        if self.state == State::Running
            && let Some(d) = &self.download
        {
            d.describe(&mut value);
        }
        value
    }

    fn control(&self, intent: DownloadIntent) -> bool {
        self.state == State::Running
            && self.id == intent.task_id
            && self.manifest_sha256 == intent.manifest_sha256
            && matches!(self.action, Action::Download)
            && self.recovery_point_id.is_none()
            && self
                .download
                .as_ref()
                .is_some_and(|d| d.control(intent.action))
    }
}

pub(super) fn route(
    request: &Request,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
) -> (Response, Option<mpsc::Sender<()>>) {
    let restore = request.path == RESTORE_PATH;
    let restore_status = request.path == RESTORE_STATUS_PATH;
    let fail = |status, code| {
        (
            auth_response(crate::package_submission::refuse(status, code)),
            None,
        )
    };
    if !authentication.enabled() {
        return fail(503, "authentication_required");
    }
    if !matches!(request.method.as_str(), "GET" | "POST")
        || (restore_status && request.method != "GET")
    {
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
    if request.method == "GET" {
        if !request.body.is_empty() {
            return fail(400, "unexpected_request_body");
        }
        if restore_status {
            return match crate::system_update_install::restore_snapshot() {
                Ok(value) => (json_response(200, "OK", value), None),
                Err(_) => fail(503, "configuration_restore_unavailable"),
            };
        }
        let Ok(latest) = LATEST.lock() else {
            return fail(503, "system_update_task_unavailable");
        };
        let task = latest
            .as_ref()
            .filter(|task| task.recovery_point_id.is_some() == restore)
            .map(Task::snapshot);
        return (
            json_response(200, "OK", json!({"schemaVersion":1,"task":task})),
            None,
        );
    }
    if request
        .content_type
        .as_deref()
        .and_then(|v| v.split(';').next())
        != Some("application/json")
    {
        return fail(415, "json_required");
    }
    if request.body.len() > 256 {
        return fail(400, "invalid_system_update_action");
    }
    if !restore && let Ok(intent) = serde_json::from_slice::<DownloadIntent>(&request.body) {
        let Ok(latest) = LATEST.lock() else {
            return fail(503, "system_update_task_unavailable");
        };
        let Some(task) = latest.as_ref().filter(|t| t.control(intent)) else {
            return fail(409, "download_state_changed");
        };
        return (
            json_response(200, "OK", json!({"schemaVersion":1,"task":task.snapshot()})),
            None,
        );
    }
    let Some(intent) = parse_intent(&request.body, restore) else {
        return fail(400, "invalid_system_update_action");
    };
    let Ok(mut latest) = LATEST.lock() else {
        return fail(503, "system_update_task_unavailable");
    };
    if latest
        .as_ref()
        .is_some_and(|task| matches!(task.state, State::Accepted | State::Running))
    {
        return fail(409, "system_update_task_busy");
    }
    let mut nonce = [0; 16];
    if SystemSecureRandom.fill(&mut nonce).is_err() {
        return fail(503, "system_update_task_unavailable");
    }
    let task = Task {
        id: crate::system_update_bundle::hex_sha256(&nonce),
        action: intent.action,
        manifest_sha256: intent.manifest_sha256,
        recovery_point_id: intent.recovery_point_id,
        download: intent
            .route
            .map(|route| Arc::new(Download::with_route(route))),
        state: State::Accepted,
        error: None,
    };
    let (start, wait) = mpsc::channel();
    let worker = task.clone();
    if std::thread::Builder::new()
        .name("system-update".into())
        .spawn(move || {
            if wait.recv_timeout(Duration::from_secs(5)).is_err() {
                set_state(&worker.id, State::Failed, Some("submission_not_delivered"));
                return;
            }
            set_state(&worker.id, State::Running, None);
            let result = std::panic::catch_unwind(|| execute(&worker));
            if matches!(result, Ok(Ok(()))) {
                set_state(&worker.id, State::Succeeded, None);
            } else {
                let mut code = "system_update_action_refused";
                if let Ok(Err(error)) = result {
                    eprintln!("system update action refused: {error}");
                    if worker.recovery_point_id.is_none() {
                        code = failure_code(worker.action, &error);
                    }
                }
                set_state(&worker.id, State::Failed, Some(code));
            }
        })
        .is_err()
    {
        return fail(503, "system_update_task_unavailable");
    }
    *latest = Some(task.clone());
    (
        json_response(202, "Accepted", json!({"schemaVersion":1,"task":task})),
        Some(start),
    )
}

fn parse_intent(bytes: &[u8], restore: bool) -> Option<ParsedIntent> {
    let parsed = if restore {
        let intent: RestoreIntent = serde_json::from_slice(bytes).ok()?;
        if matches!(intent.action, Action::Download | Action::Install)
            || !crate::system_update_install::is_recovery_point_id(&intent.recovery_point_id)
        {
            return None;
        }
        ParsedIntent {
            action: intent.action,
            manifest_sha256: intent.manifest_sha256,
            recovery_point_id: Some(intent.recovery_point_id),
            route: None,
        }
    } else {
        let intent: Intent = serde_json::from_slice(bytes).ok()?;
        let route = match intent.action {
            Action::Download => Some(intent.route.unwrap_or_default()),
            _ if intent.route.is_some() => return None,
            _ => None,
        };
        ParsedIntent {
            action: intent.action,
            manifest_sha256: intent.manifest_sha256,
            recovery_point_id: None,
            route,
        }
    };
    let hash = &parsed.manifest_sha256;
    if hash.len() != 64
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    Some(parsed)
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
        && let Some(task) = latest.as_mut().filter(|task| task.id == id)
    {
        // Publish cancellation only once the worker has released the spool lock.
        if state == State::Failed && task.download.as_ref().is_some_and(|d| d.cancelled()) {
            task.state = State::Cancelled;
            task.error = None;
        } else {
            task.state = state;
            task.error = error;
        }
    }
}

fn failure_code(action: Action, error: &io::Error) -> &'static str {
    if matches!(action, Action::Download) && error.kind() == io::ErrorKind::ConnectionAborted {
        return "update_transfer_failed";
    }
    if let Some(crate::system_update_bundle::Error::Refused(_)) =
        error.get_ref().and_then(|inner| inner.downcast_ref())
    {
        return "invalid_update_bundle";
    }
    let cause = error.to_string();
    match cause.as_str() {
        "another system update is active" | "staged update storage is busy" => {
            return "system_update_task_busy";
        }
        "staged update storage is unavailable" | "staged update is unreadable" => {
            return "update_storage_unavailable";
        }
        "no verified update is staged" | "staged update differs from the selected manifest" => {
            return "staged_update_changed";
        }
        "finish the pending network transaction first"
        | "finish network recovery before a system update" => return "network_update_pending",
        _ => {}
    }
    if error.raw_os_error() == Some(libc::ENOSPC)
        || cause.contains("InsufficientSpace")
        || cause.contains("insufficient_space")
    {
        "update_storage_full"
    } else if cause.contains("InvalidBundle") {
        "invalid_update_bundle"
    } else if cause.contains("application_receipt")
        || cause.contains("installed_application_changed")
        || cause.contains("application_storage_changed")
    {
        "application_state_invalid"
    } else if cause.contains("Interrupted") {
        "update_upload_interrupted"
    } else {
        "system_update_action_refused"
    }
}

fn execute(task: &Task) -> io::Result<()> {
    use crate::system_update_install::{
        arm_matching, cancel_matching, download_release, prepare_staged, reboot_matching,
    };
    match task.action {
        Action::Download => download_release(
            &task.manifest_sha256,
            task.download
                .as_deref()
                .ok_or_else(|| io::Error::other("missing download controller"))?,
        ),
        Action::Install => install_and_restart(
            || prepare_staged(&task.manifest_sha256, None).map(|_| ()),
            || arm_matching(&task.manifest_sha256, None).map(|_| ()),
            || reboot_matching(&task.manifest_sha256, None),
        ),
        Action::Prepare => {
            prepare_staged(&task.manifest_sha256, task.recovery_point_id.as_deref()).map(|_| ())
        }
        Action::Schedule => {
            arm_matching(&task.manifest_sha256, task.recovery_point_id.as_deref()).map(|_| ())
        }
        Action::Cancel => {
            cancel_matching(&task.manifest_sha256, task.recovery_point_id.as_deref()).map(|_| ())
        }
        Action::Restart => {
            reboot_matching(&task.manifest_sha256, task.recovery_point_id.as_deref())
        }
    }
}

fn install_and_restart(
    prepare: impl FnOnce() -> io::Result<()>,
    schedule: impl FnOnce() -> io::Result<()>,
    restart: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    prepare()?;
    schedule()?;
    restart()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_routes_only_apply_to_system_downloads() {
        let mut body = json!({"action":"download","manifestSha256":"a".repeat(64)});
        let parse =
            |body: &serde_json::Value| parse_intent(&serde_json::to_vec(body).unwrap(), false);
        assert_eq!(parse(&body).unwrap().route, Some(DownloadRoute::World));
        body["route"] = json!("direct");
        assert_eq!(parse(&body).unwrap().route, Some(DownloadRoute::Direct));
        body["route"] = json!("world");
        assert_eq!(parse(&body).unwrap().route, Some(DownloadRoute::World));
        for invalid in [json!("auto"), json!(null), json!(""), json!(false)] {
            body["route"] = invalid;
            assert!(parse(&body).is_none());
        }
        body["route"] = json!("direct");
        for action in ["prepare", "install", "restart", "cancel", "schedule"] {
            body["action"] = json!(action);
            assert!(parse(&body).is_none());
        }
        assert_eq!(
            failure_code(Action::Download, &io::ErrorKind::ConnectionAborted.into()),
            "update_transfer_failed"
        );
        assert_eq!(
            failure_code(Action::Install, &io::ErrorKind::ConnectionAborted.into()),
            "system_update_action_refused"
        );
    }
    #[test]
    fn reports_install_failures_without_exposing_internal_details() {
        use crate::system_update_bundle::Error;
        for (reason, code) in [
            ("staged update storage is busy", "system_update_task_busy"),
            ("staged update is unreadable", "update_storage_unavailable"),
            ("no verified update is staged", "staged_update_changed"),
            (
                "finish the pending network transaction first",
                "network_update_pending",
            ),
            ("unexpected private detail", "system_update_action_refused"),
        ] {
            assert_eq!(
                failure_code(Action::Install, &io::Error::other(reason)),
                code
            );
        }
        assert_eq!(
            failure_code(
                Action::Install,
                &io::Error::other(Error::Refused("payload checksum"))
            ),
            "invalid_update_bundle"
        );
    }
    #[test]
    fn download_commands_bind_the_live_task_and_cannot_cancel_an_install() {
        let task = Task {
            id: "a".repeat(64),
            action: Action::Download,
            manifest_sha256: "b".repeat(64),
            recovery_point_id: None,
            download: Some(Arc::new(Download::new())),
            state: State::Running,
            error: None,
        };
        let intent = || DownloadIntent {
            action: DownloadControl::CancelDownload,
            task_id: task.id.clone(),
            manifest_sha256: task.manifest_sha256.clone(),
        };
        assert!(!task.control(DownloadIntent {
            task_id: "c".repeat(64),
            ..intent()
        }));
        assert!(!task.control(DownloadIntent {
            manifest_sha256: "e".repeat(64),
            ..intent()
        }));
        let switch = || DownloadIntent {
            action: DownloadControl::SwitchToDirect,
            ..intent()
        };
        assert!(!task.control(DownloadIntent {
            task_id: "d".repeat(64),
            ..switch()
        }));
        assert_eq!(task.snapshot()["transfer"]["route"], "world");
        assert!(task.control(switch()));
        assert_eq!(task.snapshot()["transfer"]["route"], "direct");
        assert!(task.control(DownloadIntent {
            action: DownloadControl::SwitchToWorld,
            ..intent()
        }));
        assert_eq!(task.snapshot()["transfer"]["route"], "world");
        assert!(
            !Task {
                action: Action::Install,
                ..task.clone()
            }
            .control(intent())
        );
        assert!(task.control(intent()));
        assert_eq!(task.snapshot()["transfer"]["phase"], "cancelling");
    }
    #[test]
    fn install_restarts_only_after_both_preparation_and_boot_scheduling_succeed() {
        use std::cell::RefCell;
        let calls = RefCell::new(Vec::new());
        install_and_restart(
            || {
                calls.borrow_mut().push("prepare");
                Ok(())
            },
            || {
                calls.borrow_mut().push("schedule");
                Ok(())
            },
            || {
                calls.borrow_mut().push("restart");
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(*calls.borrow(), ["prepare", "schedule", "restart"]);
        assert!(
            install_and_restart(
                || Err(io::Error::other("bad image")),
                || panic!("must not schedule invalid image"),
                || panic!("must not reboot invalid image")
            )
            .is_err()
        );
        assert!(
            install_and_restart(
                || Ok(()),
                || Err(io::Error::other("boot selection failed")),
                || panic!("must not reboot without scheduled image")
            )
            .is_err()
        );
        let intent =
            serde_json::to_vec(&json!({"action":"install", "manifestSha256":"a".repeat(64)}))
                .unwrap();
        assert!(parse_intent(&intent, false).is_some());
        assert!(parse_intent(&intent, true).is_none());
    }
    #[test]
    fn restore_admission_strictly_binds_both_identifiers_without_changing_update_requests() {
        let digest = "a".repeat(64);
        let point = "00000000000000000001";
        let ordinary = json!({"action":"prepare","manifestSha256":digest});
        assert!(parse_intent(&serde_json::to_vec(&ordinary).unwrap(), false).is_some());
        assert!(parse_intent(&serde_json::to_vec(&ordinary).unwrap(), true).is_none());
        for action in ["prepare", "schedule", "cancel", "restart"] {
            let restore = json!({"action":action,"manifestSha256":digest,"recoveryPointId":point});
            let bytes = serde_json::to_vec(&restore).unwrap();
            assert!(parse_intent(&bytes, false).is_none());
            let parsed = parse_intent(&bytes, true).unwrap();
            assert_eq!(parsed.manifest_sha256, digest);
            assert_eq!(parsed.recovery_point_id.as_deref(), Some(point));
            assert!(parsed.route.is_none());
        }
        for restore in [
            json!({"action":"download","manifestSha256":digest,"recoveryPointId":point}),
            json!({"action":"prepare","manifestSha256":"../malformed","recoveryPointId":point}),
            json!({"action":"prepare","manifestSha256":digest,"recoveryPointId":"00000000000000000000"}),
            json!({"action":"prepare","manifestSha256":digest,"recoveryPointId":point,"path":"/tmp"}),
        ] {
            assert!(parse_intent(&serde_json::to_vec(&restore).unwrap(), true).is_none());
        }
    }
}
