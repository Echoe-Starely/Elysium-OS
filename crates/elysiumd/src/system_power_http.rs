//! Administrator power actions share the existing update/configuration barrier.
//! Acceptance and dispatch are observations, never proof that power is already off.
use super::*;
use crate::auth::{
    AuthRequest, AuthenticationService, Capability, SecureRandom, SystemSecureRandom,
};
use serde::{Deserialize, Serialize};
use std::sync::{Mutex, mpsc};
use std::time::Instant;

pub(super) const PATH: &str = "/api/v1/system/power";
static LATEST: Mutex<Option<Task>> = Mutex::new(None);
type Execution = Box<dyn FnOnce() -> io::Result<()> + Send>;

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Action {
    Restart,
    Shutdown,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    action: Action,
}

#[derive(Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
enum State {
    Accepted,
    Running,
    Dispatched,
    Failed,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Task {
    id: String,
    action: Action,
    state: State,
    error: Option<&'static str>,
    #[serde(skip)]
    completed_at: Option<Instant>,
}

pub(super) fn route(
    request: &Request,
    source: RuntimeSource,
    authentication: &Arc<dyn AuthenticationService>,
) -> (Response, Option<mpsc::Sender<()>>) {
    route_with(request, source, authentication, |action| {
        let permit = crate::system_update_install::prepare_system_restart()?;
        Ok(Box::new(move || match action {
            Action::Restart => permit.execute(),
            Action::Shutdown => permit.shutdown(),
        }))
    })
}

fn route_with(
    request: &Request,
    source: RuntimeSource,
    authentication: &Arc<dyn AuthenticationService>,
    prepare: impl FnOnce(Action) -> io::Result<Execution>,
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
    if request.method == "GET" {
        if !request.body.is_empty() {
            return fail(400, "unexpected_request_body");
        }
        let Ok(latest) = LATEST.lock() else {
            return fail(503, "system_power_unavailable");
        };
        return (
            json_response(200, "OK", json!({"schemaVersion":1,"task":*latest})),
            None,
        );
    }
    if !request.content_type.as_deref().is_some_and(|value| {
        value
            .split(';')
            .next()
            .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"))
    }) {
        return fail(415, "json_required");
    }
    if request.body.len() > 64 {
        return fail(400, "invalid_system_power_action");
    }
    let Ok(intent) = serde_json::from_slice::<Intent>(&request.body) else {
        return fail(400, "invalid_system_power_action");
    };
    let Ok(mut latest) = LATEST.lock() else {
        return fail(503, "system_power_unavailable");
    };
    if latest.as_ref().is_some_and(|task| {
        matches!(task.state, State::Accepted | State::Running)
            || task.state == State::Dispatched
                && task
                    .completed_at
                    .is_some_and(|at| at.elapsed() < Duration::from_secs(30))
    }) {
        return fail(409, "system_power_busy");
    }
    let mut nonce = [0; 16];
    if SystemSecureRandom.fill(&mut nonce).is_err() {
        return fail(503, "system_power_unavailable");
    }
    let execute = match prepare(intent.action) {
        Ok(execute) => execute,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            return fail(409, "system_mutation_busy");
        }
        Err(_) => return fail(503, "system_power_unavailable"),
    };
    let task = Task {
        id: crate::system_update_bundle::hex_sha256(&nonce),
        action: intent.action,
        state: State::Accepted,
        error: None,
        completed_at: None,
    };
    let (start, wait) = mpsc::channel();
    let id = task.id.clone();
    let auth = Arc::clone(authentication);
    let request = request.clone();
    if std::thread::Builder::new()
        .name("system-power".into())
        .spawn(move || {
            if wait.recv_timeout(Duration::from_secs(5)).is_err() {
                set_state(&id, State::Failed, Some("submission_not_delivered"));
                return;
            }
            // Let the completed HTTP response reach the browser before asking init to stop.
            std::thread::sleep(Duration::from_millis(400));
            if auth
                .authorize(auth_request(&request), Capability::SystemUpdateWrite)
                .is_err()
            {
                set_state(&id, State::Failed, Some("authorization_expired"));
                return;
            }
            set_state(&id, State::Running, None);
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(execute));
            if matches!(result, Ok(Ok(()))) {
                set_state(&id, State::Dispatched, None);
            } else {
                set_state(&id, State::Failed, Some("system_power_action_refused"));
            }
        })
        .is_err()
    {
        return fail(503, "system_power_unavailable");
    }
    *latest = Some(task.clone());
    (
        json_response(202, "Accepted", json!({"schemaVersion":1,"task":task})),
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
        && let Some(task) = latest.as_mut().filter(|task| task.id == id)
    {
        task.state = state;
        task.error = error;
        task.completed_at = matches!(state, State::Dispatched | State::Failed).then(Instant::now);
    }
}

#[cfg(test)]
#[path = "system_power_http_tests.rs"]
mod tests;
