//! Authenticated restart admission; the response is delivered before dispatch.
use super::*;
use crate::auth::{
    AuthRequest, AuthenticationService, Capability, SecureRandom, SystemSecureRandom,
};
use serde::Serialize;
use std::{
    sync::{Mutex, mpsc},
    time::Instant,
};

pub(super) const PATH: &str = "/api/v1/system/restart";
static LATEST: Mutex<Option<Task>> = Mutex::new(None);

#[derive(Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
enum State {
    Accepted,
    Running,
    Succeeded,
    Failed,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Task {
    id: String,
    state: State,
    error: Option<&'static str>,
    #[serde(skip)]
    completed_at: Option<Instant>,
}

pub(super) fn route(
    request: &Request,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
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
            return fail(503, "system_restart_unavailable");
        };
        return (
            json_response(200, "OK", json!({"schemaVersion":1,"task":*latest})),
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
    if request.body.len() > 64
        || !serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(&request.body)
            .is_ok_and(|object| object.is_empty())
    {
        return fail(400, "invalid_system_restart_action");
    }
    let Ok(mut latest) = LATEST.lock() else {
        return fail(503, "system_restart_unavailable");
    };
    if latest.as_ref().is_some_and(|task| {
        matches!(task.state, State::Accepted | State::Running)
            || task
                .completed_at
                .is_some_and(|time| time.elapsed() < Duration::from_secs(30))
    }) {
        return fail(409, "system_restart_busy");
    }
    let mut nonce = [0; 16];
    if SystemSecureRandom.fill(&mut nonce).is_err() {
        return fail(503, "system_restart_unavailable");
    }
    let task = Task {
        id: crate::system_update_bundle::hex_sha256(&nonce),
        state: State::Accepted,
        error: None,
        completed_at: None,
    };
    let permit = match crate::system_update_install::prepare_system_restart() {
        Ok(value) => value,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            return fail(409, "system_mutation_busy");
        }
        Err(_) => return fail(503, "system_restart_unavailable"),
    };
    let start = match start_worker(task.id.clone(), move || permit.execute()) {
        Ok(value) => value,
        Err(_) => return fail(503, "system_restart_unavailable"),
    };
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
        task.completed_at = (state == State::Succeeded).then(Instant::now);
    }
}

fn start_worker(
    id: String,
    execute: impl FnOnce() -> io::Result<()> + Send + 'static,
) -> io::Result<mpsc::Sender<()>> {
    let (start, wait) = mpsc::channel();
    std::thread::Builder::new()
        .name("system-restart".into())
        .spawn(move || {
            if wait.recv_timeout(Duration::from_secs(5)).is_err() {
                set_state(&id, State::Failed, Some("submission_not_delivered"));
                return;
            }
            set_state(&id, State::Running, None);
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(execute));
            if matches!(result, Ok(Ok(()))) {
                set_state(&id, State::Succeeded, None);
            } else {
                if let Ok(Err(error)) = result {
                    eprintln!("system restart refused: {error}");
                }
                set_state(&id, State::Failed, Some("system_restart_action_refused"));
            }
        })?;
    Ok(start)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{LocalAuthenticationService, PasswordCredential, SystemAuthClock};
    #[test]
    fn reboot_dispatch_waits_for_response_release_and_cancels_a_dropped_response() {
        let (sent, received) = mpsc::channel();
        let start = start_worker("delivered".into(), move || {
            sent.send(()).unwrap();
            Ok(())
        })
        .unwrap();
        assert!(matches!(
            received.recv_timeout(Duration::from_millis(30)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        start.send(()).unwrap();
        received.recv_timeout(Duration::from_secs(2)).unwrap();
        let (sent, received) = mpsc::channel();
        let start = start_worker("cancelled".into(), move || {
            sent.send(()).unwrap();
            Ok(())
        })
        .unwrap();
        drop(start);
        assert!(matches!(
            received.recv_timeout(Duration::from_secs(2)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
    }
    #[test]
    fn restart_observation_and_admission_require_their_respective_capabilities() {
        let mut credential =
            PasswordCredential::create_admin(b"backup-fixture", &SystemSecureRandom).unwrap();
        credential.capabilities = vec!["system.read".into()];
        let reader =
            LocalAuthenticationService::new(credential, SystemAuthClock, SystemSecureRandom, false);
        let request = AuthRequest {
            method: "POST",
            path: "/api/v1/auth/login",
            content_type: Some("application/json"),
            host: Some("router.test"),
            origin: Some("http://router.test"),
            cookie: None,
            csrf_token: None,
            body: br#"{"username":"Elysium","password":"backup-fixture"}"#,
        };
        let login = reader.handle(request);
        assert_eq!(login.status, 200);
        let request = AuthRequest {
            method: "GET",
            path: PATH,
            cookie: login.headers[0].1.split(';').next(),
            csrf_token: login.body["csrfToken"].as_str(),
            content_type: None,
            body: &[],
            ..request
        };
        let convert = |request: AuthRequest<'_>| Request {
            method: request.method.into(),
            path: request.path.into(),
            content_type: request.content_type.map(str::to_owned),
            host: request.host.map(str::to_owned),
            origin: request.origin.map(str::to_owned),
            cookie: request.cookie.map(str::to_owned),
            csrf_token: request.csrf_token.map(str::to_owned),
            range: None,
            if_range: None,
            body: request.body.to_vec(),
        };
        let call = |request| route(&convert(request), RuntimeSource::Mock, &reader).0;
        assert_eq!(call(request).status, 503);
        assert_eq!(
            call(AuthRequest {
                cookie: None,
                ..request
            })
            .status,
            401
        );
        let denied = call(AuthRequest {
            method: "POST",
            ..request
        });
        assert_eq!(denied.status, 403);
        let body: serde_json::Value = serde_json::from_slice(&denied.body).unwrap();
        assert_eq!(body["requiredCapability"], "system.update.write");
        assert_eq!(
            call(AuthRequest {
                method: "DELETE",
                ..request
            })
            .status,
            405
        );
        let (sent, received) = mpsc::channel();
        let start = start_worker("unauthorized-release".into(), move || {
            sent.send(()).unwrap();
            Ok(())
        })
        .unwrap();
        release(
            &convert(AuthRequest {
                method: "POST",
                ..request
            }),
            &reader,
            start,
        );
        assert!(matches!(
            received.recv_timeout(Duration::from_secs(2)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
    }
}
