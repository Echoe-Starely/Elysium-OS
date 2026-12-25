//! Submit an asynchronous local image load and observe its latest result.
use super::*;
use crate::{
    auth::{SecureRandom, SystemSecureRandom},
    package_submission::refuse,
    system_update_install::container_management::image_import::{self, Receipt},
};
use serde::{Deserialize, Serialize};
use std::sync::{Mutex, mpsc};

pub(super) const PATH: &str = "/api/v1/containers/images/import";
static LATEST: Mutex<Option<Task>> = Mutex::new(None);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Import {
    file: String,
    sha256: String,
}

#[derive(Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum Status {
    Accepted,
    Running,
    Succeeded,
    Failed,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Task {
    id: String,
    status: Status,
    stage: &'static str,
    archive_sha256: String,
    error: Option<&'static str>,
    receipt: Option<Receipt>,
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

fn set_stage(id: &str, stage: &'static str) {
    if let Ok(mut latest) = LATEST.lock()
        && let Some(task) = latest.as_mut().filter(|task| task.id == id)
    {
        task.status = Status::Running;
        task.stage = stage;
    }
}

fn finish(id: &str, result: Result<Receipt, &'static str>) {
    if let Ok(mut latest) = LATEST.lock()
        && let Some(task) = latest.as_mut().filter(|task| task.id == id)
    {
        match result {
            Ok(receipt) => {
                task.status = Status::Succeeded;
                task.stage = "complete";
                task.receipt = Some(receipt);
            }
            Err(error) => {
                task.status = Status::Failed;
                task.error = Some(error);
            }
        }
    }
}

pub(super) fn route(
    request: &Request,
    query: Option<&str>,
    source: RuntimeSource,
    authentication: &Arc<dyn AuthenticationService>,
) -> (Response, Option<mpsc::Sender<()>>) {
    let fail = |status, code| (auth_response(refuse(status, code)), None);
    if !authentication.enabled() {
        return fail(503, "authentication_required");
    }
    if !matches!(request.method.as_str(), "GET" | "POST") {
        return fail(405, "method_not_allowed");
    }
    let read = request.method == "GET";
    let capability = if read {
        Capability::SystemRead
    } else {
        Capability::ContainersWrite
    };
    if let Err(response) = authentication.authorize(auth_request(request), capability) {
        return (auth_response(response), None);
    }
    if query.is_some() {
        return fail(400, "unexpected_query");
    }
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return fail(503, "live_source_required");
    }
    if read {
        if !request.body.is_empty() {
            return fail(400, "unexpected_request_body");
        }
        let Ok(latest) = LATEST.lock() else {
            return fail(503, "container_image_import_unavailable");
        };
        return (
            json_response(200, "OK", json!({"schemaVersion":1,"task":latest.as_ref()})),
            None,
        );
    }
    if !request.content_type.as_deref().is_some_and(|value| {
        value
            .split(';')
            .next()
            .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
    }) {
        return fail(415, "json_required");
    }
    if request.body.len() > 2048 || request.body.trim_ascii_start().first() != Some(&b'{') {
        return fail(400, "invalid_container_image_import");
    }
    let Ok(input) = serde_json::from_slice::<Import>(&request.body) else {
        return fail(400, "invalid_container_image_import");
    };
    if !input
        .sha256
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || input.sha256.len() != 64
        || crate::system_update_install::storage_files::decode_relative_path(&input.file).is_err()
    {
        return fail(400, "invalid_container_image_import");
    }
    let Ok(mut latest) = LATEST.lock() else {
        return fail(503, "container_image_import_unavailable");
    };
    if latest
        .as_ref()
        .is_some_and(|task| matches!(task.status, Status::Accepted | Status::Running))
    {
        return fail(409, "container_image_import_busy");
    }
    let mut nonce = [0; 16];
    if SystemSecureRandom.fill(&mut nonce).is_err() {
        return fail(503, "container_image_import_unavailable");
    }
    let id = crate::system_update_bundle::hex_sha256(&nonce);
    let task = Task {
        id: id.clone(),
        status: Status::Accepted,
        stage: "accepted",
        archive_sha256: input.sha256.clone(),
        error: None,
        receipt: None,
    };
    let (deliver, wait) = mpsc::channel();
    let auth = Arc::clone(authentication);
    let mut request = request.clone();
    request.body.clear();
    if std::thread::Builder::new()
        .name("container-import".into())
        .spawn(move || {
            if wait.recv_timeout(Duration::from_secs(5)).is_err() {
                finish(&id, Err("submission_not_delivered"));
                return;
            }
            let allowed = || {
                auth.authorize(auth_request(&request), Capability::ContainersWrite)
                    .is_ok()
            };
            set_stage(&id, "openingArchive");
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if !allowed() {
                    return Err("container_image_authorization_changed");
                }
                image_import::perform(&input.file, &input.sha256, allowed, |stage| {
                    set_stage(&id, stage)
                })
            }));
            finish(
                &id,
                result.unwrap_or(Err("container_image_import_unavailable")),
            );
        })
        .is_err()
    {
        return fail(503, "container_image_import_unavailable");
    }
    let response = json_response(202, "Accepted", json!({"schemaVersion":1,"task":&task}));
    *latest = Some(task);
    (response, Some(deliver))
}
