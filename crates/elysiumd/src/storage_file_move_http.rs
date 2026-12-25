use super::*;
use crate::package_submission::refuse;

pub(super) const PATH: &str = "/api/v1/storage/files/move";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DesiredMove {
    source: String,
    destination: String,
}

pub(super) fn route(
    request: AuthRequest<'_>,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
) -> Response {
    let error = |status, code| auth_response(refuse(status, code));
    if !authentication.enabled() {
        return error(503, "authentication_required");
    }
    if request.method != "POST" {
        return error(405, "method_not_allowed");
    }
    if let Err(response) = authentication.authorize(request, Capability::SystemUpdateWrite) {
        return auth_response(response);
    }
    if request.content_type != Some("application/json") {
        return error(415, "json_required");
    }
    if request.body.len() > 4096 || request.body.trim_ascii_start().first() != Some(&b'{') {
        return error(400, "invalid_storage_move");
    }
    let Ok(desired) = serde_json::from_slice::<DesiredMove>(request.body) else {
        return error(400, "invalid_storage_move");
    };
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return error(503, "live_source_required");
    }
    apply(desired)
}

#[cfg(target_os = "linux")]
fn apply(desired: DesiredMove) -> Response {
    use crate::system_update_install::file_move::{MoveError, move_user_entry};

    match move_user_entry(&desired.source, &desired.destination) {
        Ok(value) => json_response(200, "OK", value),
        Err(MoveError::Invalid) => auth_response(refuse(400, "invalid_storage_move")),
        Err(MoveError::Absent) => auth_response(refuse(404, "storage_entry_absent")),
        Err(MoveError::Exists) => auth_response(refuse(409, "storage_entry_exists")),
        Err(MoveError::Busy) => auth_response(refuse(409, "storage_files_busy")),
        Err(MoveError::Unavailable) => auth_response(refuse(503, "storage_files_unavailable")),
    }
}

#[cfg(not(target_os = "linux"))]
fn apply(desired: DesiredMove) -> Response {
    let _ = (desired.source, desired.destination);
    auth_response(refuse(503, "storage_files_unavailable"))
}
