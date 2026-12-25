use super::*;
use crate::package_submission::refuse;

pub(super) const PATH: &str = "/api/v1/storage/files/reserve";

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Change {
    minimum_free_bytes: u64,
}

pub(super) fn route(
    request: AuthRequest<'_>,
    query: Option<&str>,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
) -> Response {
    let error = |status, code| auth_response(refuse(status, code));
    if !authentication.enabled() {
        return error(503, "authentication_required");
    }
    let capability = match request.method {
        "GET" => Capability::SystemRead,
        "PUT" => Capability::SystemUpdateWrite,
        _ => return error(405, "method_not_allowed"),
    };
    if let Err(response) = authentication.authorize(request, capability) {
        return auth_response(response);
    }
    if query.is_some() {
        return error(400, "unexpected_query");
    }
    let minimum = if request.method == "GET" {
        if !request.body.is_empty() {
            return error(400, "unexpected_request_body");
        }
        None
    } else {
        if !request.content_type.is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
        }) {
            return error(415, "json_required");
        }
        if request.body.len() > 2048 {
            return error(413, "request_body_too_large");
        }
        if request.body.trim_ascii_start().first() != Some(&b'{') {
            return error(400, "invalid_storage_upload_reserve");
        }
        let Ok(change) = serde_json::from_slice::<Change>(request.body) else {
            return error(400, "invalid_storage_upload_reserve");
        };
        Some(change.minimum_free_bytes)
    };
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return error(503, "live_source_required");
    }
    apply(minimum)
}

#[cfg(target_os = "linux")]
fn apply(minimum: Option<u64>) -> Response {
    use crate::system_update_install::file_upload::{
        UploadError, set_upload_reserve, upload_reserve,
    };

    let result = match minimum {
        Some(bytes) => set_upload_reserve(bytes),
        None => upload_reserve(),
    };
    match result {
        Ok(value) => json_response(200, "OK", value),
        Err(UploadError::InvalidReserve) => {
            auth_response(refuse(400, "invalid_storage_upload_reserve"))
        }
        Err(UploadError::ReserveProtected) => auth_response(refuse(
            409,
            "storage_upload_reserve_exceeds_available_space",
        )),
        Err(UploadError::Busy) => auth_response(refuse(409, "system_mutation_busy")),
        Err(_) => auth_response(refuse(503, "storage_upload_reserve_unavailable")),
    }
}

#[cfg(not(target_os = "linux"))]
fn apply(_: Option<u64>) -> Response {
    auth_response(refuse(503, "storage_upload_reserve_unavailable"))
}
