use super::*;
use crate::package_submission::refuse;

pub(super) const PATH: &str = "/api/v1/storage/disks/filesystem";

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
    if request.method != "GET" {
        return error(405, "method_not_allowed");
    }
    if let Err(response) = authentication.authorize(request, Capability::SystemRead) {
        return auth_response(response);
    }
    let Some(id) = query.and_then(|value| value.strip_prefix("partition=")) else {
        return error(400, "invalid_storage_partition");
    };
    if !request.body.is_empty() || id.len() > 63 {
        return error(400, "invalid_storage_partition");
    }
    let Some(id) = storage_partition_query::parse(id) else {
        return error(400, "invalid_storage_partition");
    };
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return error(503, "live_source_required");
    }
    observe(&id)
}

#[cfg(target_os = "linux")]
fn observe(id: &str) -> Response {
    use crate::system_update_install::storage_filesystem_preview::{PreviewError, observe};
    let error = |status, code| auth_response(refuse(status, code));
    match observe(id) {
        Ok(value) => json_response(200, "OK", value),
        Err(PreviewError::Invalid) => error(400, "invalid_storage_partition"),
        Err(PreviewError::NotFound) => error(404, "storage_partition_absent"),
        Err(PreviewError::Protected) => error(409, "storage_partition_protected"),
        Err(PreviewError::Changed) => error(409, "storage_partition_changed"),
        Err(PreviewError::InvalidGeometry) => error(422, "storage_filesystem_geometry_invalid"),
        Err(PreviewError::Busy) => error(409, "storage_filesystem_preview_busy"),
        Err(PreviewError::Timeout) => error(503, "storage_filesystem_preview_timed_out"),
        Err(PreviewError::Unavailable) => error(503, "storage_filesystem_preview_unavailable"),
    }
}

#[cfg(not(target_os = "linux"))]
fn observe(_: &str) -> Response {
    auth_response(refuse(503, "storage_filesystem_preview_unavailable"))
}
