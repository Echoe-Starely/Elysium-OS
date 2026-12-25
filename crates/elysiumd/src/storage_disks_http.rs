use super::*;
use crate::package_submission::refuse;

pub(super) const PATH: &str = "/api/v1/storage/disks";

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
    if query.is_some() || !request.body.is_empty() {
        return error(400, "unexpected_storage_disk_input");
    }
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return error(503, "live_source_required");
    }
    observe()
}

#[cfg(target_os = "linux")]
fn observe() -> Response {
    match crate::system_update_install::storage_disks::snapshot() {
        Ok(value) => json_response(200, "OK", value),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
            auth_response(refuse(409, "storage_disk_scan_busy"))
        }
        Err(_) => auth_response(refuse(503, "storage_disks_unavailable")),
    }
}

#[cfg(not(target_os = "linux"))]
fn observe() -> Response {
    auth_response(refuse(503, "storage_disks_unavailable"))
}
