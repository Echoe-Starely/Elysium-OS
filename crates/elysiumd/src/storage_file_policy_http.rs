use super::*;
use crate::package_submission::refuse;
pub(super) const PATH: &str = "/api/v1/storage/files/limits";
pub(super) fn route(
    request: AuthRequest<'_>,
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
    if !request.body.is_empty() {
        return error(400, "unexpected_request_body");
    }
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return error(503, "live_source_required");
    }
    json_response(200, "OK", crate::storage_file_policy::snapshot())
}
