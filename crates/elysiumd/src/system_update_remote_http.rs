use super::*;
pub(super) const PATH: &str = "/api/v1/system/update/release";
pub(super) fn route(
    request: &Request,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
) -> Response {
    if !authentication.enabled() {
        return auth_response(crate::package_submission::refuse(
            503,
            "authentication_required",
        ));
    }
    if let Err(response) = authentication.authorize(
        AuthRequest {
            method: &request.method,
            path: &request.path,
            content_type: request.content_type.as_deref(),
            host: request.host.as_deref(),
            origin: request.origin.as_deref(),
            cookie: request.cookie.as_deref(),
            csrf_token: request.csrf_token.as_deref(),
            body: &request.body,
        },
        Capability::SystemRead,
    ) {
        return auth_response(response);
    }
    if request.method != "GET" {
        return auth_response(crate::package_submission::refuse(405, "method_not_allowed"));
    }
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return auth_response(crate::package_submission::refuse(
            503,
            "live_source_required",
        ));
    }
    if !request.body.is_empty() {
        return auth_response(crate::package_submission::refuse(
            400,
            "unexpected_request_body",
        ));
    }
    json_response(200, "OK", crate::system_update_install::release_snapshot())
}
