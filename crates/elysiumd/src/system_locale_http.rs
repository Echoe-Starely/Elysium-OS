//! System language and device time zone use the same session and write capability as SSH.
use super::*;
use crate::package_submission::refuse;
use crate::system_locale::Change;

pub(super) const PATH: &str = "/api/v1/system/locale";

pub(super) fn route(
    request: AuthRequest<'_>,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
) -> Response {
    let fail = |status, message| auth_response(refuse(status, message));
    if !authentication.enabled() {
        return fail(503, "authentication_required");
    }
    let capability = match request.method {
        "GET" => Capability::SystemRead,
        "POST" => Capability::SystemUpdateWrite,
        _ => return fail(405, "method_not_allowed"),
    };
    if let Err(result) = authentication.authorize(request, capability) {
        return auth_response(result);
    }
    let change = if request.method == "GET" {
        if !request.body.is_empty() {
            return fail(400, "unexpected_request_body");
        }
        None
    } else {
        if !request.content_type.is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"))
        }) {
            return fail(415, "json_required");
        }
        let Some(patch) = Change::parse(request.body) else {
            return fail(400, "invalid_locale_settings");
        };
        Some(patch)
    };
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return fail(503, "live_source_required");
    }
    service(change)
}

#[cfg(target_os = "linux")]
fn service(change: Option<Change>) -> Response {
    match crate::system_update_install::locale::service(change) {
        Ok(value) => json_response(200, "OK", value),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            auth_response(refuse(409, "system_mutation_busy"))
        }
        Err(_) => auth_response(refuse(503, "locale_service_unavailable")),
    }
}

#[cfg(not(target_os = "linux"))]
fn service(_: Option<Change>) -> Response {
    auth_response(refuse(503, "locale_service_unavailable"))
}

#[cfg(test)]
#[path = "system_locale_http_tests.rs"]
mod tests;
