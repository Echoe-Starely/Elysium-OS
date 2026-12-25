use super::*;
use crate::package_submission::refuse;

pub(super) const PATH: &str = "/api/v1/containers";
#[path = "container_creation_http.rs"]
mod creation;
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DesiredState {
    running: bool,
}

pub(super) fn handles(path: &str) -> bool {
    path == creation::IMAGES
        || path == PATH
        || path.strip_prefix(PATH).is_some_and(|suffix| {
            suffix.starts_with('/') && (suffix.ends_with("/state") || suffix.ends_with("/remove"))
        })
}
pub(super) fn route(
    request: AuthRequest<'_>,
    query: Option<&str>,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
) -> Response {
    if creation::handles(request.path, request.method) {
        return creation::route(request, query, source, authentication);
    }
    let error = |status, code| auth_response(refuse(status, code));
    if !authentication.enabled() {
        return error(503, "authentication_required");
    }
    let listing = request.path == PATH;
    if request.method != if listing { "GET" } else { "POST" } {
        return error(405, "method_not_allowed");
    }
    let capability = if listing {
        Capability::SystemRead
    } else {
        Capability::ContainersWrite
    };
    let authorize = || authentication.authorize(request, capability);
    if let Err(response) = authorize() {
        return auth_response(response);
    }
    if query.is_some() {
        return error(400, "unexpected_query");
    }
    if listing {
        if !request.body.is_empty() {
            return error(400, "unexpected_request_body");
        }
        if source != RuntimeSource::Openwrt
            || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some()
        {
            return error(503, "live_source_required");
        }
        return observe();
    }
    let Some(id) = request
        .path
        .strip_prefix(PATH)
        .and_then(|v| v.strip_prefix('/'))
        .and_then(|v| v.strip_suffix("/state"))
    else {
        return error(400, "invalid_container_id");
    };
    if id.len() != 64
        || !id
            .bytes()
            .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
    {
        return error(400, "invalid_container_id");
    }
    if !request.content_type.is_some_and(|value| {
        value
            .split(';')
            .next()
            .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
    }) {
        return error(415, "json_required");
    }
    if request.body.len() > 1024 {
        return error(413, "request_body_too_large");
    }
    if request.body.trim_ascii_start().first() != Some(&b'{') {
        return error(400, "invalid_container_state");
    }
    let Ok(desired) = serde_json::from_slice::<DesiredState>(request.body) else {
        return error(400, "invalid_container_state");
    };
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return error(503, "live_source_required");
    }
    apply(id, desired.running, authorize)
}
#[cfg(target_os = "linux")]
fn respond(
    result: Result<serde_json::Value, crate::system_update_install::container_management::Error>,
) -> Response {
    use crate::system_update_install::container_management::Error;
    let error = |status, code| auth_response(refuse(status, code));
    match result {
        Ok(value) => json_response(200, "OK", value),
        Err(Error::InvalidId) => error(400, "invalid_container_id"),
        Err(Error::InvalidSpec) => error(400, "invalid_container_configuration"),
        Err(Error::Exists) => error(409, "container_name_conflict"),
        Err(Error::ImageAbsent) => error(404, "container_image_absent"),
        Err(Error::ForeignVolume) => error(409, "container_volume_conflict"),
        Err(Error::NotManaged) => error(409, "container_not_managed"),
        Err(Error::Busy) => error(409, "container_operation_busy"),
        Err(Error::Unavailable) => error(503, "container_engine_unavailable"),
        Err(Error::Absent) => error(404, "container_absent"),
        Err(Error::Limit) => error(409, "container_inventory_limit"),
        Err(Error::Unsupported) => error(409, "container_state_not_controllable"),
        Err(Error::Unconfirmed) => error(503, "container_state_unconfirmed"),
        Err(Error::Authorization(response)) => auth_response(response),
    }
}
#[cfg(target_os = "linux")]
fn observe() -> Response {
    respond(crate::system_update_install::container_management::snapshot())
}
#[cfg(target_os = "linux")]
fn apply(
    id: &str,
    running: bool,
    authorize: impl FnOnce() -> Result<(), crate::auth::AuthHttpResponse>,
) -> Response {
    respond(crate::system_update_install::container_management::set_running(id, running, authorize))
}
#[cfg(not(target_os = "linux"))]
fn observe() -> Response {
    auth_response(refuse(503, "container_engine_unavailable"))
}
#[cfg(not(target_os = "linux"))]
fn apply(
    _: &str,
    _: bool,
    _: impl FnOnce() -> Result<(), crate::auth::AuthHttpResponse>,
) -> Response {
    observe()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{
        LocalAuthenticationService, PasswordCredential, SystemAuthClock, SystemSecureRandom,
    };

    #[test]
    fn engine_write_requires_explicit_capability_and_original_session() {
        let login = |legacy| {
            let mut credential =
                PasswordCredential::create_admin(b"engine-test", &SystemSecureRandom).unwrap();
            if legacy {
                credential
                    .capabilities
                    .retain(|capability| capability != "containers.write");
            }
            let auth = LocalAuthenticationService::new(
                credential,
                SystemAuthClock,
                SystemSecureRandom,
                false,
            );
            let logged_in = auth.handle(AuthRequest {
                method: "POST",
                path: "/api/v1/auth/login",
                content_type: Some("application/json"),
                host: Some("router.test"),
                origin: Some("http://router.test"),
                cookie: None,
                csrf_token: None,
                body: br#"{"username":"Elysium","password":"engine-test"}"#,
            });
            assert_eq!(logged_in.status, 200);
            let cookie = logged_in.headers[0].1.split(';').next().unwrap().to_owned();
            let token = logged_in.body["csrfToken"].as_str().unwrap().to_owned();
            (auth, cookie, token)
        };
        let (auth, cookie, token) = login(false);
        let (legacy, legacy_cookie, legacy_token) = login(true);
        let target = format!("{PATH}/{}/state", "a".repeat(64));
        let good = AuthRequest {
            method: "POST",
            path: &target,
            content_type: Some("application/json"),
            host: Some("router.test"),
            origin: Some("http://router.test"),
            cookie: Some(&cookie),
            csrf_token: Some(&token),
            body: br#"{"running":true}"#,
        };
        let call = |request| route(request, None, RuntimeSource::Mock, &auth).status;
        assert_eq!(
            call(AuthRequest {
                cookie: None,
                ..good
            }),
            401
        );
        assert_eq!(
            call(AuthRequest {
                csrf_token: None,
                ..good
            }),
            403
        );
        assert_eq!(
            call(AuthRequest {
                origin: Some("http://other.test"),
                ..good
            }),
            403
        );
        assert_eq!(
            call(AuthRequest {
                method: "PUT",
                ..good
            }),
            405
        );
        assert_eq!(
            call(AuthRequest {
                content_type: None,
                ..good
            }),
            415
        );
        for invalid in [
            b"{}".as_slice(),
            b"[true]",
            br#"{"running":"true"}"#,
            br#"{"running":true,"running":false}"#,
            br#"{"running":true,"command":"start"}"#,
            br#"{"running":true,"path":"/other"}"#,
        ] {
            assert_eq!(
                call(AuthRequest {
                    body: invalid,
                    ..good
                }),
                400
            );
        }
        assert_eq!(call(good), 503);
        let listing = AuthRequest {
            method: "GET",
            path: PATH,
            body: &[],
            csrf_token: None,
            ..good
        };
        assert_eq!(call(listing), 503);
        assert_eq!(
            call(AuthRequest {
                cookie: None,
                ..listing
            }),
            401
        );
        assert_eq!(
            route(listing, Some("extra=1"), RuntimeSource::Mock, &auth).status,
            400
        );
        assert_eq!(
            call(AuthRequest {
                path: "/api/v1/containers/short/state",
                ..good
            }),
            400
        );

        let request = AuthRequest {
            cookie: Some(&legacy_cookie),
            csrf_token: Some(&legacy_token),
            ..good
        };
        let denied = route(request, None, RuntimeSource::Mock, &legacy);
        assert_eq!(denied.status, 403);
        let body: serde_json::Value = serde_json::from_slice(&denied.body).unwrap();
        assert_eq!(body["requiredCapability"], "containers.write");
    }
}
