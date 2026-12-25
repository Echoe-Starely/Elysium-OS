use super::*;

pub(super) const PATH: &str = "/api/v1/containers/engine";
pub(super) const RECOVERY: &str = "/api/v1/containers/recovery";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DesiredState {
    enabled: bool,
}

pub(super) fn route(
    request: AuthRequest<'_>,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
) -> Response {
    use crate::package_submission::refuse;

    if !authentication.enabled() {
        return auth_response(refuse(503, "authentication_required"));
    }
    if request.path == RECOVERY {
        if request.method != "GET" {
            return auth_response(refuse(405, "method_not_allowed"));
        }
        if let Err(response) = authentication.authorize(request, Capability::SystemRead) {
            return auth_response(response);
        }
        if !request.body.is_empty() {
            return auth_response(refuse(400, "unexpected_request_body"));
        }
        if source != RuntimeSource::Openwrt
            || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some()
        {
            return auth_response(refuse(503, "live_source_required"));
        }
        return observe_recovery();
    }
    if request.method != "PUT" {
        return auth_response(refuse(405, "method_not_allowed"));
    }
    if let Err(response) = authentication.authorize(request, Capability::ContainersWrite) {
        return auth_response(response);
    }
    if !request.content_type.is_some_and(|value| {
        value
            .split(';')
            .next()
            .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
    }) {
        return auth_response(refuse(415, "json_required"));
    }
    if request.body.trim_ascii_start().first() != Some(&b'{') {
        return auth_response(refuse(400, "invalid_container_engine_state"));
    }
    let Ok(desired) = serde_json::from_slice::<DesiredState>(request.body) else {
        return auth_response(refuse(400, "invalid_container_engine_state"));
    };
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return auth_response(refuse(503, "live_source_required"));
    }
    apply(desired.enabled)
}

#[cfg(target_os = "linux")]
fn observe_recovery() -> Response {
    match crate::system_update_install::container_recovery_snapshot() {
        Ok(value) => json_response(200, "OK", value),
        Err(_) => auth_response(crate::package_submission::refuse(
            503,
            "container_recovery_unavailable",
        )),
    }
}
#[cfg(not(target_os = "linux"))]
fn observe_recovery() -> Response {
    auth_response(crate::package_submission::refuse(
        503,
        "container_recovery_unavailable",
    ))
}

#[cfg(target_os = "linux")]
fn apply(enabled: bool) -> Response {
    use crate::package_submission::refuse;

    match crate::system_update_install::set_containers_enabled(enabled) {
        Ok(_) => json_response(
            200,
            "OK",
            json!({"schemaVersion":1,"state":"configured","enabled":enabled}),
        ),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            auth_response(refuse(409, "system_mutation_busy"))
        }
        Err(_) => auth_response(refuse(503, "container_runtime_unavailable")),
    }
}

#[cfg(not(target_os = "linux"))]
fn apply(_: bool) -> Response {
    auth_response(crate::package_submission::refuse(
        503,
        "container_runtime_unavailable",
    ))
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
        let good = AuthRequest {
            method: "PUT",
            path: PATH,
            content_type: Some("application/json"),
            host: Some("router.test"),
            origin: Some("http://router.test"),
            cookie: Some(&cookie),
            csrf_token: Some(&token),
            body: br#"{"enabled":true}"#,
        };
        let call = |request| route(request, RuntimeSource::Mock, &auth).status;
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
                method: "POST",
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
            br#"{"enabled":"true"}"#,
            br#"{"enabled":true,"enabled":false}"#,
            br#"{"enabled":true,"command":"start"}"#,
            br#"{"enabled":true,"path":"/other"}"#,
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
        let request = AuthRequest {
            cookie: Some(&legacy_cookie),
            csrf_token: Some(&legacy_token),
            ..good
        };
        let denied = route(request, RuntimeSource::Mock, &legacy);
        assert_eq!(denied.status, 403);
        let body: serde_json::Value = serde_json::from_slice(&denied.body).unwrap();
        assert_eq!(body["requiredCapability"], "containers.write");
    }
}
