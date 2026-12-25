use super::*;

pub(super) const PATH: &str = "/api/v1/system/ssh";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Settings {
    enabled: bool,
    mode: Option<Method>,
    public_key: Option<String>,
}

#[derive(serde::Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "camelCase")]
enum Method {
    KeyOnly,
    WebPassword,
}

pub(super) fn route(
    request: AuthRequest<'_>,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
) -> Response {
    use crate::package_submission::refuse;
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
    let settings = if request.method == "GET" {
        if !request.body.is_empty() {
            return fail(400, "unexpected_request_body");
        }
        None
    } else {
        if !request.content_type.is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
        }) {
            return fail(415, "json_required");
        }
        if request.body.len() > 4096 || !request.body.trim_ascii_start().starts_with(b"{") {
            return fail(400, "invalid_ssh_settings");
        }
        let Ok(desired) = serde_json::from_slice::<Settings>(request.body) else {
            return fail(400, "invalid_ssh_settings");
        };
        if (!desired.enabled && (desired.public_key.is_some() || desired.mode.is_some()))
            || (desired.mode == Some(Method::WebPassword) && desired.public_key.is_some())
        {
            return fail(400, "invalid_ssh_settings");
        }
        Some(desired)
    };
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return fail(503, "live_source_required");
    }
    service(settings)
}

#[cfg(target_os = "linux")]
fn service(settings: Option<Settings>) -> Response {
    use crate::package_submission::refuse;
    let result = match settings {
        Some(settings) => crate::system_update_install::update_ssh(
            settings.enabled,
            settings.mode == Some(Method::WebPassword),
            settings.public_key.as_deref(),
        ),
        None => crate::system_update_install::ssh_settings(),
    };
    match result {
        Ok(value) => json_response(200, "OK", value),
        Err(error) => {
            let (status, code) = match error.kind() {
                io::ErrorKind::WouldBlock => (409, "system_mutation_busy"),
                io::ErrorKind::InvalidInput => (400, "invalid_ssh_public_key"),
                io::ErrorKind::AlreadyExists => (409, "ssh_configuration_conflict"),
                _ => (503, "ssh_service_unavailable"),
            };
            auth_response(refuse(status, code))
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn service(_: Option<Settings>) -> Response {
    auth_response(crate::package_submission::refuse(
        503,
        "ssh_service_unavailable",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{
        LocalAuthenticationService, PasswordCredential, SystemAuthClock, SystemSecureRandom,
    };

    #[test]
    fn ssh_route_requires_session_admin_capability_origin_and_csrf() {
        for can_write in [false, true] {
            let mut credential =
                PasswordCredential::create_admin(b"ssh-setup-test", &SystemSecureRandom).unwrap();
            if !can_write {
                credential
                    .capabilities
                    .retain(|c| c != "system.update.write");
            }
            let auth = LocalAuthenticationService::new(
                credential,
                SystemAuthClock,
                SystemSecureRandom,
                false,
            );
            let login = AuthRequest {
                method: "POST",
                path: "/api/v1/auth/login",
                content_type: Some("application/json"),
                host: Some("router.test"),
                origin: Some("http://router.test"),
                cookie: None,
                csrf_token: None,
                body: br#"{"username":"Elysium","password":"ssh-setup-test"}"#,
            };
            let logged_in = auth.handle(login);
            assert_eq!(logged_in.status, 200);
            let request = AuthRequest {
                path: PATH,
                cookie: Some(logged_in.headers[0].1.split(';').next().unwrap()),
                csrf_token: Some(logged_in.body["csrfToken"].as_str().unwrap()),
                body: br#"{"enabled":true}"#,
                ..login
            };
            let call = |r| route(r, RuntimeSource::Mock, &auth).status;
            assert_eq!(
                call(AuthRequest {
                    cookie: None,
                    ..request
                }),
                401
            );
            assert_eq!(
                call(AuthRequest {
                    csrf_token: None,
                    ..request
                }),
                403
            );
            assert_eq!(
                call(AuthRequest {
                    origin: Some("http://elsewhere.test"),
                    ..request
                }),
                403
            );
            assert_eq!(
                call(AuthRequest {
                    method: "GET",
                    body: b"",
                    ..request
                }),
                503
            );
            assert_eq!(
                call(AuthRequest {
                    method: "DELETE",
                    ..request
                }),
                405
            );
            if can_write {
                assert_eq!(
                    call(AuthRequest {
                        content_type: Some("text/plain"),
                        ..request
                    }),
                    415
                );
                for body in [
                    br#"{"enabled":false,"publicKey":"unused"}"#.as_slice(),
                    br#"{"enabled":true,"interface":"wan"}"#,
                    br#"{"enabled":true,"enabled":false}"#,
                    br#"{"enabled":true,"mode":"password"}"#,
                    br#"{"enabled":true,"mode":"webPassword","publicKey":"unused"}"#,
                    br#"{"enabled":false,"mode":"webPassword"}"#,
                    br#"{"enabled":true,"mode":"webPassword","password":"unused"}"#,
                ] {
                    assert_eq!(call(AuthRequest { body, ..request }), 400);
                }
                assert_eq!(call(request), 503);
                for body in [
                    br#"{"enabled":true,"mode":"webPassword"}"#.as_slice(),
                    br#"{"enabled":true,"mode":"keyOnly"}"#,
                ] {
                    assert_eq!(call(AuthRequest { body, ..request }), 503);
                }
            } else {
                assert_eq!(call(request), 403);
            }
        }
    }
}
