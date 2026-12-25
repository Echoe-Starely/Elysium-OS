use super::*;
use crate::package_submission::refuse;
use crate::system_update_install::app_update::{self, Action};

pub(super) const PREFIX: &str = "/api/v1/ecosystem/updates/";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Install {
    id: String,
}

pub(super) fn route(
    request: AuthRequest<'_>,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
) -> Response {
    let fail = |status, code| auth_response(refuse(status, code));
    let suffix = request.path.strip_prefix(PREFIX).unwrap_or_default();
    let (app, operation) = suffix.split_once('/').unwrap_or((suffix, ""));
    let batch = suffix == "jobs";
    let cancel = suffix == "jobs/cancel";
    if (!cancel && !batch && !matches!(app, "world" | "chat"))
        || (!cancel && !matches!(operation, "" | "check" | "install"))
        || (cancel && operation != "cancel")
        || suffix.ends_with('/')
    {
        return fail(404, "invalid_app");
    }
    if !authentication.enabled() {
        return fail(503, "authentication_required");
    }
    let capability = match (request.method, operation) {
        ("GET", "") => Capability::SystemRead,
        ("POST", "") if batch => Capability::SystemUpdateWrite,
        ("POST", "cancel") if cancel => Capability::SystemUpdateWrite,
        ("POST", "check" | "install") => Capability::SystemUpdateWrite,
        _ => return fail(405, "method_not_allowed"),
    };
    if let Err(result) = authentication.authorize(request, capability) {
        return auth_response(result);
    }
    if request.method == "POST"
        && !request.content_type.is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"))
        })
    {
        return fail(415, "json_required");
    }
    let live =
        source == RuntimeSource::Openwrt && std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_none();
    if batch {
        if !live {
            return fail(503, "live_source_required");
        }
        return response(match request.method {
            "GET" if request.body.is_empty() => app_update::jobs(),
            "POST" => app_update::submit(request.body),
            _ => Err("invalid_request"),
        });
    }
    if cancel {
        if !live {
            return fail(503, "live_source_required");
        }
        return response(app_update::cancel(request.body));
    }
    let selected;
    let action = match operation {
        "" if request.body.is_empty() => Action::Read,
        "check" if request.body.trim_ascii() == b"{}" => Action::Check,
        "install"
            if request.body.len() <= 128 && request.body.trim_ascii_start().starts_with(b"{") =>
        {
            let Ok(data) = serde_json::from_slice::<Install>(request.body) else {
                return fail(400, "invalid_selection");
            };
            if data.id.len() != 64
                || !data
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return fail(400, "invalid_selection");
            }
            selected = data.id;
            Action::Install(&selected)
        }
        _ => return fail(400, "invalid_request"),
    };
    if !live {
        return fail(503, "live_source_required");
    }
    response(app_update::execute(app, action, || {
        authentication
            .authorize(request, Capability::SystemUpdateWrite)
            .is_ok()
    }))
}

fn response(result: Result<serde_json::Value, &'static str>) -> Response {
    match result {
        Ok(value) => json_response(200, "OK", value),
        Err(code) => auth_response(refuse(
            match code {
                "invalid_selection" | "invalid_cancel" | "invalid_request" => 400,
                "session_expired" => 401,
                "job_missing" => 404,
                "system_mutation_busy"
                | "release_changed"
                | "app_busy"
                | "incompatible_os"
                | "check_in_progress"
                | "pending_restart"
                | "cancel_too_late" => 409,
                _ => 503,
            },
            code,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{
        LocalAuthenticationService, PasswordCredential, SystemAuthClock, SystemSecureRandom,
    };

    #[test]
    fn signed_in_writers_only_with_no_url_or_path_from_caller() {
        for can_write in [false, true] {
            let mut cred =
                PasswordCredential::create_admin(b"app-test-login", &SystemSecureRandom).unwrap();
            if !can_write {
                cred.capabilities.retain(|c| c != "system.update.write")
            }
            let auth =
                LocalAuthenticationService::new(cred, SystemAuthClock, SystemSecureRandom, false);
            let login = AuthRequest {
                method: "POST",
                path: "/api/v1/auth/login",
                content_type: Some("application/json"),
                host: Some("router.test"),
                origin: Some("http://router.test"),
                cookie: None,
                csrf_token: None,
                body: br#"{"username":"Elysium","password":"app-test-login"}"#,
            };
            let session = auth.handle(login);
            let req = AuthRequest {
                path: "/api/v1/ecosystem/updates/chat/check",
                cookie: Some(session.headers[0].1.split(';').next().unwrap()),
                csrf_token: Some(session.body["csrfToken"].as_str().unwrap()),
                body: b"{}",
                ..login
            };
            let status = |r| route(r, RuntimeSource::Mock, &auth).status;
            assert_eq!(
                status(AuthRequest {
                    cookie: None,
                    ..req
                }),
                401
            );
            assert_eq!(
                status(AuthRequest {
                    csrf_token: None,
                    ..req
                }),
                403
            );
            assert_eq!(
                status(AuthRequest {
                    origin: Some("http://other.test"),
                    ..req
                }),
                403
            );
            assert_eq!(
                status(AuthRequest {
                    path: "/api/v1/ecosystem/updates/chat",
                    method: "GET",
                    body: b"",
                    ..req
                }),
                503
            );
            assert_eq!(status(req), if can_write { 503 } else { 403 });
            let batch = AuthRequest {
                path: "/api/v1/ecosystem/updates/jobs",
                body: br#"{"action":"check","apps":[{"app":"world"},{"app":"chat"}]}"#,
                ..req
            };
            assert_eq!(status(batch), if can_write { 503 } else { 403 });
            let cancel = AuthRequest {
                path: "/api/v1/ecosystem/updates/jobs/cancel",
                body: br#"{"jobs":[{"app":"world","jobId":"world-1"}]}"#,
                ..req
            };
            assert_eq!(status(cancel), if can_write { 503 } else { 403 });
            assert_eq!(
                status(AuthRequest {
                    cookie: None,
                    ..cancel
                }),
                401
            );
            assert_eq!(
                status(AuthRequest {
                    method: "GET",
                    body: b"",
                    ..cancel
                }),
                405
            );
            assert_eq!(
                status(AuthRequest {
                    path: "/api/v1/ecosystem/updates/jobs/cancel/",
                    ..cancel
                }),
                404
            );
            assert_eq!(
                status(AuthRequest {
                    method: "GET",
                    body: b"",
                    ..batch
                }),
                503
            );
            assert_eq!(
                status(AuthRequest {
                    cookie: None,
                    ..batch
                }),
                401
            );
            assert_eq!(
                status(AuthRequest {
                    csrf_token: None,
                    ..batch
                }),
                403
            );
            assert_eq!(
                status(AuthRequest {
                    origin: Some("http://other.test"),
                    ..batch
                }),
                403
            );
            assert_eq!(
                status(AuthRequest {
                    path: "/api/v1/ecosystem/updates/jobs/install",
                    ..batch
                }),
                404
            );
            if can_write {
                assert_eq!(
                    status(AuthRequest {
                        content_type: None,
                        ..batch
                    }),
                    415
                );
                assert_eq!(
                    status(AuthRequest {
                        content_type: None,
                        ..cancel
                    }),
                    415
                );
            }
            let install = AuthRequest {
                path: "/api/v1/ecosystem/updates/world/install",
                body:
                    br#"{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
                ..req
            };
            assert_eq!(status(install), if can_write { 503 } else { 403 });
            if can_write {
                assert_eq!(
                    status(AuthRequest {
                        body: br#"{"url":"https://example.org"}"#,
                        ..req
                    }),
                    400
                );
                assert_eq!(
                    status(AuthRequest {
                        body: b"{}",
                        ..install
                    }),
                    400
                );
                assert_eq!(
                    status(AuthRequest {
                        path: "/api/v1/ecosystem/updates/other/check",
                        ..req
                    }),
                    404
                );
                assert_eq!(
                    status(AuthRequest {
                        method: "GET",
                        ..install
                    }),
                    405
                );
            }
        }
    }
}
