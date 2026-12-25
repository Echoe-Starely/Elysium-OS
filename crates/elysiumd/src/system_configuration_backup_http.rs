//! Management access to the metadata of private, installed recovery points.
use super::*;
use crate::package_submission::refuse;

pub(super) const PATH: &str = "/api/v1/system/configuration/recovery-points";

pub(super) fn route(
    request: AuthRequest<'_>,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
) -> Response {
    if !authentication.enabled() {
        return auth_response(refuse(503, "authentication_required"));
    }
    let capability = match request.method {
        "GET" => Capability::SystemRead,
        "POST" => Capability::SystemUpdateWrite,
        _ => return auth_response(refuse(405, "method_not_allowed")),
    };
    if let Err(response) = authentication.authorize(request, capability) {
        return auth_response(response);
    }
    if !request.body.is_empty() {
        return auth_response(refuse(400, "unexpected_request_body"));
    }
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return auth_response(refuse(503, "live_source_required"));
    }
    dispatch(request.method == "POST")
}

#[cfg(target_os = "linux")]
fn dispatch(create: bool) -> Response {
    use crate::system_update_install::{create_recovery_point, list_recovery_points};

    if create {
        match create_recovery_point() {
            Ok(point) => json_response(200, "OK", json!({"schemaVersion": 1, "point": point})),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                auth_response(refuse(409, "system_mutation_busy"))
            }
            Err(_) => unavailable(),
        }
    } else {
        match list_recovery_points() {
            Ok(points) => json_response(200, "OK", json!({"schemaVersion": 1, "points": points})),
            Err(_) => unavailable(),
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn dispatch(_: bool) -> Response {
    unavailable()
}

fn unavailable() -> Response {
    auth_response(refuse(503, "configuration_recovery_unavailable"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{
        LocalAuthenticationService, PasswordCredential, SystemAuthClock, SystemSecureRandom,
    };

    #[test]
    fn recovery_point_metadata_and_creation_require_their_respective_capabilities() {
        let mut credential =
            PasswordCredential::create_admin(b"backup-fixture", &SystemSecureRandom).unwrap();
        credential.capabilities = vec!["system.read".into()];
        let reader =
            LocalAuthenticationService::new(credential, SystemAuthClock, SystemSecureRandom, false);
        let request = AuthRequest {
            method: "POST",
            path: "/api/v1/auth/login",
            content_type: Some("application/json"),
            host: Some("router.test"),
            origin: Some("http://router.test"),
            cookie: None,
            csrf_token: None,
            body: br#"{"username":"Elysium","password":"backup-fixture"}"#,
        };
        let login = reader.handle(request);
        assert_eq!(login.status, 200);
        let request = AuthRequest {
            method: "GET",
            path: PATH,
            cookie: login.headers[0].1.split(';').next(),
            csrf_token: login.body["csrfToken"].as_str(),
            content_type: None,
            body: &[],
            ..request
        };
        let call = |request| route(request, RuntimeSource::Mock, &reader);
        assert_eq!(call(request).status, 503);
        assert_eq!(
            call(AuthRequest {
                cookie: None,
                ..request
            })
            .status,
            401
        );
        let denied = call(AuthRequest {
            method: "POST",
            ..request
        });
        assert_eq!(denied.status, 403);
        let body: serde_json::Value = serde_json::from_slice(&denied.body).unwrap();
        assert_eq!(body["requiredCapability"], "system.update.write");
        assert_eq!(
            call(AuthRequest {
                method: "DELETE",
                ..request
            })
            .status,
            405
        );
    }
}
