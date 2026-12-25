//! Authenticated scheduling of the next boot; changes never rewrite this boot.
use super::*;
use crate::package_submission::refuse;
use serde::Deserialize;
pub(super) const PATH: &str = "/api/v1/system/boot";
pub(super) const DIAGNOSTICS: &str = "/api/v1/system/boot/diagnostics";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    mode: Mode,
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Mode {
    Normal,
    Safe,
}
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
        "PUT" if request.path == PATH => Capability::SystemUpdateWrite,
        _ => return auth_response(refuse(405, "method_not_allowed")),
    };
    if let Err(response) = authentication.authorize(request, capability) {
        return auth_response(response);
    }
    let selection = if request.method == "PUT" {
        if !request.content_type.is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|v| v.trim() == "application/json")
        }) {
            return auth_response(refuse(415, "json_required"));
        }
        match serde_json::from_slice::<Selection>(request.body) {
            Ok(value) => Some(value.mode),
            Err(_) => return auth_response(refuse(400, "invalid_boot_mode")),
        }
    } else {
        if !request.body.is_empty() {
            return auth_response(refuse(400, "unexpected_request_body"));
        }
        None
    };
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return auth_response(refuse(503, "live_source_required"));
    }
    dispatch(selection, request.path == DIAGNOSTICS)
}
#[cfg(target_os = "linux")]
fn dispatch(selection: Option<Mode>, diagnostics: bool) -> Response {
    use crate::system_update_install::{
        BootMode, boot_journal_snapshot, boot_mode_snapshot, set_next_boot_mode,
    };
    let result = match selection {
        None if diagnostics => boot_journal_snapshot(),
        None => boot_mode_snapshot(),
        Some(mode) => set_next_boot_mode(match mode {
            Mode::Normal => BootMode::Normal,
            Mode::Safe => BootMode::Safe,
        }),
    };
    match result {
        Ok(value) => json_response(200, "OK", value),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            auth_response(refuse(409, "system_mutation_busy"))
        }
        Err(_) if diagnostics => auth_response(refuse(503, "boot_diagnostics_unavailable")),
        Err(_) => auth_response(refuse(503, "boot_mode_unavailable")),
    }
}
#[cfg(not(target_os = "linux"))]
fn dispatch(_: Option<Mode>, diagnostics: bool) -> Response {
    let error = if diagnostics {
        "boot_diagnostics_unavailable"
    } else {
        "boot_mode_unavailable"
    };
    auth_response(refuse(503, error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{
        LocalAuthenticationService, PasswordCredential, SystemAuthClock, SystemSecureRandom,
    };

    #[test]
    fn boot_observation_and_selection_require_their_respective_capabilities() {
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
            method: "PUT",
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
