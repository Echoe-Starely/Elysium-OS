use super::*;
use crate::package_submission::refuse;

pub(super) const PATH: &str = "/api/v1/storage/files/recycle";
pub(super) const RESTORE: &str = "/api/v1/storage/files/recycle/restore";
pub(super) const REMOVAL: &str = "/api/v1/storage/files/recycle/removal";
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    entry: String,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    id: String,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RemovalSelection {
    id: String,
    confirm: bool,
}
enum Action {
    List,
    PendingRemovals,
    Remove(String),
    Recycle(String),
    Restore(String),
}

pub(super) fn route(
    request: AuthRequest<'_>,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
) -> Response {
    let error = |status, code| auth_response(refuse(status, code));
    if !authentication.enabled() {
        return error(503, "authentication_required");
    }
    let capability = match (request.method, request.path) {
        ("GET", PATH | REMOVAL) => Capability::SystemRead,
        ("POST", PATH | RESTORE | REMOVAL) => Capability::SystemUpdateWrite,
        _ => return error(405, "method_not_allowed"),
    };
    if let Err(response) = authentication.authorize(request, capability) {
        return auth_response(response);
    }
    let action = if request.method == "GET" {
        if !request.body.is_empty() {
            return error(400, "unexpected_request_body");
        }
        if request.path == REMOVAL {
            Action::PendingRemovals
        } else {
            Action::List
        }
    } else {
        if request.content_type != Some("application/json") {
            return error(415, "json_required");
        }
        if request.body.len() > 2048 || request.body.trim_ascii_start().first() != Some(&b'{') {
            return error(400, "invalid_recycle_selection");
        }
        if request.path == PATH {
            match serde_json::from_slice::<Entry>(request.body) {
                Ok(value) => Action::Recycle(value.entry),
                Err(_) => return error(400, "invalid_recycle_selection"),
            }
        } else if request.path == REMOVAL {
            match serde_json::from_slice::<RemovalSelection>(request.body) {
                Ok(value) if value.confirm => Action::Remove(value.id),
                _ => return error(400, "permanent_removal_confirmation_required"),
            }
        } else {
            match serde_json::from_slice::<Selection>(request.body) {
                Ok(value) => Action::Restore(value.id),
                Err(_) => return error(400, "invalid_recycle_selection"),
            }
        }
    };
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return error(503, "live_source_required");
    }
    dispatch(action)
}
#[cfg(target_os = "linux")]
fn dispatch(action: Action) -> Response {
    use crate::system_update_install::recycle;
    let result = match action {
        Action::List => recycle::list(),
        Action::PendingRemovals => recycle::pending_removals(),
        Action::Remove(id) => recycle::remove(&id),
        Action::Recycle(token) => recycle::recycle(&token),
        Action::Restore(id) => recycle::restore(&id),
    };
    match result {
        Ok(value) => json_response(200, "OK", value),
        Err(error) if error.raw_os_error() == Some(libc::E2BIG) => {
            auth_response(refuse(409, "storage_recycle_removal_limit"))
        }
        Err(error) if error.raw_os_error() == Some(libc::ECANCELED) => {
            auth_response(refuse(409, "storage_recycle_not_restorable"))
        }
        Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
            auth_response(refuse(400, "invalid_recycle_selection"))
        }
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP | libc::EXDEV)
            ) =>
        {
            auth_response(refuse(404, "storage_entry_absent"))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            auth_response(refuse(404, "storage_entry_absent"))
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            auth_response(refuse(409, "storage_entry_exists"))
        }
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            auth_response(refuse(409, "storage_files_busy"))
        }
        Err(error) if error.raw_os_error() == Some(libc::ENOSPC) => {
            auth_response(refuse(409, "storage_recycle_full"))
        }
        Err(_) => auth_response(refuse(503, "storage_recycle_unavailable")),
    }
}
#[cfg(not(target_os = "linux"))]
fn dispatch(action: Action) -> Response {
    match action {
        Action::List | Action::PendingRemovals => (),
        Action::Recycle(token) | Action::Restore(token) | Action::Remove(token) => drop(token),
    };
    auth_response(refuse(503, "storage_recycle_unavailable"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{
        LocalAuthenticationService, PasswordCredential, SystemAuthClock, SystemSecureRandom,
    };

    #[test]
    fn recycle_write_requires_explicit_capability_and_original_session() {
        let login = |legacy| {
            let mut credential =
                PasswordCredential::create_admin(b"engine-test", &SystemSecureRandom).unwrap();
            if legacy {
                credential
                    .capabilities
                    .retain(|capability| capability != "system.update.write");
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
            method: "POST",
            path: PATH,
            content_type: Some("application/json"),
            host: Some("router.test"),
            origin: Some("http://router.test"),
            cookie: Some(&cookie),
            csrf_token: Some(&token),
            body: br#"{"entry":"eA"}"#,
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
            b"[]",
            br#"{"entry":true}"#,
            br#"{"entry":"eA","entry":"eQ"}"#,
            br#"{"entry":"eA","path":"/other"}"#,
        ] {
            assert_eq!(
                call(AuthRequest {
                    body: invalid,
                    ..good
                }),
                400
            );
        }
        let removal = AuthRequest { path: REMOVAL, body: br#"{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","confirm":true}"#, ..good };
        for body in [
            br#"{"id":"a"}"#.as_slice(),
            br#"{"id":"a","confirm":false}"#,
            br#"{"id":"a","confirm":"true"}"#,
            br#"{"id":"a","confirm":true,"path":"/outside"}"#,
        ] {
            assert_eq!(call(AuthRequest { body, ..removal }), 400);
        }
        assert_eq!(call(removal), 503);
        assert_eq!(
            call(AuthRequest {
                csrf_token: None,
                ..removal
            }),
            403
        );
        assert_eq!(call(good), 503);
        let request = AuthRequest {
            cookie: Some(&legacy_cookie),
            csrf_token: Some(&legacy_token),
            ..good
        };
        let denied = route(request, RuntimeSource::Mock, &legacy);
        assert_eq!(denied.status, 403);
        let body: serde_json::Value = serde_json::from_slice(&denied.body).unwrap();
        assert_eq!(body["requiredCapability"], "system.update.write");
    }
}
