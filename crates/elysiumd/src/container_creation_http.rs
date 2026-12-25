use super::*;
use crate::container_deployment_policy::Create;
pub(super) const IMAGES: &str = "/api/v1/containers/images";
pub(super) fn handles(path: &str, method: &str) -> bool {
    path == IMAGES
        || (path == PATH && method == "POST")
        || path
            .strip_prefix(PATH)
            .is_some_and(|value| value.starts_with('/') && value.ends_with("/remove"))
}
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Remove {
    preserve_volumes: bool,
}
enum Intent {
    Images,
    Create(Create),
    Remove(String),
}
pub(super) fn route(
    request: AuthRequest<'_>,
    query: Option<&str>,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
) -> Response {
    let error = |status, code| auth_response(refuse(status, code));
    if !authentication.enabled() {
        return error(503, "authentication_required");
    }
    let listing = request.path == IMAGES;
    if request.method != if listing { "GET" } else { "POST" } {
        return error(405, "method_not_allowed");
    }
    let capability = if listing {
        Capability::SystemRead
    } else {
        Capability::ContainersWrite
    };
    let authorize = || authentication.authorize(request, capability);
    if let Err(value) = authorize() {
        return auth_response(value);
    }
    if query.is_some() {
        return error(400, "unexpected_query");
    }
    let intent = if listing {
        if !request.body.is_empty() {
            return error(400, "unexpected_request_body");
        }
        Intent::Images
    } else {
        if !request.content_type.is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
        }) {
            return error(415, "json_required");
        }
        if request.body.len() > 32768 {
            return error(413, "request_body_too_large");
        }
        if request.body.trim_ascii_start().first() != Some(&b'{') {
            return error(400, "invalid_container_configuration");
        }
        if request.path == PATH {
            let Ok(input) = serde_json::from_slice::<Create>(request.body) else {
                return error(400, "invalid_container_configuration");
            };
            if !input.valid() {
                return error(400, "invalid_container_configuration");
            }
            Intent::Create(input)
        } else {
            let Some(id) = request
                .path
                .strip_prefix(PATH)
                .and_then(|value| value.strip_prefix('/'))
                .and_then(|value| value.strip_suffix("/remove"))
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
            let Ok(input) = serde_json::from_slice::<Remove>(request.body) else {
                return error(400, "invalid_container_configuration");
            };
            if !input.preserve_volumes {
                return error(400, "container_volume_preservation_required");
            }
            Intent::Remove(id.to_owned())
        }
    };
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return error(503, "live_source_required");
    }
    apply(intent, authorize)
}
#[cfg(target_os = "linux")]
fn apply(
    intent: Intent,
    authorize: impl Fn() -> Result<(), crate::auth::AuthHttpResponse>,
) -> Response {
    use crate::system_update_install::container_management::creation;
    let (result, created) = match intent {
        Intent::Images => (creation::images(), false),
        Intent::Create(input) => (creation::create(input, authorize), true),
        Intent::Remove(id) => (creation::remove(&id, authorize), false),
    };
    match result {
        Ok(value) if created => json_response(201, "Created", value),
        other => respond(other),
    }
}
#[cfg(not(target_os = "linux"))]
fn apply(intent: Intent, _: impl Fn() -> Result<(), crate::auth::AuthHttpResponse>) -> Response {
    match intent {
        Intent::Images => {}
        Intent::Create(input) => {
            let _ = input.valid();
        }
        Intent::Remove(id) => {
            let _ = id.len();
        }
    }
    auth_response(refuse(503, "container_engine_unavailable"))
}
