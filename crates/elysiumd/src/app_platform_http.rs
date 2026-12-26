use super::*;
use crate::system_update_install::app_platform as platform;
use serde_json::Value;
pub(super) const BASE: &str = "/api/v1/apps";
fn error(code: &str) -> Response {
    let n = match code {
        "not_installed" => 404,
        "permission_denied" | "protected_application" => 403,
        "system_mutation_busy" | "release_changed" | "not_newer" => 409,
        "application_storage_unavailable" | "app_not_ready" | "app_start_failed" => 503,
        _ => 422,
    };
    json_response(n, reason(n), json!({"error":code}))
}
fn reply(value: Result<Value, &'static str>) -> Response {
    match value {
        Ok(value) => json_response(200, "OK", value),
        Err(e) => error(e),
    }
}
pub(super) fn route(
    req: &mut Request,
    length: Option<u64>,
    auth: &dyn AuthenticationService,
    reader: &mut impl Read,
) -> Response {
    let post = req.method == "POST";
    if !auth.enabled() || !matches!(req.method.as_str(), "GET" | "POST") {
        return error("permission_denied");
    }
    let cap = if post {
        Capability::SystemUpdateWrite
    } else {
        Capability::SystemRead
    };
    if let Err(e) = auth.authorize(req.auth_at(&req.path), cap) {
        return auth_response(e);
    }
    let path = req.path.split('?').next().unwrap_or("");
    let rest = path.strip_prefix("/api/v1/apps/").unwrap_or("");
    if !post && length.unwrap_or(0) == 0 {
        if path == BASE {
            return reply(platform::list());
        }
        if let Some(id) = rest.strip_suffix("/icon") {
            let query = req.path.split_once('?').map_or("", |(_, q)| q);
            return match platform::app_icon(id, query) {
                Ok(body) => Response {
                    status: 200,
                    reason: "OK",
                    headers: vec![
                        ("Content-Type".into(), "image/png".into()),
                        ("Cache-Control".into(), "private, no-store".into()),
                        (
                            "Content-Security-Policy".into(),
                            "default-src 'none'; sandbox".into(),
                        ),
                    ],
                    body,
                },
                Err(e) => error(e),
            };
        }
        if let Some(id) = rest.strip_suffix("/ui") {
            return match platform::frontend(id) {
                Ok(body) => Response {
                    status: 200,
                    reason: "OK",
                    headers: vec![(
                        "Content-Type".into(),
                        if matches!(id, "world" | "chat") {
                            "text/javascript; charset=utf-8"
                        } else {
                            "text/plain; charset=utf-8"
                        }
                        .into(),
                    )],
                    body,
                },
                Err(e) => error(e),
            };
        }
    }
    if !post {
        return error("not_installed");
    }
    let upload = matches!(rest, "inspect" | "install");
    if req
        .content_type
        .as_deref()
        .and_then(|s| s.split(';').next())
        != Some(if upload {
            "application/octet-stream"
        } else {
            "application/json"
        })
    {
        return error("invalid_request");
    }
    let limit = if upload {
        platform::LIMIT
    } else {
        MAX_BODY_BYTES
    };
    let Some(n) = length.filter(|n| *n > 0 && *n <= limit as u64) else {
        return error("invalid_size");
    };
    req.body.resize(n as usize, 0);
    if reader.read_exact(&mut req.body).is_err() {
        return error("upload_interrupted");
    }
    if let Err(e) = auth.authorize(req.auth_at(&req.path), cap) {
        return auth_response(e);
    }
    if upload {
        return reply(platform::inspect(
            std::mem::take(&mut req.body),
            rest == "install",
        ));
    }
    let Some((id, action)) = rest.split_once('/') else {
        return error("invalid_request");
    };
    if action == "request" {
        return reply(platform::rpc(id, &req.body));
    }
    let Ok(v) = serde_json::from_slice::<Value>(&req.body) else {
        return error("invalid_request");
    };
    reply(platform::manage(id, action, v["sha256"].as_str(), || {
        auth.authorize(req.auth_at(&req.path), cap).is_ok()
    }))
}
