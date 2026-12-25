use super::*;
use crate::package_submission::refuse;

pub(super) const PATH: &str = "/api/v1/storage/repartition";

#[derive(serde::Deserialize)]
#[serde(tag = "action", rename_all = "camelCase", deny_unknown_fields)]
enum Intent {
    Prepare {
        #[serde(rename = "planId")]
        plan_id: String,
        #[serde(rename = "systemBytes")]
        system_bytes: u64,
        #[serde(rename = "applicationsBytes")]
        applications_bytes: u64,
    },
    PrepareSingleSystem {
        #[serde(rename = "planId")]
        plan_id: String,
    },
    Cancel {
        #[serde(rename = "planId")]
        plan_id: String,
    },
}

pub(super) fn route(
    request: &Request,
    source: RuntimeSource,
    authentication: &Arc<dyn AuthenticationService>,
) -> Response {
    let error = |status, code| auth_response(refuse(status, code));
    if !authentication.enabled() {
        return error(503, "authentication_required");
    }
    if request.method != "POST" && request.method != "GET" {
        return error(405, "method_not_allowed");
    }
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return error(503, "live_source_required");
    }
    let read = request.method == "GET";
    if let Err(response) = authentication.authorize(
        auth_request(request),
        if read {
            Capability::SystemRead
        } else {
            Capability::SystemUpdateWrite
        },
    ) {
        return auth_response(response);
    }
    let command = if read {
        if !request.body.is_empty() {
            return error(400, "unexpected_request_body");
        }
        None
    } else {
        if !request
            .content_type
            .as_deref()
            .and_then(|s| s.split(';').next())
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
        {
            return error(415, "json_required");
        }
        if request.body.len() > 384 {
            return error(400, "invalid_maintenance_plan");
        }
        match serde_json::from_slice::<Intent>(&request.body) {
            Ok(intent) => {
                let id = match &intent {
                    Intent::Prepare { plan_id, .. }
                    | Intent::PrepareSingleSystem { plan_id }
                    | Intent::Cancel { plan_id } => plan_id,
                };
                if id.len() != 64
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return error(400, "invalid_maintenance_plan");
                }
                Some(intent)
            }
            Err(_) => return error(400, "invalid_maintenance_plan"),
        }
    };
    #[cfg(target_os = "linux")]
    {
        use crate::system_update_install::storage_maintenance as maintenance;
        let value = match command {
            None => maintenance::inspect(),
            Some(Intent::Prepare {
                plan_id,
                system_bytes,
                applications_bytes,
            }) => maintenance::change(
                &plan_id,
                maintenance::Change::Resize(system_bytes, applications_bytes),
            ),
            Some(Intent::PrepareSingleSystem { plan_id }) => {
                maintenance::change(&plan_id, maintenance::Change::ConvertToSingle)
            }
            Some(Intent::Cancel { plan_id }) => {
                maintenance::change(&plan_id, maintenance::Change::Cancel)
            }
        };
        match value {
            Ok(value) => json_response(
                if read { 200 } else { 202 },
                if read { "OK" } else { "Accepted" },
                value,
            ),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                error(409, "maintenance_changed_or_busy")
            }
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                error(400, "invalid_maintenance_plan")
            }
            Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                eprintln!("storage maintenance GPT preflight: {e}");
                let mut response = refuse(409, "maintenance_gpt_mismatch");
                response.body["gptCheck"] = crate::maintenance_engine::gpt_check_result(Err(e));
                auth_response(response)
            }
            Err(e) => {
                eprintln!("storage maintenance: {e}");
                let mut response = refuse(503, "repartition_maintenance_unavailable");
                if read {
                    response.body["gptCheck"] = maintenance::diagnose_gpt();
                }
                auth_response(response)
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = command;
        error(503, "repartition_maintenance_unavailable")
    }
}

fn auth_request(request: &Request) -> AuthRequest<'_> {
    AuthRequest {
        method: &request.method,
        path: &request.path,
        content_type: request.content_type.as_deref(),
        host: request.host.as_deref(),
        origin: request.origin.as_deref(),
        cookie: request.cookie.as_deref(),
        csrf_token: request.csrf_token.as_deref(),
        body: &request.body,
    }
}
