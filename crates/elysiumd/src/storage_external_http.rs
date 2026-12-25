use super::*;
use crate::package_submission::refuse;

pub(super) const PATH: &str = "/api/v1/storage/disks/files";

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
    if request.method != "GET" {
        return error(405, "method_not_allowed");
    }
    if let Err(response) = authentication.authorize(request, Capability::SystemRead) {
        return auth_response(response);
    }
    if !request.body.is_empty() {
        return error(400, "unexpected_request_body");
    }
    let mut partition = None;
    let mut directory = None;
    let mut cursor = None;
    for field in query.unwrap_or("").split('&') {
        let Some((name, value)) = field.split_once('=') else {
            return error(400, "invalid_storage_external_query");
        };
        if value.is_empty() {
            return error(400, "invalid_storage_external_query");
        }
        match name {
            "partition" if partition.is_none() => partition = Some(value),
            "directory" if directory.is_none() => directory = Some(value),
            "cursor" if cursor.is_none() => cursor = Some(value),
            _ => return error(400, "invalid_storage_external_query"),
        }
    }
    let Some(partition) = partition else {
        return error(400, "invalid_storage_partition");
    };
    let Some(partition) = storage_partition_query::parse(partition) else {
        return error(400, "invalid_storage_partition");
    };
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return error(503, "live_source_required");
    }
    observe(&partition, directory, cursor)
}

#[cfg(target_os = "linux")]
fn observe(partition: &str, directory: Option<&str>, cursor: Option<&str>) -> Response {
    let result =
        crate::system_update_install::storage_external::browse(partition, directory, cursor);
    let Some(status) = result["status"]
        .as_u64()
        .and_then(|value| u16::try_from(value).ok())
    else {
        return auth_response(refuse(503, "storage_external_unavailable"));
    };
    json_response(status, reason(status), result["body"].clone())
}

#[cfg(not(target_os = "linux"))]
fn observe(_: &str, _: Option<&str>, _: Option<&str>) -> Response {
    auth_response(refuse(503, "storage_external_unavailable"))
}
