use super::*;
use crate::package_submission::refuse;

pub(super) const PATH: &str = "/api/v1/storage/files/directories";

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
    if request.method != "POST" {
        return error(405, "method_not_allowed");
    }
    if let Err(response) = authentication.authorize(request, Capability::SystemUpdateWrite) {
        return auth_response(response);
    }
    if !request.body.is_empty() {
        return error(400, "unexpected_request_body");
    }
    let Some(directory) = query.and_then(|query| query.strip_prefix("directory=")) else {
        return error(400, "invalid_storage_directory");
    };
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return error(503, "live_source_required");
    }
    create(directory)
}

#[cfg(target_os = "linux")]
fn create(token: &str) -> Response {
    use crate::system_update_install::directories::{DirectoryError, create_user_directory};

    match create_user_directory(token) {
        Ok(value) => json_response(201, "Created", value),
        Err(DirectoryError::Invalid) => auth_response(refuse(400, "invalid_storage_directory")),
        Err(DirectoryError::Absent) => auth_response(refuse(404, "storage_directory_absent")),
        Err(DirectoryError::Exists) => auth_response(refuse(409, "storage_entry_exists")),
        Err(DirectoryError::Busy) => auth_response(refuse(409, "system_mutation_busy")),
        Err(DirectoryError::Unavailable) => auth_response(refuse(503, "storage_files_unavailable")),
    }
}

#[cfg(not(target_os = "linux"))]
fn create(_: &str) -> Response {
    auth_response(refuse(503, "storage_files_unavailable"))
}
