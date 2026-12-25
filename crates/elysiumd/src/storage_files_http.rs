//! Read directory entries within the installed user files area.
use super::*;
use crate::package_submission::refuse;

pub(super) const PATH: &str = "/api/v1/storage/files";

pub(super) fn route(
    request: AuthRequest<'_>,
    query: Option<&str>,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
) -> Response {
    if !authentication.enabled() {
        return auth_response(refuse(503, "authentication_required"));
    }
    if request.method != "GET" {
        return auth_response(refuse(405, "method_not_allowed"));
    }
    if let Err(response) = authentication.authorize(request, Capability::SystemRead) {
        return auth_response(response);
    }
    if !request.body.is_empty() {
        return auth_response(refuse(400, "unexpected_request_body"));
    }
    let directory = match query {
        None => None,
        Some(query) => match query.strip_prefix("directory=") {
            Some(token) => Some(token),
            None => return auth_response(refuse(400, "invalid_storage_directory")),
        },
    };
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return auth_response(refuse(503, "live_source_required"));
    }
    list(directory)
}

#[cfg(target_os = "linux")]
fn list(directory: Option<&str>) -> Response {
    use crate::system_update_install::storage_files::{FilesError, browse_user_files};

    match browse_user_files(directory) {
        Ok(value) => json_response(200, "OK", value),
        Err(FilesError::InvalidPath) => auth_response(refuse(400, "invalid_storage_directory")),
        Err(FilesError::DirectoryNotFound) => {
            auth_response(refuse(404, "storage_directory_absent"))
        }
        Err(FilesError::DirectoryTooLarge) => {
            auth_response(refuse(409, "storage_directory_entry_limit"))
        }
        Err(FilesError::FileTooLarge | FilesError::Unavailable) => {
            auth_response(refuse(503, "storage_files_unavailable"))
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn list(_: Option<&str>) -> Response {
    auth_response(refuse(503, "storage_files_unavailable"))
}
