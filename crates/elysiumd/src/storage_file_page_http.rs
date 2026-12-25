use super::*;
use crate::package_submission::refuse;
pub(super) const PATH: &str = "/api/v1/storage/files/page";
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
    let mut directory = None;
    let mut cursor = None;
    if let Some(query) = query {
        for field in query.split('&') {
            let Some((key, value)) = field.split_once('=') else {
                return error(400, "invalid_storage_page_query");
            };
            if value.is_empty() {
                return error(400, "invalid_storage_page_query");
            }
            match key {
                "directory" if directory.is_none() => directory = Some(value),
                "cursor" if cursor.is_none() => cursor = Some(value),
                _ => return error(400, "invalid_storage_page_query"),
            }
        }
    }
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return error(503, "live_source_required");
    }
    list(directory, cursor)
}
#[cfg(target_os = "linux")]
fn list(directory: Option<&str>, cursor: Option<&str>) -> Response {
    use crate::system_update_install::storage_files::{FilesError, PageError, browse_user_page};
    let error = |status, code| auth_response(refuse(status, code));
    match browse_user_page(directory, cursor) {
        Ok(page) => json_response(200, "OK", page),
        Err(PageError::Changed) => error(409, "storage_listing_changed"),
        Err(PageError::InvalidCursor) => error(400, "invalid_storage_cursor"),
        Err(PageError::Files(FilesError::InvalidPath)) => error(400, "invalid_storage_directory"),
        Err(PageError::Files(FilesError::DirectoryNotFound)) => {
            error(404, "storage_directory_absent")
        }
        Err(PageError::Files(FilesError::DirectoryTooLarge)) => {
            error(409, "storage_directory_scan_limit")
        }
        Err(PageError::Files(FilesError::FileTooLarge | FilesError::Unavailable)) => {
            error(503, "storage_files_unavailable")
        }
    }
}
#[cfg(not(target_os = "linux"))]
fn list(_: Option<&str>, _: Option<&str>) -> Response {
    auth_response(refuse(503, "storage_files_unavailable"))
}
