//! Receive bounded file bodies before publishing into the installed files area.
use super::*;
use crate::{
    package_submission::refuse,
    system_update_install::file_upload::{MAX_UPLOAD_BYTES, UploadError, save_user_file},
};
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Instant,
};

pub(super) const PATH: &str = "/api/v1/storage/files/upload";
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
use crate::storage_file_policy::{MAX_ACTIVE, TOTAL_TIMEOUT, UPLOAD_IDLE_TIMEOUT};

pub(super) struct Upload;

impl Upload {
    pub(super) fn acquire() -> Option<Self> {
        ACTIVE
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < MAX_ACTIVE).then_some(count + 1)
            })
            .ok()
            .map(|_| Self)
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) fn route(
    request: &Request,
    query: &str,
    length: Option<u64>,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
    reader: &mut BufReader<crate::http_transport::DeadlineReader<'_>>,
) -> Response {
    let error = |status, code| auth_response(refuse(status, code));
    if !authentication.enabled() {
        return error(503, "authentication_required");
    }
    if request.method != "POST" {
        return error(405, "method_not_allowed");
    }
    let auth = AuthRequest {
        method: &request.method,
        path: PATH,
        content_type: request.content_type.as_deref(),
        host: request.host.as_deref(),
        origin: request.origin.as_deref(),
        cookie: request.cookie.as_deref(),
        csrf_token: request.csrf_token.as_deref(),
        body: &[],
    };
    let authorize = || authentication.authorize(auth, Capability::SystemUpdateWrite);
    if let Err(response) = authorize() {
        return auth_response(response);
    }
    let Some(token) = query.strip_prefix("file=") else {
        return error(400, "invalid_storage_file");
    };
    if request.content_type.as_deref() != Some("application/octet-stream") {
        return error(415, "storage_file_media_type_required");
    }
    let Some(length) = length else {
        return error(411, "content_length_required");
    };
    if length > MAX_UPLOAD_BYTES {
        return error(413, "storage_file_too_large");
    }
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return error(503, "live_source_required");
    }
    let Some(_admission) = Upload::acquire() else {
        return error(429, "storage_upload_busy");
    };
    reader
        .get_mut()
        .set_deadline(Instant::now() + TOTAL_TIMEOUT);
    reader.get_mut().set_idle_timeout(UPLOAD_IDLE_TIMEOUT);
    respond(save_user_file(token, length, reader, authorize))
}

pub(super) fn respond(result: Result<serde_json::Value, UploadError>) -> Response {
    let error = |status, code| auth_response(refuse(status, code));
    match result {
        Ok(receipt) => json_response(201, "Created", receipt),
        Err(UploadError::InvalidPath) => error(400, "invalid_storage_file"),
        Err(UploadError::DirectoryAbsent) => error(404, "storage_directory_absent"),
        Err(UploadError::TooLarge) => error(413, "storage_file_too_large"),
        Err(UploadError::Exists) => error(409, "storage_file_exists"),
        Err(UploadError::Busy) => error(409, "system_mutation_busy"),
        Err(UploadError::InsufficientSpace) => error(507, "storage_files_full"),
        Err(UploadError::SpaceReserved) => error(507, "storage_upload_space_reserved"),
        Err(UploadError::ReserveProtected) => error(507, "storage_upload_reserve_protected"),
        Err(UploadError::InvalidReserve) => error(400, "invalid_storage_upload_reserve"),
        Err(UploadError::Interrupted) => error(400, "storage_upload_interrupted"),
        Err(UploadError::Unavailable) => error(503, "storage_files_unavailable"),
        Err(UploadError::Authorization(response)) => auth_response(response),
    }
}
