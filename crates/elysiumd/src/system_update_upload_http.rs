use super::*;
use crate::system_update_install::{UploadError, discard_upload, stage_upload, staged_status};
use std::time::Instant;

pub(super) const PATH: &str = "/api/v1/system/update/upload";
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(300);

pub(super) fn route(
    request: &Request,
    length: Option<u64>,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
    reader: &mut BufReader<crate::http_transport::DeadlineReader<'_>>,
) -> Response {
    let error = |status, code| auth_response(crate::package_submission::refuse(status, code));
    if !authentication.enabled() {
        return error(503, "authentication_required");
    }
    if !matches!(request.method.as_str(), "GET" | "POST" | "DELETE") {
        return error(405, "method_not_allowed");
    }
    let auth = AuthRequest {
        method: &request.method,
        path: &request.path,
        content_type: request.content_type.as_deref(),
        host: request.host.as_deref(),
        origin: request.origin.as_deref(),
        cookie: request.cookie.as_deref(),
        csrf_token: request.csrf_token.as_deref(),
        body: &[],
    };
    let capability = if request.method == "GET" {
        Capability::SystemRead
    } else {
        Capability::SystemUpdateWrite
    };
    let authorize = || authentication.authorize(auth, capability);
    if let Err(response) = authorize() {
        return auth_response(response);
    }
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return error(503, "live_source_required");
    }
    let result = if request.method == "GET" {
        if length.unwrap_or(0) != 0 {
            return error(400, "unexpected_request_body");
        }
        staged_status()
            .map(|upload| json_response(200, "OK", json!({"schemaVersion":1,"upload":upload})))
    } else if request.method == "DELETE" {
        if length.unwrap_or(0) != 0 {
            return error(400, "unexpected_request_body");
        }
        discard_upload()
            .map(|()| json_response(200, "OK", json!({"schemaVersion":1,"status":"discarded"})))
    } else {
        if request.content_type.as_deref() != Some("application/octet-stream") {
            return error(415, "update_bundle_media_type_required");
        }
        let Some(length) = length else {
            return error(411, "content_length_required");
        };
        use crate::system_update_bundle::{MAX_BUNDLE_BYTES, MAX_IMAGE_BYTES, MIN_IMAGE_BYTES};
        if length > MAX_IMAGE_BYTES || (MAX_BUNDLE_BYTES + 1..MIN_IMAGE_BYTES).contains(&length) {
            return error(413, "update_bundle_too_large");
        }
        if length < crate::system_update_bundle::ROOT_BYTES {
            return error(422, "invalid_update_bundle");
        }
        reader
            .get_mut()
            .set_deadline(Instant::now() + UPLOAD_TIMEOUT);
        stage_upload(
            length,
            |output| copy_sparse_upload(reader, output, length),
            authorize,
        )
        .map(|receipt| json_response(201, "Created", receipt))
    };
    match result {
        Ok(response) => response,
        Err(UploadError::Busy) => error(409, "update_upload_busy"),
        Err(UploadError::Exists) => error(409, "update_upload_exists"),
        Err(UploadError::InsufficientSpace) => error(507, "update_storage_full"),
        Err(UploadError::InvalidBundle) => error(422, "invalid_update_bundle"),
        Err(UploadError::Interrupted) => error(400, "update_upload_interrupted"),
        Err(UploadError::StorageUnavailable) => error(503, "update_storage_unavailable"),
        Err(UploadError::Authorization(response)) => auth_response(response),
    }
}

fn copy_sparse_upload(
    input: &mut impl Read,
    output: &mut std::fs::File,
    length: u64,
) -> Result<(), UploadError> {
    use std::io::{Seek, SeekFrom};
    use std::os::fd::AsRawFd;
    let mut remaining = length;
    let mut buffer = [0; 64 * 1024];
    while remaining != 0 {
        let bytes = remaining.min(buffer.len() as u64) as usize;
        input
            .read_exact(&mut buffer[..bytes])
            .map_err(|_| UploadError::Interrupted)?;
        let mut available = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::fstatvfs(output.as_raw_fd(), available.as_mut_ptr()) } != 0 {
            return Err(UploadError::StorageUnavailable);
        }
        let available = unsafe { available.assume_init() };
        if available.f_bavail.saturating_mul(available.f_frsize) < 16 * 1024 * 1024 + 128 * 1024 {
            return Err(UploadError::InsufficientSpace);
        }
        for block in buffer[..bytes].chunks(4096) {
            let result = if block.iter().all(|byte| *byte == 0) {
                output
                    .seek(SeekFrom::Current(block.len() as i64))
                    .map(|_| ())
            } else {
                output.write_all(block)
            };
            result.map_err(|error| {
                if error.raw_os_error() == Some(libc::ENOSPC) {
                    UploadError::InsufficientSpace
                } else {
                    UploadError::StorageUnavailable
                }
            })?;
        }
        remaining -= bytes as u64;
    }
    output
        .set_len(length)
        .map_err(|_| UploadError::StorageUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn sparse_upload_preserves_unaligned_payload_and_stops_at_declared_length() {
        use std::os::unix::fs::MetadataExt;
        let path =
            std::env::temp_dir().join(format!("elysium-sparse-upload-{}", std::process::id()));
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let mut expected = vec![0u8; 2 * 1024 * 1024 + 7];
        expected[0] = 3;
        expected[65_535] = 7;
        expected[129_011] = 11;
        let mut body = expected.clone();
        body.push(9);
        let mut input = Cursor::new(body);
        copy_sparse_upload(&mut input, &mut file, expected.len() as u64).unwrap();
        assert_eq!(input.position(), expected.len() as u64);
        assert_eq!(std::fs::read(&path).unwrap(), expected);
        assert!(file.metadata().unwrap().blocks() * 512 < expected.len() as u64 / 2);
        assert!(matches!(
            copy_sparse_upload(&mut input, &mut file, 2),
            Err(UploadError::Interrupted)
        ));
        std::fs::remove_file(path).unwrap();
    }
}
