use super::*;
use crate::package_submission::refuse;

pub(super) const PATH: &str = "/api/v1/storage/files/import";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Import {
    partition: String,
    source: String,
    destination: String,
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
    if request.method != "POST" {
        return error(405, "method_not_allowed");
    }
    let authorize = || {
        authentication.authorize(request, Capability::SystemRead)?;
        authentication.authorize(request, Capability::SystemUpdateWrite)
    };
    if let Err(response) = authorize() {
        return auth_response(response);
    }
    if query.is_some() {
        return error(400, "unexpected_query");
    }
    if !request.content_type.is_some_and(|value| {
        value
            .split(';')
            .next()
            .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
    }) {
        return error(415, "json_required");
    }
    if request.body.len() > 4096 {
        return error(413, "request_body_too_large");
    }
    if request.body.trim_ascii_start().first() != Some(&b'{') {
        return error(400, "invalid_storage_import");
    }
    let Ok(input) = serde_json::from_slice::<Import>(request.body) else {
        return error(400, "invalid_storage_import");
    };
    if storage_partition_query::parse(&input.partition).as_deref() != Some(input.partition.as_str())
    {
        return error(400, "invalid_storage_partition");
    }
    if [&input.source, &input.destination]
        .into_iter()
        .any(|token| token.is_empty() || token.len() > 1368)
    {
        return error(400, "invalid_storage_file");
    }
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return error(503, "live_source_required");
    }
    apply(input, authorize)
}

#[cfg(target_os = "linux")]
fn apply(
    input: Import,
    authorize: impl Fn() -> Result<(), crate::auth::AuthHttpResponse>,
) -> Response {
    use crate::system_update_install::{file_upload, storage_external};
    use std::os::unix::fs::MetadataExt;
    use std::time::Instant;

    let error = |status, code| auth_response(refuse(status, code));
    let Some(_permit) = storage_file_upload::Upload::acquire() else {
        return error(429, "storage_upload_busy");
    };
    let deadline = Instant::now() + crate::storage_file_policy::TOTAL_TIMEOUT;
    let mut source = match storage_external::open_file(&input.partition, &input.source) {
        Ok(file) => file,
        Err((status, code)) => return error(status, code),
    };
    let Ok(check) = source.file.try_clone() else {
        return error(503, "storage_external_source_unavailable");
    };
    let stamp = |meta: &std::fs::Metadata| {
        (
            meta.dev(),
            meta.ino(),
            meta.nlink(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
        )
    };
    let Ok(before) = check.metadata() else {
        return error(503, "storage_external_source_unavailable");
    };
    let publish = || {
        authorize()?;
        if Instant::now() >= deadline {
            return Err(refuse(408, "storage_import_timed_out"));
        }
        let after = check
            .metadata()
            .map_err(|_| refuse(503, "storage_external_source_unavailable"))?;
        if stamp(&before) != stamp(&after) {
            return Err(refuse(409, "storage_external_source_changed"));
        }
        Ok(())
    };
    let mut reader = TimedRead {
        input: &mut source.file,
        deadline,
        expired: false,
    };
    let result =
        file_upload::save_user_file(&input.destination, source.size_bytes, &mut reader, publish);
    match result {
        Err(file_upload::UploadError::Interrupted) if reader.expired => {
            error(408, "storage_import_timed_out")
        }
        Err(file_upload::UploadError::Interrupted) => {
            error(503, "storage_external_source_read_failed")
        }
        other => storage_file_upload::respond(other),
    }
}

#[cfg(target_os = "linux")]
struct TimedRead<'a, R> {
    input: &'a mut R,
    deadline: std::time::Instant,
    expired: bool,
}

#[cfg(target_os = "linux")]
impl<R: std::io::Read> std::io::Read for TimedRead<'_, R> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        let expire = |expired: &mut bool| {
            *expired = true;
            std::io::Error::from(std::io::ErrorKind::TimedOut)
        };
        if std::time::Instant::now() >= self.deadline {
            return Err(expire(&mut self.expired));
        }
        let count = self.input.read(output)?;
        if std::time::Instant::now() >= self.deadline {
            return Err(expire(&mut self.expired));
        }
        Ok(count)
    }
}

#[cfg(not(target_os = "linux"))]
fn apply(_: Import, _: impl Fn() -> Result<(), crate::auth::AuthHttpResponse>) -> Response {
    auth_response(refuse(503, "storage_import_unavailable"))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::{
        io::{Cursor, Read},
        time::{Duration, Instant},
    };
    #[test]
    fn copy_deadline_refuses_before_reading_and_preserves_an_absolute_limit() {
        let mut cursor = Cursor::new(b"file contents");
        let mut reader = TimedRead {
            input: &mut cursor,
            deadline: Instant::now(),
            expired: false,
        };
        assert_eq!(
            reader.read(&mut [0; 8]).unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
        assert!(reader.expired);
        assert_eq!(cursor.position(), 0);

        let mut reader = TimedRead {
            input: &mut cursor,
            deadline: Instant::now() + Duration::from_secs(1),
            expired: false,
        };
        let deadline = reader.deadline;
        assert_eq!(reader.read(&mut [0; 2]).unwrap(), 2);
        assert_eq!(reader.deadline, deadline);
        assert!(!reader.expired);
    }
}
