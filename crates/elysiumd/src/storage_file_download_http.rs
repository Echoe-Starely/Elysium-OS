//! Attachment-only downloads from the installed user files area.
use super::*;
use crate::{
    package_submission::refuse,
    system_update_install::storage_files::{FilesError, UserFile, open_user_file},
};
use std::{
    fmt::Write as _,
    io::{Seek, SeekFrom},
    sync::atomic::{AtomicUsize, Ordering},
    time::Instant,
};

pub(super) const PATH: &str = "/api/v1/storage/files/download";
pub(super) const EXTERNAL_PATH: &str = "/api/v1/storage/disks/files/download";
use crate::storage_file_policy::{
    BUFFER_BYTES, DOWNLOAD_IDLE_TIMEOUT, MAX_ACTIVE, MAX_BYTES, TOTAL_TIMEOUT as TRANSFER_TIMEOUT,
};
static ACTIVE: AtomicUsize = AtomicUsize::new(0);

struct Download;

impl Download {
    fn acquire() -> Option<Self> {
        ACTIVE
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < MAX_ACTIVE).then_some(count + 1)
            })
            .ok()
            .map(|_| Self)
    }
}

impl Drop for Download {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) fn serve(
    request: &Request,
    query: &str,
    length: Option<u64>,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
    stream: &mut TcpStream,
) -> io::Result<()> {
    match admit(request, query, length, source, authentication) {
        Ok((file, _admission)) => {
            let selected = select_range(
                request.range.as_deref(),
                request.if_range.as_deref(),
                &file.etag,
                file.size_bytes,
            );
            send(stream, file, selected)
        }
        Err(response) => write_response(stream, response, false),
    }
}

fn admit(
    request: &Request,
    query: &str,
    length: Option<u64>,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
) -> Result<(UserFile, Download), Response> {
    let error = |status, code| auth_response(refuse(status, code));
    let path = request.path.split('?').next().unwrap_or(&request.path);
    if !authentication.enabled() {
        return Err(error(503, "authentication_required"));
    }
    if request.method != "GET" {
        return Err(error(405, "method_not_allowed"));
    }
    authentication
        .authorize(
            AuthRequest {
                method: &request.method,
                path,
                content_type: request.content_type.as_deref(),
                host: request.host.as_deref(),
                origin: request.origin.as_deref(),
                cookie: request.cookie.as_deref(),
                csrf_token: request.csrf_token.as_deref(),
                body: &[],
            },
            Capability::SystemRead,
        )
        .map_err(auth_response)?;
    if length.unwrap_or(0) != 0 {
        return Err(error(400, "unexpected_request_body"));
    }
    let target = target(path, query).ok_or_else(|| error(400, "invalid_storage_file"))?;
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return Err(error(503, "live_source_required"));
    }
    let admission = Download::acquire().ok_or_else(|| error(429, "storage_download_busy"))?;
    let file = match target {
        Target::Native(token) => open_user_file(token, MAX_BYTES).map_err(|cause| match cause {
            FilesError::InvalidPath => error(400, "invalid_storage_file"),
            FilesError::DirectoryNotFound => error(404, "storage_file_absent"),
            FilesError::FileTooLarge => error(413, "storage_file_too_large"),
            FilesError::DirectoryTooLarge | FilesError::Unavailable => {
                error(503, "storage_files_unavailable")
            }
        })?,
        Target::External { partition, token } => {
            crate::system_update_install::storage_external::open_file(&partition, token)
                .map_err(|(status, code)| error(status, code))?
        }
    };
    Ok((file, admission))
}

enum Target<'a> {
    Native(&'a str),
    External { partition: String, token: &'a str },
}

fn target<'a>(path: &str, query: &'a str) -> Option<Target<'a>> {
    if path == PATH {
        return query.strip_prefix("file=").map(Target::Native);
    }
    if path != EXTERNAL_PATH {
        return None;
    }
    let mut partition = None;
    let mut token = None;
    for field in query.split('&') {
        let (name, value) = field.split_once('=')?;
        if value.is_empty() {
            return None;
        }
        match name {
            "partition" if partition.is_none() => {
                partition = Some(storage_partition_query::parse(value)?)
            }
            "file" if token.is_none() => token = Some(value),
            _ => return None,
        }
    }
    Some(Target::External {
        partition: partition?,
        token: token?,
    })
}

fn disposition(name: &str) -> String {
    let mut header = String::from("attachment; filename=\"download\"; filename*=UTF-8''");
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.".contains(&byte) {
            header.push(char::from(byte));
        } else {
            let _ = write!(header, "%{byte:02X}");
        }
    }
    header
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Selection {
    Full,
    Part { first: u64, last: u64 },
    Unsatisfiable,
}

fn select_range(range: Option<&str>, if_range: Option<&str>, etag: &str, size: u64) -> Selection {
    if if_range.is_some_and(|value| value != etag) {
        return Selection::Full;
    }
    let Some((unit, interval)) = range.and_then(|value| value.split_once('=')) else {
        return Selection::Full;
    };
    if !unit.eq_ignore_ascii_case("bytes") || interval.contains(',') {
        return Selection::Full;
    }
    let Some((first, last)) = interval.split_once('-') else {
        return Selection::Full;
    };
    if first.is_empty() {
        let Some(suffix) = decimal(last) else {
            return Selection::Full;
        };
        if size == 0 || suffix == 0 {
            return Selection::Unsatisfiable;
        }
        return Selection::Part {
            first: size.saturating_sub(suffix),
            last: size - 1,
        };
    }
    let Some(first) = decimal(first) else {
        return Selection::Full;
    };
    let last = if last.is_empty() {
        u64::MAX
    } else {
        let Some(last) = decimal(last) else {
            return Selection::Full;
        };
        if last < first {
            return Selection::Full;
        }
        last
    };
    if first >= size {
        return Selection::Unsatisfiable;
    }
    Selection::Part {
        first,
        last: last.min(size - 1),
    }
}

fn decimal(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(value.parse().unwrap_or(u64::MAX))
}

fn send(stream: &mut TcpStream, mut file: UserFile, selected: Selection) -> io::Result<()> {
    let mut headers = vec![
        ("Content-Type".into(), "application/octet-stream".into()),
        ("Content-Disposition".into(), disposition(&file.name)),
        ("Cross-Origin-Resource-Policy".into(), "same-origin".into()),
        ("Accept-Ranges".into(), "bytes".into()),
        ("ETag".into(), file.etag),
    ];
    let (status, reason, mut remaining) = match selected {
        Selection::Full => (200, "OK", file.size_bytes),
        Selection::Part { first, last } => {
            file.file.seek(SeekFrom::Start(first))?;
            headers.push((
                "Content-Range".into(),
                format!("bytes {first}-{last}/{}", file.size_bytes),
            ));
            (206, "Partial Content", last - first + 1)
        }
        Selection::Unsatisfiable => {
            headers.push((
                "Content-Range".into(),
                format!("bytes */{}", file.size_bytes),
            ));
            return write_response_headers(stream, 416, "Range Not Satisfiable", 0, &headers, false);
        }
    };
    let deadline = Instant::now() + TRANSFER_TIMEOUT;
    write_response_headers(stream, status, reason, remaining, &headers, false)?;
    let mut buffer = [0; BUFFER_BYTES];
    while remaining != 0 {
        let count = remaining.min(buffer.len() as u64) as usize;
        file.file.read_exact(&mut buffer[..count])?;
        let mut bytes = &buffer[..count];
        while !bytes.is_empty() {
            let remaining_time = deadline
                .checked_duration_since(Instant::now())
                .filter(|time| !time.is_zero())
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::TimedOut, "download deadline exceeded")
                })?;
            stream.set_write_timeout(Some(remaining_time.min(DOWNLOAD_IDLE_TIMEOUT)))?;
            let written = stream.write(bytes)?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            bytes = &bytes[written..];
        }
        remaining -= count as u64;
    }
    stream.flush()
}

#[cfg(test)]
mod tests {
    #[test]
    fn external_download_query_binds_partition_and_file() {
        assert!(matches!(
            target(PATH, "file=bm9ybWFsLnR4dA"),
            Some(Target::Native("bm9ybWFsLnR4dA"))
        ));
        assert!(
            matches!(target(EXTERNAL_PATH,"partition=254%3A17&file=SW5ib3gvaGVsbG8udHh0"),
            Some(Target::External {partition,token:"SW5ib3gvaGVsbG8udHh0"}) if partition=="254:17")
        );
        for query in [
            "file=x",
            "partition=254:17",
            "partition=254:17&file=x&file=y",
            "partition=254:17&partition=254:18&file=x",
            "partition=254:17&file=x&path=/etc",
            "partition=0254:17&file=x",
        ] {
            assert!(target(EXTERNAL_PATH, query).is_none(), "{query}");
        }
        assert!(target("/unexpected", "partition=254:17&file=x").is_none());
    }

    use super::*;

    #[test]
    fn attachment_header_keeps_unicode_and_escapes_header_characters() {
        assert_eq!(
            disposition("照片\".jpg"),
            "attachment; filename=\"download\"; filename*=UTF-8''%E7%85%A7%E7%89%87%22.jpg"
        );
        assert!(!disposition("test\r\nnew-header").contains(['\r', '\n']));
    }

    #[test]
    fn valid_range_uses_exact_bytes_and_stale_validator_restarts_full_transfer() {
        let current = "\"current\"";
        let choose = |value, validator| select_range(Some(value), validator, current, 100);
        assert_eq!(
            choose("bytes=20-39", Some(current)),
            Selection::Part {
                first: 20,
                last: 39
            }
        );
        assert_eq!(
            choose("bytes=90-", None),
            Selection::Part {
                first: 90,
                last: 99
            }
        );
        assert_eq!(
            choose("bytes=-10", None),
            Selection::Part {
                first: 90,
                last: 99
            }
        );
        assert_eq!(
            choose("bytes=95-200", None),
            Selection::Part {
                first: 95,
                last: 99
            }
        );
        assert_eq!(choose("bytes=100-", None), Selection::Unsatisfiable);
        assert_eq!(choose("bytes=-0", None), Selection::Unsatisfiable);
        assert_eq!(
            choose("bytes=18446744073709551616-", None),
            Selection::Unsatisfiable
        );
        assert_eq!(choose("bytes=90-", Some("\"previous\"")), Selection::Full);
        assert_eq!(choose("bytes=0-1,5-6", None), Selection::Full);
        assert_eq!(choose("bytes=40-20", None), Selection::Full);
        assert_eq!(choose("frames=20-40", None), Selection::Full);
        assert_eq!(
            select_range(Some("bytes=0-"), None, current, 0),
            Selection::Unsatisfiable
        );
    }

    #[test]
    fn transfer_slot_is_reusable_after_drop() {
        let first = Download::acquire().unwrap();
        let second = Download::acquire().unwrap();
        assert!(Download::acquire().is_none());
        drop(first);
        assert!(Download::acquire().is_some());
        drop(second);
    }
}
