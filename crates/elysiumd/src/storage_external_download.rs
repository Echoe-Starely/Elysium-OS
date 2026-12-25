//! Hand a verified external regular file to the existing download stream.
use super::*;
use std::{
    os::fd::OwnedFd,
    os::unix::net::UnixStream,
    process::{Child, Stdio},
    time::Instant,
};

const FRAME_BYTES: usize = 2048;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Refusal {
    InvalidPath,
    Absent,
    TooLarge,
    Protected,
    Unclean,
    Changed,
    InvalidGeometry,
    Unavailable,
}

impl Refusal {
    fn response(self) -> (u16, &'static str) {
        match self {
            Self::InvalidPath => (400, "invalid_storage_file"),
            Self::Absent => (404, "storage_file_absent"),
            Self::TooLarge => (413, "storage_file_too_large"),
            Self::Protected => (409, "storage_partition_protected"),
            Self::Unclean => (409, "storage_external_clean_ext4_required"),
            Self::Changed => (409, "storage_partition_changed"),
            Self::InvalidGeometry => (422, "storage_filesystem_geometry_invalid"),
            Self::Unavailable => (503, "storage_external_file_unavailable"),
        }
    }

    fn from_volume(error: (u16, &'static str)) -> Self {
        match error {
            (400, _) => Self::InvalidPath,
            (404, _) => Self::Absent,
            (409, "storage_partition_protected") => Self::Protected,
            (409, "storage_external_clean_ext4_required") => Self::Unclean,
            (409, "storage_partition_changed") => Self::Changed,
            (422, _) => Self::InvalidGeometry,
            _ => Self::Unavailable,
        }
    }

    fn from_file(error: storage_files::FilesError) -> Self {
        use storage_files::FilesError;
        match error {
            FilesError::InvalidPath => Self::InvalidPath,
            FilesError::DirectoryNotFound => Self::Absent,
            FilesError::FileTooLarge => Self::TooLarge,
            _ => Self::Unavailable,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    fd: u32,
    device: u64,
    inode: u64,
    bytes: u64,
    etag: String,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "camelCase", deny_unknown_fields)]
enum Handshake {
    Opened(Metadata),
    Refused { reason: Refusal },
}

struct Running {
    child: Child,
    reaped: bool,
}

impl Running {
    fn finish(&mut self) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = self.child.try_wait()? {
                self.reaped = true;
                return if status.success() {
                    Ok(())
                } else {
                    Err(io::Error::other("external file helper failed"))
                };
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

pub(crate) fn open_file(
    partition: &str,
    token: &str,
) -> Result<storage_files::UserFile, (u16, &'static str)> {
    let relative = storage_files::decode_relative_path(token)
        .map_err(|error| Refusal::from_file(error).response())?;
    let name = relative.rsplit('/').next().unwrap().to_owned();
    transfer_file(partition, token, name).map_err(Refusal::response)
}

fn transfer_file(
    partition: &str,
    token: &str,
    name: String,
) -> Result<storage_files::UserFile, Refusal> {
    let (mut service, helper) = UnixStream::pair().map_err(|_| Refusal::Unavailable)?;
    service
        .set_read_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|_| Refusal::Unavailable)?;
    service
        .set_write_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|_| Refusal::Unavailable)?;
    helper
        .set_read_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|_| Refusal::Unavailable)?;
    helper
        .set_write_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|_| Refusal::Unavailable)?;
    let input = helper.try_clone().map_err(|_| Refusal::Unavailable)?;
    let child = Command::new("/usr/sbin/elysiumd")
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .args(["--storage-external-file", partition, token])
        .stdin(Stdio::from(OwnedFd::from(input)))
        .stdout(Stdio::from(OwnedFd::from(helper)))
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Refusal::Unavailable)?;
    let mut running = Running {
        child,
        reaped: false,
    };
    let mut length = [0; 4];
    service
        .read_exact(&mut length)
        .map_err(|_| Refusal::Unavailable)?;
    let length = u32::from_le_bytes(length) as usize;
    if length == 0 || length > FRAME_BYTES {
        return Err(Refusal::Unavailable);
    }
    let mut body = vec![0; length];
    service
        .read_exact(&mut body)
        .map_err(|_| Refusal::Unavailable)?;
    let message: Handshake = serde_json::from_slice(&body).map_err(|_| Refusal::Unavailable)?;
    let meta = match message {
        Handshake::Opened(meta) => meta,
        Handshake::Refused { reason } => return Err(reason),
    };
    if meta.fd < 3
        || i32::try_from(meta.fd).is_err()
        || meta.bytes > crate::storage_file_policy::MAX_BYTES
        || !valid_etag(&meta.etag)
    {
        return Err(Refusal::Unavailable);
    }
    // The owned, unreaped helper keeps this exact descriptor open until ACK.
    let descriptor = format!("/proc/{}/fd/{}", running.child.id(), meta.fd);
    let file = File::open(descriptor).map_err(|_| Refusal::Unavailable)?;
    let observed = file.metadata().map_err(|_| Refusal::Unavailable)?;
    if !observed.is_file()
        || observed.nlink() != 1
        || (observed.dev(), observed.ino(), observed.len()) != (meta.device, meta.inode, meta.bytes)
    {
        return Err(Refusal::Changed);
    }
    service.write_all(b"Y").map_err(|_| Refusal::Unavailable)?;
    running.finish().map_err(|_| Refusal::Unavailable)?;
    Ok(storage_files::UserFile {
        file,
        name,
        size_bytes: meta.bytes,
        etag: meta.etag,
    })
}

fn valid_etag(tag: &str) -> bool {
    let raw = tag.as_bytes();
    raw.len() == 66
        && raw[0] == b'"'
        && raw[65] == b'"'
        && raw[1..65]
            .iter()
            .all(|value| value.is_ascii_digit() || (b'a'..=b'f').contains(value))
}

pub fn serve_cli(partition: &str, token: &str) -> io::Result<()> {
    let mut output = io::stdout().lock();
    let opened = open_in_helper(partition, token);
    let (message, held) = match opened {
        Ok((volume, file)) => {
            let meta = file.file.metadata()?;
            let etag = format!(
                "\"{}\"",
                bundle::hex_sha256(format!("{}:{}", volume.binding, file.etag).as_bytes())
            );
            let message = Handshake::Opened(Metadata {
                fd: u32::try_from(file.file.as_raw_fd()).map_err(io::Error::other)?,
                device: meta.dev(),
                inode: meta.ino(),
                bytes: meta.len(),
                etag,
            });
            (message, Some((volume, file)))
        }
        Err(reason) => (Handshake::Refused { reason }, None),
    };
    let raw = serde_json::to_vec(&message)?;
    if raw.len() > FRAME_BYTES {
        return Err(io::Error::other("external file response exceeds its bound"));
    }
    output.write_all(&(raw.len() as u32).to_le_bytes())?;
    output.write_all(&raw)?;
    output.flush()?;
    if held.is_some() {
        let mut acknowledgement = [0];
        io::stdin().read_exact(&mut acknowledgement)?;
        if acknowledgement != *b"Y" {
            return Err(io::Error::other(
                "external file handoff was not acknowledged",
            ));
        }
    }
    drop(held);
    Ok(())
}

fn open_in_helper(
    partition: &str,
    token: &str,
) -> Result<(OpenedVolume, storage_files::UserFile), Refusal> {
    let relative = storage_files::decode_relative_path(token).map_err(Refusal::from_file)?;
    let volume = open_volume(partition).map_err(Refusal::from_volume)?;
    let file = storage_files::open_regular_file(
        &volume.root,
        &relative,
        crate::storage_file_policy::MAX_BYTES,
    )
    .map_err(Refusal::from_file)?;
    Ok((volume, file))
}
