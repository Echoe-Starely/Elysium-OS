//! Immutable acknowledgement after the original terminal decision and file cleanup.
use super::*;
use crate::package_candidate_state::with_state_file;
use sha2::{Digest, Sha256};

pub(super) const COMPLETE_NAME: &str = "file-publication-complete.json";
pub(super) const METADATA_BYTES: u64 = 4096;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Completion {
    schema: u8,
    terminal_sha256: String,
    manifest_sha256: String,
    state: State,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompletionEnvelope {
    completion: Completion,
    sha256: String,
}

impl Completion {
    fn new(record: &Record, manifest: &str) -> io::Result<Self> {
        if !matches!(record.state, State::Succeeded | State::RolledBack)
            || !crate::package_transaction::fingerprint(manifest)
        {
            return Err(invalid(
                "file completion requires an original terminal decision",
            ));
        }
        Ok(Self {
            schema: 1,
            terminal_sha256: record.digest(),
            manifest_sha256: manifest.into(),
            state: record.state,
        })
    }

    fn digest(&self) -> io::Result<String> {
        Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(self)?)))
    }

    pub(super) fn read(root: &File, record: &Record, manifest: &str) -> io::Result<Self> {
        with_state_file(
            root,
            COMPLETE_NAME,
            METADATA_BYTES as usize,
            |file, size| {
                let meta = file.metadata()?;
                if meta.gid() != 0 || meta.mode() & 0o7777 != 0o600 || size == 0 {
                    return Err(invalid("unsafe file completion marker"));
                }
                let mut bytes = Vec::with_capacity(size as usize);
                file.take(size + 1).read_to_end(&mut bytes)?;
                if bytes.len() as u64 != size {
                    return Err(invalid("file completion changed during read"));
                }
                let envelope: CompletionEnvelope = serde_json::from_slice(&bytes)?;
                let expected = Self::new(record, manifest)?;
                if envelope.completion != expected || envelope.sha256 != expected.digest()? {
                    return Err(invalid(
                        "file completion differs from original terminal decision",
                    ));
                }
                Ok(expected)
            },
        )
    }

    fn encode(&self) -> io::Result<Vec<u8>> {
        Ok(serde_json::to_vec(&CompletionEnvelope {
            completion: self.clone(),
            sha256: self.digest()?,
        })?)
    }
}

impl Store {
    pub(crate) fn file_completion_done(&mut self) -> io::Result<bool> {
        self.verified_latest()?;
        if self.file_completion.is_some() {
            self.directory.sync_all()?;
            return Ok(true);
        }
        Ok(false)
    }
    pub(crate) fn file_completion_pending(&mut self) -> io::Result<bool> {
        let record = self.verified_latest()?;
        let pending = self.file_link.is_some()
            && matches!(record.state, State::Succeeded | State::RolledBack)
            && self.file_completion.is_none();
        if self.file_completion.is_some() {
            self.directory.sync_all()?;
        }
        Ok(pending)
    }

    pub(super) fn publish_file_completion(
        &mut self,
        record: &Record,
        manifest: &str,
    ) -> io::Result<()> {
        let expected = Completion::new(record, manifest)?;
        if self.verified_latest()? != *record {
            return Err(invalid("terminal decision changed before file completion"));
        }
        if self.file_link.as_ref().map(Link::manifest_sha256) != Some(manifest) {
            return Err(invalid(
                "file completion manifest differs from original link",
            ));
        }
        if let Some(current) = &self.file_completion {
            if current != &expected {
                return Err(invalid("file completion is immutable"));
            }
            return self.directory.sync_all();
        }
        let result = (|| {
            let bytes = expected.encode()?;
            if bytes.len() as u64 > METADATA_BYTES {
                return Err(invalid("file completion exceeds limit"));
            }
            // The unnamed inode cannot leave an unfinished journal entry on a crash.
            let fd = unsafe {
                libc::openat(
                    self.directory.as_raw_fd(),
                    c".".as_ptr(),
                    libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
                    0o600,
                )
            };
            let mut file = file_from_fd(fd)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            if unsafe {
                libc::linkat(
                    file.as_raw_fd(),
                    c"".as_ptr(),
                    self.directory.as_raw_fd(),
                    c"file-publication-complete.json".as_ptr(),
                    libc::AT_EMPTY_PATH,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            self.directory.sync_all()?;
            self.file_completion = Some(expected);
            self.verified_latest()?;
            Ok(())
        })();
        result.inspect_err(|_| self.poisoned = true)
    }
}
