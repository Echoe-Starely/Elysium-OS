use sha2::{Digest, Sha256};
use std::fmt;
#[cfg(unix)]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const FILE_PREFIX: &str = "network-config-";
const FILE_SUFFIX: &str = ".snapshot";

#[derive(Debug)]
pub enum NetworkConfigSnapshotStoreError {
    Io(io::Error),
    InvalidSha256,
    HashMismatch { expected: String, actual: String },
    ConflictingSnapshot(String),
}

impl fmt::Display for NetworkConfigSnapshotStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(
                formatter,
                "network configuration snapshot I/O failed: {error}"
            ),
            Self::InvalidSha256 => formatter.write_str("snapshot hash must be a lowercase SHA-256"),
            Self::HashMismatch { expected, actual } => write!(
                formatter,
                "network configuration snapshot hash mismatch: expected {expected}, found {actual}"
            ),
            Self::ConflictingSnapshot(hash) => write!(
                formatter,
                "an immutable network configuration snapshot already exists for {hash} with different content"
            ),
        }
    }
}

impl std::error::Error for NetworkConfigSnapshotStoreError {}

impl From<io::Error> for NetworkConfigSnapshotStoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Debug, Clone)]
pub struct NetworkConfigSnapshotStore {
    directory: PathBuf,
}

impl NetworkConfigSnapshotStore {
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
        }
    }

    pub fn preserve_previous(
        &self,
        bytes: &[u8],
        expected_sha256: &str,
    ) -> Result<PathBuf, NetworkConfigSnapshotStoreError> {
        validate_sha256(expected_sha256)?;
        let actual = sha256(bytes);
        if actual != expected_sha256 {
            return Err(NetworkConfigSnapshotStoreError::HashMismatch {
                expected: expected_sha256.to_owned(),
                actual,
            });
        }

        fs::create_dir_all(&self.directory)?;
        let final_path = self.snapshot_path(expected_sha256);
        if final_path.exists() {
            let stored = fs::read(&final_path)?;
            if stored == bytes {
                return Ok(final_path);
            }
            return Err(NetworkConfigSnapshotStoreError::ConflictingSnapshot(
                expected_sha256.to_owned(),
            ));
        }

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let temporary_path = self.directory.join(format!(
            ".network-config-{}-{nonce}.tmp",
            std::process::id()
        ));
        let write_result = write_snapshot(&temporary_path, &final_path, bytes);
        if write_result.is_err() {
            let _ = fs::remove_file(&temporary_path);
        }
        write_result?;
        sync_directory(&self.directory)?;
        Ok(final_path)
    }

    pub fn load_verified(
        &self,
        expected_sha256: &str,
    ) -> Result<Vec<u8>, NetworkConfigSnapshotStoreError> {
        validate_sha256(expected_sha256)?;
        let bytes = fs::read(self.snapshot_path(expected_sha256))?;
        let actual = sha256(&bytes);
        if actual != expected_sha256 {
            return Err(NetworkConfigSnapshotStoreError::HashMismatch {
                expected: expected_sha256.to_owned(),
                actual,
            });
        }
        Ok(bytes)
    }

    fn snapshot_path(&self, sha256: &str) -> PathBuf {
        self.directory
            .join(format!("{FILE_PREFIX}{sha256}{FILE_SUFFIX}"))
    }
}

pub fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn validate_sha256(value: &str) -> Result<(), NetworkConfigSnapshotStoreError> {
    if value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Ok(())
    } else {
        Err(NetworkConfigSnapshotStoreError::InvalidSha256)
    }
}

fn write_snapshot(temporary_path: &Path, final_path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut temporary = options.open(temporary_path)?;
    temporary.write_all(bytes)?;
    temporary.sync_all()?;
    fs::hard_link(temporary_path, final_path)?;
    fs::remove_file(temporary_path)?;
    Ok(())
}

#[cfg(unix)]
fn sync_directory(directory: &Path) -> io::Result<()> {
    File::open(directory)?.sync_all()
}

#[cfg(not(unix))]
fn sync_directory(_directory: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(label: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "elysium-network-config-snapshot-{label}-{}-{nonce}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create test directory");
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn preserves_and_reloads_exact_bytes() {
        let directory = TestDirectory::new("round-trip");
        let store = NetworkConfigSnapshotStore::new(&directory.0);
        let bytes = b"config interface 'lan'\n\toption device 'br-lan'\n";
        let expected = sha256(bytes);

        let path = store
            .preserve_previous(bytes, &expected)
            .expect("preserve snapshot");

        assert_eq!(
            store.load_verified(&expected).expect("load snapshot"),
            bytes
        );
        assert_eq!(
            path.file_name().and_then(|name| name.to_str()),
            Some(format!("{FILE_PREFIX}{expected}{FILE_SUFFIX}").as_str())
        );
    }

    #[test]
    fn rejects_a_hash_that_does_not_match_the_bytes() {
        let directory = TestDirectory::new("mismatch");
        let store = NetworkConfigSnapshotStore::new(&directory.0);

        assert!(matches!(
            store.preserve_previous(b"actual", &sha256(b"different")),
            Err(NetworkConfigSnapshotStoreError::HashMismatch { .. })
        ));
        assert_eq!(
            fs::read_dir(&directory.0).expect("read directory").count(),
            0
        );
    }

    #[test]
    fn repeated_preservation_is_idempotent() {
        let directory = TestDirectory::new("idempotent");
        let store = NetworkConfigSnapshotStore::new(&directory.0);
        let bytes = b"confirmed configuration";
        let expected = sha256(bytes);

        let first = store
            .preserve_previous(bytes, &expected)
            .expect("preserve first");
        let second = store
            .preserve_previous(bytes, &expected)
            .expect("preserve second");

        assert_eq!(first, second);
        assert_eq!(
            fs::read_dir(&directory.0).expect("read directory").count(),
            1
        );
    }

    #[test]
    fn corrupted_snapshot_fails_closed() {
        let directory = TestDirectory::new("corrupt");
        let store = NetworkConfigSnapshotStore::new(&directory.0);
        let bytes = b"confirmed configuration";
        let expected = sha256(bytes);
        let path = store
            .preserve_previous(bytes, &expected)
            .expect("preserve snapshot");
        fs::write(path, b"corrupt").expect("corrupt snapshot");

        assert!(matches!(
            store.load_verified(&expected),
            Err(NetworkConfigSnapshotStoreError::HashMismatch { .. })
        ));
    }

    #[test]
    fn unsafe_hash_text_cannot_become_a_path() {
        let directory = TestDirectory::new("unsafe-hash");
        let store = NetworkConfigSnapshotStore::new(&directory.0);

        assert!(matches!(
            store.load_verified("../network"),
            Err(NetworkConfigSnapshotStoreError::InvalidSha256)
        ));
    }
}
