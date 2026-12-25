//! Shared file-transfer policy for streaming handlers and capability discovery.
use std::time::Duration;
pub(crate) const MAX_BYTES: u64 = 1024 * 1024 * 1024;
pub(crate) const MAX_ACTIVE: usize = 2;
pub(crate) const BUFFER_BYTES: usize = 64 * 1024;
pub(crate) const TOTAL_TIMEOUT: Duration = Duration::from_secs(600);
pub(crate) const UPLOAD_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const DOWNLOAD_IDLE_TIMEOUT: Duration = Duration::from_secs(2);
pub(crate) fn snapshot() -> serde_json::Value {
    serde_json::json!({"schemaVersion":1,"maxUploadBytes":MAX_BYTES,"maxDownloadBytes":MAX_BYTES,
        "maxConcurrentUploads":MAX_ACTIVE,"maxConcurrentDownloads":MAX_ACTIVE,
        "transferTimeoutSeconds":TOTAL_TIMEOUT.as_secs(),"uploadIdleTimeoutSeconds":UPLOAD_IDLE_TIMEOUT.as_secs(),
        "downloadIdleTimeoutSeconds":DOWNLOAD_IDLE_TIMEOUT.as_secs(),"streamBufferBytes":BUFFER_BYTES})
}
