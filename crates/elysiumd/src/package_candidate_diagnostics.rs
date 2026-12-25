//! Bounded, preallocated candidate diagnostics. Never an execution/recovery receipt.
//! Append-only slots retain prior observations; incomplete slots reject reopening.
use crate::{
    package_command::{CaptureError, Failure, SigsysTermination, TraceRefusal},
    package_workspace_image::raw_file,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    cell::{Cell, RefCell},
    fs::File,
    io,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileExt, MetadataExt},
            process::ExitStatusExt,
        },
    },
    path::Path,
    process::Output,
};
pub const STREAM_BYTES: usize = 128 * 1024;
const SLOT_BYTES: usize = 4096 + 2 * STREAM_BYTES + 4096;
pub(crate) const TOTAL_BYTES: usize = 4 * SLOT_BYTES;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Phase {
    Prepared,
    Running,
    Captured,
    PayloadStopped,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum Outcome {
    Exit {
        code: Option<i32>,
        signal: Option<i32>,
    },
    OutputLimit,
    Timeout,
    InvalidLimits,
    Io {
        errno: Option<i32>,
    },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub phase: Phase,
    pub outcome: Option<Outcome>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub supervision: Option<crate::package_candidate_runtime::SupervisionReport>,
    pub trace_refusal: Option<TraceRefusal>,
    pub sigsys_termination: Option<SigsysTermination>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    schema: u8,
    configuration: String,
    phase: Phase,
    outcome: Option<Outcome>,
    stdout: usize,
    stderr: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    supervision: Option<crate::package_candidate_runtime::SupervisionReport>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "trace_wire")]
    trace: Option<TraceRefusal>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sigsys_wire")]
    sigsys: Option<SigsysTermination>,
}
mod sigsys_wire {
    use super::SigsysTermination;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    pub fn serialize<S: Serializer>(
        value: &Option<SigsysTermination>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(value) => value.words().serialize(serializer),
            None => serializer.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<SigsysTermination>, D::Error> {
        SigsysTermination::from_words(<[u64; 5]>::deserialize(deserializer)?)
            .map(Some)
            .map_err(serde::de::Error::custom)
    }
}
mod trace_wire {
    use super::TraceRefusal;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    pub fn serialize<S: Serializer>(
        value: &Option<TraceRefusal>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(value) => value.words().serialize(serializer),
            None => serializer.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<TraceRefusal>, D::Error> {
        TraceRefusal::from_words(<[u32; 5]>::deserialize(deserializer)?)
            .map(Some)
            .map_err(serde::de::Error::custom)
    }
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid candidate diagnostics")
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn encode(report: &Report, config: &str) -> io::Result<Vec<u8>> {
    if report.stdout.len() > STREAM_BYTES || report.stderr.len() > STREAM_BYTES {
        return Err(invalid());
    }
    if report.trace_refusal.is_some() && report.sigsys_termination.is_some() {
        return Err(invalid());
    }
    if (report.trace_refusal.is_some() || report.sigsys_termination.is_some())
        && (!matches!(&report.phase, Phase::Captured | Phase::PayloadStopped)
            || !matches!(&report.outcome, Some(Outcome::Io { errno: None }))
            || report.supervision.as_ref().is_some_and(|g| {
                g.capture_complete || g.refused || g.last_error.is_some() || g.can_execute
            }))
    {
        return Err(invalid());
    }
    let header = serde_json::to_vec(&Header {
        schema: if report.sigsys_termination.is_some() {
            4
        } else if report.trace_refusal.is_some() {
            3
        } else if report.supervision.is_some() {
            2
        } else {
            1
        },
        configuration: config.into(),
        phase: report.phase.clone(),
        outcome: report.outcome.clone(),
        stdout: report.stdout.len(),
        stderr: report.stderr.len(),
        supervision: report.supervision.clone(),
        trace: report.trace_refusal,
        sigsys: report.sigsys_termination,
    })?;
    if header.len() > 4092 {
        return Err(invalid());
    }
    let mut bytes = vec![0; SLOT_BYTES];
    bytes[..4].copy_from_slice(&(header.len() as u32).to_le_bytes());
    bytes[4..4 + header.len()].copy_from_slice(&header);
    bytes[4096..4096 + report.stdout.len()].copy_from_slice(&report.stdout);
    bytes[4096 + STREAM_BYTES..4096 + STREAM_BYTES + report.stderr.len()]
        .copy_from_slice(&report.stderr);
    let hash = Sha256::digest(&bytes[..SLOT_BYTES - 32]);
    bytes[SLOT_BYTES - 32..].copy_from_slice(&hash);
    Ok(bytes)
}
fn decode(bytes: &[u8], config: &str) -> io::Result<Report> {
    if bytes.len() != SLOT_BYTES
        || Sha256::digest(&bytes[..SLOT_BYTES - 32])[..] != bytes[SLOT_BYTES - 32..]
    {
        return Err(invalid());
    }
    let length = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
    if length == 0 || length > 4092 {
        return Err(invalid());
    }
    let h: Header = serde_json::from_slice(&bytes[4..4 + length])?;
    if h.schema
        != if h.sigsys.is_some() {
            4
        } else if h.trace.is_some() {
            3
        } else if h.supervision.is_some() {
            2
        } else {
            1
        }
        || h.configuration != config
        || h.stdout > STREAM_BYTES
        || h.stderr > STREAM_BYTES
    {
        return Err(invalid());
    }
    let r = Report {
        phase: h.phase,
        outcome: h.outcome,
        stdout: bytes[4096..4096 + h.stdout].to_vec(),
        stderr: bytes[4096 + STREAM_BYTES..4096 + STREAM_BYTES + h.stderr].to_vec(),
        supervision: h.supervision,
        trace_refusal: h.trace,
        sigsys_termination: h.sigsys,
    };
    // Canonical bytes also reject data hidden in padding or unknown fields.
    if encode(&r, config)? != bytes {
        return Err(invalid());
    }
    Ok(r)
}
fn open(dir: &File, write: bool, create: bool) -> io::Result<File> {
    raw_file(unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c"diagnostics.bin".as_ptr(),
            (if write { libc::O_RDWR } else { libc::O_RDONLY })
                | libc::O_NOFOLLOW
                | libc::O_CLOEXEC
                | libc::O_NONBLOCK
                | (if create {
                    libc::O_CREAT | libc::O_EXCL
                } else {
                    0
                }),
            0o600,
        )
    })
}
fn metadata(file: &File) -> io::Result<()> {
    let m = file.metadata()?;
    if !m.is_file()
        || m.nlink() != 1
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o7777 != 0o600
        || m.len() != TOTAL_BYTES as u64
        || m.blocks().saturating_mul(512) < TOTAL_BYTES as u64
    {
        return Err(invalid());
    }
    Ok(())
}
fn read_file(file: &File, config: &str) -> io::Result<(Report, usize)> {
    metadata(file)?;
    let mut bytes = vec![0; TOTAL_BYTES];
    file.read_exact_at(&mut bytes, 0)?;
    let phases = [
        Phase::Prepared,
        Phase::Running,
        Phase::Captured,
        Phase::PayloadStopped,
    ];
    let mut latest: Option<Report> = None;
    let mut empty = false;
    let mut count = 0;
    for (index, slot) in bytes.chunks_exact(SLOT_BYTES).enumerate() {
        if slot.iter().all(|b| *b == 0) {
            empty = true;
            continue;
        }
        if empty {
            return Err(invalid());
        }
        let next = decode(slot, config)?;
        if next.phase != phases[index]
            || (index < 2
                && (next.outcome.is_some()
                    || !next.stdout.is_empty()
                    || !next.stderr.is_empty()
                    || next.supervision.is_some()
                    || next.trace_refusal.is_some()
                    || next.sigsys_termination.is_some()))
            || (index >= 2 && next.outcome.is_none())
        {
            return Err(invalid());
        }
        if index == 3 {
            let old = latest.as_ref().ok_or_else(invalid)?;
            if old.outcome != next.outcome
                || old.stdout != next.stdout
                || old.stderr != next.stderr
                || old.supervision != next.supervision
                || old.trace_refusal != next.trace_refusal
                || old.sigsys_termination != next.sigsys_termination
            {
                return Err(invalid());
            }
        }
        latest = Some(next);
        count += 1;
    }
    Ok((latest.ok_or_else(invalid)?, count))
}
/// Read after the owning bundle has released its locks. Requires the original
/// configuration digest retained by the trusted supervisor, not supplied by a package.
/// A Running/Captured report never proves payload quiescence, even after a reboot.
pub fn read(path: &Path, configuration_sha256: &str) -> io::Result<Report> {
    if !crate::package_transaction::fingerprint(configuration_sha256) {
        return Err(invalid());
    }
    let dir = crate::package_transaction_store::directory(path, false)?;
    let file = open(&dir, false, false)?;
    Ok(read_file(&file, configuration_sha256)?.0)
}
pub(crate) struct Stored {
    file: File,
    configuration: String,
    latest: RefCell<Report>,
    count: Cell<usize>,
    poisoned: Cell<bool>,
}
impl Stored {
    pub(crate) fn create(dir: &File, configuration: &[u8]) -> io::Result<Self> {
        let volume = crate::package_transaction_budget::observe(dir).map_err(io::Error::other)?;
        if volume.available_bytes < TOTAL_BYTES as u64 + crate::package_artifacts::FREE_FLOOR
            || volume.available_inodes < 129
        {
            return Err(io::Error::other(
                "insufficient candidate diagnostics capacity",
            ));
        }
        let file = open(dir, true, true)?;
        let code = unsafe { libc::posix_fallocate(file.as_raw_fd(), 0, TOTAL_BYTES as i64) };
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code));
        }
        let report = Report {
            phase: Phase::Prepared,
            outcome: None,
            stdout: Vec::new(),
            stderr: Vec::new(),
            supervision: None,
            trace_refusal: None,
            sigsys_termination: None,
        };
        let s = Self {
            file,
            configuration: digest(configuration),
            latest: RefCell::new(report.clone()),
            count: Cell::new(0),
            poisoned: Cell::new(false),
        };
        s.append(report)?;
        dir.sync_all()?;
        Ok(s)
    }
    fn append(&self, report: Report) -> io::Result<()> {
        if self.poisoned.replace(true) || self.count.get() >= 4 {
            return Err(invalid());
        }
        let bytes = encode(&report, &self.configuration)?;
        let offset = (self.count.get() * SLOT_BYTES) as u64;
        let mut original = vec![0; SLOT_BYTES];
        self.file.read_exact_at(&mut original, offset)?;
        if original.iter().any(|b| *b != 0) {
            return Err(invalid());
        }
        self.file.write_all_at(&bytes, offset)?;
        self.file.sync_all()?;
        *self.latest.borrow_mut() = report;
        self.count.set(self.count.get() + 1);
        self.poisoned.set(false);
        Ok(())
    }
    pub(crate) fn validate(&self, dir: &File) -> io::Result<()> {
        if self.poisoned.get() {
            return Err(invalid());
        }
        let current = open(dir, false, false)?;
        let a = current.metadata()?;
        let b = self.file.metadata()?;
        if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
            return Err(invalid());
        }
        let (report, count) = read_file(&current, &self.configuration)?;
        if report != *self.latest.borrow() || count != self.count.get() {
            return Err(invalid());
        }
        Ok(())
    }
    pub(crate) fn report(&self, dir: &File) -> io::Result<Report> {
        self.validate(dir)?;
        Ok(self.latest.borrow().clone())
    }
    pub(crate) fn begin(&self) -> io::Result<()> {
        if self.count.get() != 1 {
            return Err(invalid());
        }
        self.append(Report {
            phase: Phase::Running,
            outcome: None,
            stdout: Vec::new(),
            stderr: Vec::new(),
            supervision: None,
            trace_refusal: None,
            sigsys_termination: None,
        })
    }
    pub(crate) fn capture(&self, result: &Result<Output, CaptureError>) -> io::Result<()> {
        self.capture_supervised(result, None)
    }
    pub(crate) fn capture_supervised(
        &self,
        result: &Result<Output, CaptureError>,
        supervision: Option<crate::package_candidate_runtime::SupervisionReport>,
    ) -> io::Result<()> {
        if self.count.get() != 2 {
            return Err(invalid());
        }
        // Downcast trusted error data; never infer a trace cause from text.
        let trace_refusal = match result {
            Err(CaptureError {
                failure: Failure::Io(error),
                ..
            }) => error
                .get_ref()
                .and_then(|error| error.downcast_ref::<TraceRefusal>())
                .copied(),
            _ => None,
        };
        let sigsys_termination = match result {
            Err(CaptureError {
                failure: Failure::Io(error),
                ..
            }) => error
                .get_ref()
                .and_then(|error| error.downcast_ref::<SigsysTermination>())
                .copied(),
            _ => None,
        };
        let (outcome, stdout, stderr) = match result {
            Ok(o) => (
                Outcome::Exit {
                    code: o.status.code(),
                    signal: o.status.signal(),
                },
                o.stdout.clone(),
                o.stderr.clone(),
            ),
            Err(e) => (
                match &e.failure {
                    Failure::InvalidLimits => Outcome::InvalidLimits,
                    Failure::Io(e) => Outcome::Io {
                        errno: e.raw_os_error(),
                    },
                    Failure::Timeout => Outcome::Timeout,
                    Failure::OutputLimit => Outcome::OutputLimit,
                },
                e.stdout.clone(),
                e.stderr.clone(),
            ),
        };
        self.append(Report {
            phase: Phase::Captured,
            outcome: Some(outcome),
            stdout,
            stderr,
            supervision,
            trace_refusal,
            sigsys_termination,
        })
    }
    pub(crate) fn stopped(&self) -> io::Result<()> {
        if self.count.get() != 3 {
            return Err(invalid());
        }
        let mut report = self.latest.borrow().clone();
        report.phase = Phase::PayloadStopped;
        self.append(report)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, symlink},
    };
    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "elysium-diagnostics-{}-{}",
                std::process::id(),
                N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn trace_failure() -> TraceRefusal {
        TraceRefusal::from_words([1, 7, 0xd7f, 4097, 4]).unwrap()
    }
    fn slot_with_header(template: &[u8], header: &[u8]) -> Vec<u8> {
        assert!(header.len() <= 4092);
        let mut bytes = template.to_vec();
        bytes[..4096].fill(0);
        bytes[..4].copy_from_slice(&(header.len() as u32).to_le_bytes());
        bytes[4..4 + header.len()].copy_from_slice(header);
        let hash = Sha256::digest(&bytes[..SLOT_BYTES - 32]);
        bytes[SLOT_BYTES - 32..].copy_from_slice(&hash);
        bytes
    }
    #[test]
    fn typed_trace_cause_reopens_after_stop_with_original_slot_and_stream_limits() {
        let f = Fixture::new();
        let dir = File::open(&f.0).unwrap();
        let s = Stored::create(&dir, b"trace config").unwrap();
        s.begin().unwrap();
        s.capture(&Err(CaptureError {
            failure: Failure::Io(io::Error::other(trace_failure())),
            stdout: vec![1; STREAM_BYTES],
            stderr: vec![2; STREAM_BYTES],
        }))
        .unwrap();
        s.stopped().unwrap();
        drop(s);
        let report = read(&f.0, &digest(b"trace config")).unwrap();
        assert_eq!(report.trace_refusal, Some(trace_failure()));
        assert_eq!(report.phase, Phase::PayloadStopped);
        assert_eq!(report.outcome, Some(Outcome::Io { errno: None }));
        assert_eq!(report.stdout, vec![1; STREAM_BYTES]);
        assert_eq!(report.stderr, vec![2; STREAM_BYTES]);
        let bytes = fs::read(f.0.join("diagnostics.bin")).unwrap();
        assert_eq!(bytes.len(), TOTAL_BYTES);
        for index in 0..4 {
            let slot = &bytes[index * SLOT_BYTES..(index + 1) * SLOT_BYTES];
            let count = u32::from_le_bytes(slot[..4].try_into().unwrap()) as usize;
            let header: serde_json::Value = serde_json::from_slice(&slot[4..4 + count]).unwrap();
            assert_eq!(header["schema"], if index < 2 { 1 } else { 3 });
            if index >= 2 {
                assert_eq!(header["trace"], serde_json::json!([1, 7, 3455, 4097, 4]));
            } else {
                assert!(header.get("trace").is_none());
            }
        }
    }
    #[test]
    fn error_message_cannot_forge_a_typed_trace_cause() {
        let f = Fixture::new();
        let dir = File::open(&f.0).unwrap();
        let s = Stored::create(&dir, b"config").unwrap();
        s.begin().unwrap();
        s.capture(&Err(CaptureError {
            failure: Failure::Io(io::Error::other(trace_failure().to_string())),
            stdout: vec![],
            stderr: vec![],
        }))
        .unwrap();
        s.stopped().unwrap();
        let report = read(&f.0, &digest(b"config")).unwrap();
        assert_eq!(report.outcome, Some(Outcome::Io { errno: None }));
        assert_eq!(report.trace_refusal, None);
        let bytes = encode(&report, &digest(b"config")).unwrap();
        let count = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
        let header = std::str::from_utf8(&bytes[4..4 + count]).unwrap();
        assert!(header.starts_with("{\"schema\":1,"));
        assert!(!header.contains("\"trace\""));
    }
    #[test]
    fn stop_slot_cannot_replace_the_captured_trace_cause_even_with_valid_checksum() {
        let f = Fixture::new();
        let dir = File::open(&f.0).unwrap();
        let s = Stored::create(&dir, b"config").unwrap();
        s.begin().unwrap();
        s.capture(&Err(CaptureError {
            failure: Failure::Io(io::Error::other(trace_failure())),
            stdout: vec![],
            stderr: vec![],
        }))
        .unwrap();
        s.stopped().unwrap();
        let raw = fs::read(f.0.join("diagnostics.bin")).unwrap();
        let last = &raw[3 * SLOT_BYTES..4 * SLOT_BYTES];
        let count = u32::from_le_bytes(last[..4].try_into().unwrap()) as usize;
        let header = std::str::from_utf8(&last[4..4 + count]).unwrap();
        let changed = header.replace("[1,7,3455,4097,4]", "[1,8,3455,4097,4]");
        assert_ne!(changed, header);
        let changed = slot_with_header(last, changed.as_bytes());
        // The new cause is individually valid and checksummed; only the
        // captured-to-stopped continuity check can reject this substitution.
        assert!(decode(&changed, &digest(b"config")).is_ok());
        s.file
            .write_all_at(&changed, 3 * SLOT_BYTES as u64)
            .unwrap();
        s.file.sync_all().unwrap();
        drop(s);
        assert!(read(&f.0, &digest(b"config")).is_err());
    }
    #[test]
    fn trace_schema_refuses_malformed_words_and_inconsistent_phase_or_outcome() {
        let config = "a".repeat(64);
        let report = Report {
            phase: Phase::Captured,
            outcome: Some(Outcome::Io { errno: None }),
            stdout: vec![],
            stderr: vec![],
            supervision: None,
            trace_refusal: Some(trace_failure()),
            sigsys_termination: None,
        };
        let bytes = encode(&report, &config).unwrap();
        let count = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
        let header = std::str::from_utf8(&bytes[4..4 + count]).unwrap();
        for replacement in [
            "[0,7,3455,4097,4]",
            "[11,7,3455,4097,4]",
            "[1,0,3455,4097,4]",
            "[1,7,3455,4096,4]",
            "[1,7,3455,4097,65]",
            "[1,7,3455,4097]",
            "[1,7,3455,4097,4,0]",
            "[1,4294967296,3455,4097,4]",
            "[-1,7,3455,4097,4]",
            "null",
        ] {
            let changed = header.replace("[1,7,3455,4097,4]", replacement);
            assert_ne!(changed, header);
            assert!(
                decode(&slot_with_header(&bytes, changed.as_bytes()), &config).is_err(),
                "{replacement}"
            );
        }
        for (old, new) in [
            ("\"schema\":3", "\"schema\":2"),
            ("\"phase\":\"captured\"", "\"phase\":\"running\""),
            ("\"errno\":null", "\"errno\":5"),
        ] {
            let changed = header.replace(old, new);
            assert_ne!(changed, header);
            assert!(decode(&slot_with_header(&bytes, changed.as_bytes()), &config).is_err());
        }
        let mut wrong = report.clone();
        wrong.phase = Phase::Prepared;
        assert!(encode(&wrong, &config).is_err());
        wrong = report.clone();
        wrong.outcome = Some(Outcome::Exit {
            code: Some(0),
            signal: None,
        });
        assert!(encode(&wrong, &config).is_err());
        wrong = report;
        wrong.outcome = Some(Outcome::Timeout);
        assert!(encode(&wrong, &config).is_err());
    }
    #[test]
    fn legacy_no_trace_wire_is_unchanged_and_rejects_schema_three_without_cause() {
        let config = "a".repeat(64);
        // This is the pre-trace schema1 header, not generated by Header/encode.
        let literal = format!(
            "{{\"schema\":1,\"configuration\":\"{config}\",\"phase\":\"captured\",\"outcome\":{{\"kind\":\"io\",\"errno\":null}},\"stdout\":0,\"stderr\":0}}"
        );
        let bytes = slot_with_header(&vec![0; SLOT_BYTES], literal.as_bytes());
        let report = decode(&bytes, &config).unwrap();
        assert_eq!(report.trace_refusal, None);
        assert_eq!(encode(&report, &config).unwrap(), bytes);
        let unsupported = literal.replace("\"schema\":1", "\"schema\":3");
        assert!(decode(&slot_with_header(&bytes, unsupported.as_bytes()), &config).is_err());
    }
    fn reopen_legacy_fixture(fixture: &serde_json::Value) -> Report {
        assert_eq!(fixture["totalBytes"].as_u64().unwrap(), TOTAL_BYTES as u64);
        let entries = fixture["slots"].as_array().unwrap();
        assert_eq!(entries.len(), 4);
        let mut raw = vec![0; TOTAL_BYTES];
        let configuration = fixture["configurationSha256"].as_str().unwrap();
        for (index, entry) in entries.iter().enumerate() {
            let header = entry["headerUtf8"].as_str().unwrap().as_bytes();
            let stdout = entry["stdoutUtf8"].as_str().unwrap().as_bytes();
            let stderr = entry["stderrUtf8"].as_str().unwrap().as_bytes();
            assert!(
                header.len() <= 4092
                    && stdout.len() <= STREAM_BYTES
                    && stderr.len() <= STREAM_BYTES
            );
            let slot = &mut raw[index * SLOT_BYTES..(index + 1) * SLOT_BYTES];
            slot[..4].copy_from_slice(&(header.len() as u32).to_le_bytes());
            slot[4..4 + header.len()].copy_from_slice(header);
            slot[4096..4096 + stdout.len()].copy_from_slice(stdout);
            slot[4096 + STREAM_BYTES..4096 + STREAM_BYTES + stderr.len()].copy_from_slice(stderr);
            let checksum = Sha256::digest(&slot[..SLOT_BYTES - 32]);
            assert_eq!(
                format!("{checksum:x}"),
                entry["checksumSha256"].as_str().unwrap()
            );
            slot[SLOT_BYTES - 32..].copy_from_slice(&checksum);
            let parsed: serde_json::Value = serde_json::from_slice(header).unwrap();
            assert_eq!(parsed["schema"], fixture["schemas"][index]);
            assert_eq!(
                decode(slot, configuration).unwrap().sigsys_termination,
                None
            );
        }
        assert_eq!(digest(&raw), fixture["diagnosticsSha256"].as_str().unwrap());
        let f = Fixture::new();
        let dir = File::open(&f.0).unwrap();
        let s = Stored::create(&dir, b"new fixture allocation").unwrap();
        s.file.write_all_at(&raw, 0).unwrap();
        s.file.sync_all().unwrap();
        drop(s);
        let report = read(&f.0, configuration).unwrap();
        assert_eq!(report.phase, Phase::PayloadStopped);
        assert_eq!(report.outcome, Some(Outcome::Io { errno: None }));
        assert_eq!(report.stdout.len(), 4426);
        assert_eq!(report.stderr.len(), 89);
        assert_eq!(report.sigsys_termination, None);
        report
    }
    #[test]
    fn actual_schema_one_and_two_fixture_reopens_without_inventing_trace_data() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/package-diagnostics-schema12.json"
        ))
        .unwrap();
        assert_eq!(fixture["scope"], "legacyDiagnosticsBytesOnly");
        assert_eq!(
            fixture["sourceCheckpoint"],
            "dcee47f85b5c2f357a75264d31358f2e08d7551e"
        );
        assert_eq!(reopen_legacy_fixture(&fixture).trace_refusal, None);
    }

    fn sigsys_failure() -> SigsysTermination {
        SigsysTermination::from_words([7, 159, 130, 47, 4]).unwrap()
    }
    #[test]
    fn typed_sigsys_reopens_original_terminal_data_without_changing_slot_or_stream_limits() {
        let f = Fixture::new();
        let dir = File::open(&f.0).unwrap();
        let store = Stored::create(&dir, b"sigsys config").unwrap();
        store.begin().unwrap();
        store
            .capture(&Err(CaptureError {
                failure: Failure::Io(io::Error::other(sigsys_failure())),
                stdout: vec![1; STREAM_BYTES],
                stderr: vec![2; STREAM_BYTES],
            }))
            .unwrap();
        store.stopped().unwrap();
        drop(store);
        let report = read(&f.0, &digest(b"sigsys config")).unwrap();
        assert_eq!(report.sigsys_termination, Some(sigsys_failure()));
        assert_eq!(report.trace_refusal, None);
        assert_eq!(report.outcome, Some(Outcome::Io { errno: None }));
        assert_eq!(report.phase, Phase::PayloadStopped);
        assert_eq!(report.stdout, vec![1; STREAM_BYTES]);
        assert_eq!(report.stderr, vec![2; STREAM_BYTES]);
        let raw = fs::read(f.0.join("diagnostics.bin")).unwrap();
        assert_eq!(raw.len(), TOTAL_BYTES);
        for (index, slot) in raw.chunks_exact(SLOT_BYTES).enumerate() {
            let count = u32::from_le_bytes(slot[..4].try_into().unwrap()) as usize;
            let header: serde_json::Value = serde_json::from_slice(&slot[4..4 + count]).unwrap();
            assert_eq!(header["schema"], if index < 2 { 1 } else { 4 });
            assert!(header.get("trace").is_none());
            if index < 2 {
                assert!(header.get("sigsys").is_none());
            } else {
                assert_eq!(header["sigsys"], serde_json::json!([7, 159, 130, 47, 4]));
            }
        }
    }
    #[test]
    fn sigsys_error_text_cannot_forge_a_typed_termination() {
        let f = Fixture::new();
        let dir = File::open(&f.0).unwrap();
        let store = Stored::create(&dir, b"config").unwrap();
        store.begin().unwrap();
        store
            .capture(&Err(CaptureError {
                failure: Failure::Io(io::Error::other(sigsys_failure().to_string())),
                stdout: vec![],
                stderr: vec![],
            }))
            .unwrap();
        store.stopped().unwrap();
        let report = read(&f.0, &digest(b"config")).unwrap();
        assert_eq!(report.outcome, Some(Outcome::Io { errno: None }));
        assert_eq!(report.sigsys_termination, None);
        assert_eq!(report.trace_refusal, None);
        let bytes = encode(&report, &digest(b"config")).unwrap();
        let count = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
        let header = std::str::from_utf8(&bytes[4..4 + count]).unwrap();
        assert!(header.starts_with("{\"schema\":1,"));
        assert!(!header.contains("\"sigsys\""));
    }
    #[test]
    fn sigsys_schema_refuses_malformed_signal_metadata_and_mixed_failure_causes() {
        let config = "a".repeat(64);
        let mut report = Report {
            phase: Phase::Captured,
            outcome: Some(Outcome::Io { errno: None }),
            stdout: vec![],
            stderr: vec![],
            supervision: None,
            trace_refusal: None,
            sigsys_termination: Some(sigsys_failure()),
        };
        let raw = encode(&report, &config).unwrap();
        let count = u32::from_le_bytes(raw[..4].try_into().unwrap()) as usize;
        let header = std::str::from_utf8(&raw[4..4 + count]).unwrap();
        for replacement in [
            "[0,159,130,47,4]",
            "[4294967296,159,130,47,4]",
            "[7,9,130,47,4]",
            "[7,394623,130,47,4]",
            "[7,159,130,4097,4]",
            "[7,159,130,47,65]",
            "[7,159,-1,47,4]",
            "[7,159,18446744073709551616,47,4]",
            "[7,159,130,47]",
            "[7,159,130,47,4,0]",
            "null",
        ] {
            let changed = header.replace("[7,159,130,47,4]", replacement);
            assert_ne!(changed, header);
            assert!(
                decode(&slot_with_header(&raw, changed.as_bytes()), &config).is_err(),
                "{replacement}"
            );
        }
        for (old, new) in [
            ("\"schema\":4", "\"schema\":3"),
            ("\"phase\":\"captured\"", "\"phase\":\"prepared\""),
            ("\"errno\":null", "\"errno\":5"),
        ] {
            let changed = header.replace(old, new);
            assert_ne!(changed, header);
            assert!(decode(&slot_with_header(&raw, changed.as_bytes()), &config).is_err());
        }
        report.trace_refusal = Some(trace_failure());
        assert!(encode(&report, &config).is_err());
        report.trace_refusal = None;
        report.outcome = Some(Outcome::Timeout);
        assert!(encode(&report, &config).is_err());
        report.outcome = Some(Outcome::Exit {
            code: Some(0),
            signal: None,
        });
        assert!(encode(&report, &config).is_err());
    }
    #[test]
    fn stopped_record_refuses_checksum_valid_sigsys_substitution() {
        let f = Fixture::new();
        let dir = File::open(&f.0).unwrap();
        let store = Stored::create(&dir, b"config").unwrap();
        store.begin().unwrap();
        store
            .capture(&Err(CaptureError {
                failure: Failure::Io(io::Error::other(sigsys_failure())),
                stdout: vec![],
                stderr: vec![],
            }))
            .unwrap();
        store.stopped().unwrap();
        let raw = fs::read(f.0.join("diagnostics.bin")).unwrap();
        let last = &raw[3 * SLOT_BYTES..];
        let count = u32::from_le_bytes(last[..4].try_into().unwrap()) as usize;
        let header = std::str::from_utf8(&last[4..4 + count]).unwrap();
        let changed = header.replace("[7,159,130,47,4]", "[7,159,131,47,4]");
        assert_ne!(changed, header);
        let changed = slot_with_header(last, changed.as_bytes());
        assert!(decode(&changed, &digest(b"config")).is_ok());
        store
            .file
            .write_all_at(&changed, 3 * SLOT_BYTES as u64)
            .unwrap();
        store.file.sync_all().unwrap();
        drop(store);
        assert!(read(&f.0, &digest(b"config")).is_err());
    }
    #[test]
    fn actual_schema_three_fixture_reopens_trace_without_inventing_sigsys_data() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/package-diagnostics-schema3.json"
        ))
        .unwrap();
        assert_eq!(fixture["scope"], "legacyTraceDiagnosticsBytesOnly");
        assert_eq!(
            fixture["sourceCheckpoint"],
            "8118cb8bbb06776b1032d3bec5a32969c29aa52e"
        );
        assert_eq!(fixture["schemas"], serde_json::json!([1, 1, 3, 3]));
        assert_eq!(
            fixture["diagnosticsSha256"],
            "72f44b45075ee93eb265995adf0b621e7f585d97b817780e542de972c9717a62"
        );
        let report = reopen_legacy_fixture(&fixture);
        let value = report.trace_refusal.unwrap();
        assert_eq!(value.words(), [1, 4064, 3455, 4097, 35]);
        assert_eq!(report.sigsys_termination, None);
    }
    #[test]
    fn sigsys_supervision_bounds_and_poisoning_keep_original_running_evidence() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/package-diagnostics-schema3.json"
        ))
        .unwrap();
        let header: serde_json::Value =
            serde_json::from_str(fixture["slots"][3]["headerUtf8"].as_str().unwrap()).unwrap();
        let supervision: crate::package_candidate_runtime::SupervisionReport =
            serde_json::from_value(header["supervision"].clone()).unwrap();
        let terminal =
            SigsysTermination::from_words([i32::MAX as u64, 159, u64::MAX, 4096, 64]).unwrap();
        for case in 0..8 {
            let f = Fixture::new();
            let dir = File::open(&f.0).unwrap();
            let store = Stored::create(&dir, b"config").unwrap();
            store.begin().unwrap();
            let mut g = supervision.clone();
            let mut stdout = vec![1; STREAM_BYTES];
            let mut stderr = vec![2; STREAM_BYTES];
            match case {
                1 => g.capture_complete = true,
                2 => g.refused = true,
                3 => g.last_error = Some("policy failure".into()),
                4 => g.can_execute = true,
                5 => g.records[0].package = "x".repeat(5000),
                6 => stdout.push(1),
                7 => stderr.push(2),
                _ => (),
            }
            let result = store.capture_supervised(
                &Err(CaptureError {
                    failure: Failure::Io(io::Error::other(terminal)),
                    stdout,
                    stderr,
                }),
                Some(g),
            );
            if case == 0 {
                result.unwrap();
                store.stopped().unwrap();
                let report = read(&f.0, &digest(b"config")).unwrap();
                assert_eq!(report.sigsys_termination, Some(terminal));
                assert_eq!(report.stdout.len(), STREAM_BYTES);
                assert_eq!(report.stderr.len(), STREAM_BYTES);
            } else {
                assert!(result.is_err(), "{case}");
                assert!(store.stopped().is_err());
                assert!(store.validate(&dir).is_err());
                let report = read(&f.0, &digest(b"config")).unwrap();
                assert_eq!(report.phase, Phase::Running);
                assert_eq!(report.sigsys_termination, None);
            }
        }
    }

    #[test]
    fn retains_bounded_failure_and_reopens_each_incomplete_phase() {
        let f = Fixture::new();
        let dir = File::open(&f.0).unwrap();
        let s = Stored::create(&dir, b"configuration").unwrap();
        assert_eq!(
            read(&f.0, &digest(b"configuration")).unwrap().phase,
            Phase::Prepared
        );
        s.begin().unwrap();
        assert_eq!(
            read(&f.0, &digest(b"configuration")).unwrap().phase,
            Phase::Running
        );
        let result = Err(CaptureError {
            failure: Failure::OutputLimit,
            stdout: vec![0xff; STREAM_BYTES],
            stderr: b"failed".to_vec(),
        });
        s.capture(&result).unwrap();
        assert_eq!(
            read(&f.0, &digest(b"configuration")).unwrap().phase,
            Phase::Captured
        );
        s.stopped().unwrap();
        let report = read(&f.0, &digest(b"configuration")).unwrap();
        assert_eq!(report.outcome, Some(Outcome::OutputLimit));
        assert_eq!(report.stdout, vec![0xff; STREAM_BYTES]);
        assert_eq!(report.phase, Phase::PayloadStopped);
        assert!(s.begin().is_err());
        assert!(Stored::create(&dir, b"configuration").is_err());
        assert!(read(&f.0, &digest(b"wrong")).is_err());
    }
    #[test]
    fn rejects_torn_tail_replacement_links_and_sparse_diagnostics() {
        for case in 0..5 {
            let f = Fixture::new();
            let dir = File::open(&f.0).unwrap();
            let s = Stored::create(&dir, b"configuration").unwrap();
            let p = f.0.join("diagnostics.bin");
            match case {
                0 => s.file.write_all_at(b"torn", SLOT_BYTES as u64).unwrap(),
                1 => {
                    fs::rename(&p, f.0.join("old")).unwrap();
                    fs::copy(f.0.join("old"), &p).unwrap();
                }
                2 => fs::hard_link(&p, f.0.join("alias")).unwrap(),
                3 => {
                    fs::rename(&p, f.0.join("old")).unwrap();
                    symlink(f.0.join("old"), &p).unwrap();
                }
                _ => {
                    s.file.set_len(0).unwrap();
                    s.file.set_len(TOTAL_BYTES as u64).unwrap();
                }
            }
            assert!(s.validate(&dir).is_err(), "case {case}");
            if case != 1 {
                assert!(read(&f.0, &digest(b"configuration")).is_err());
            }
        }
    }
    #[test]
    fn bounded_supervision_survives_stop_and_oversized_headers_never_replace_running() {
        use crate::package_candidate_runtime::{ScriptRecord, SupervisionReport};
        let record = ScriptRecord {
            pid: 21,
            apk_pid: 20,
            descriptor: 3,
            package: "p".repeat(64),
            version: "v".repeat(128),
            hook: "post-upgrade".into(),
            origin: "authenticatedTarget".into(),
            bytes: 247,
            sha256: "a".repeat(64),
            seals: 63,
            device: 1,
            inode: 42,
            parent_device: 1,
            parent_inode: 42,
            interpreter_sha256: "b".repeat(64),
        };
        let report = SupervisionReport {
            scope: "originalWorkerExecSupervision".into(),
            plan_sha256: "c".repeat(64),
            policy_sha256: "d".repeat(64),
            exec_checks: 20,
            image_hash_cache_hits: 0,
            runner_pid: Some(19),
            apk_starts: 4,
            script_checks: 5,
            commit_checks: 0,
            helper_checks: 0,
            helper_policy_sha256: String::new(),
            helper_applets: vec![],
            init_checks: 0,
            init_policy_sha256: "b".repeat(64),
            init_records: vec![],
            init_records_truncated: false,
            records: vec![record; 3],
            records_truncated: true,
            refused: false,
            capture_complete: true,
            can_execute: false,
            last_pid: 21,
            last_check: "script".into(),
            last_error: None,
        };
        let mut older = serde_json::to_value(&report).unwrap();
        for key in ["helperChecks", "helperPolicySha256", "helperApplets"] {
            older.as_object_mut().unwrap().remove(key);
        }
        let older: SupervisionReport = serde_json::from_value(older).unwrap();
        assert_eq!(older.helper_checks, 0);
        assert!(older.helper_policy_sha256.is_empty() && older.helper_applets.is_empty());
        for oversized in [false, true] {
            let f = Fixture::new();
            let dir = File::open(&f.0).unwrap();
            let s = Stored::create(&dir, b"config").unwrap();
            s.begin().unwrap();
            let mut actual = report.clone();
            if oversized {
                actual.records[0].package = "x".repeat(5000)
            }
            let result = s.capture_supervised(
                &Err(CaptureError {
                    failure: Failure::OutputLimit,
                    stdout: vec![1; STREAM_BYTES],
                    stderr: vec![2; STREAM_BYTES],
                }),
                Some(actual),
            );
            if oversized {
                assert!(result.is_err());
                assert!(s.stopped().is_err());
                assert_eq!(
                    read(&f.0, &digest(b"config")).unwrap().phase,
                    Phase::Running
                )
            } else {
                result.unwrap();
                s.stopped().unwrap();
                let kept = read(&f.0, &digest(b"config")).unwrap();
                assert_eq!(kept.supervision, Some(report.clone()));
                assert_eq!(kept.stdout.len(), STREAM_BYTES);
                assert_eq!(kept.stderr.len(), STREAM_BYTES)
            }
        }
        let configuration = digest(b"legacy config");
        let supervision = serde_json::to_string(&report).unwrap();
        // Keep the actual pre-trace schema2 field order, including supervision.
        let literal = format!(
            "{{\"schema\":2,\"configuration\":\"{configuration}\",\"phase\":\"captured\",\"outcome\":{{\"kind\":\"io\",\"errno\":null}},\"stdout\":0,\"stderr\":0,\"supervision\":{supervision}}}"
        );
        let old = slot_with_header(&vec![0; SLOT_BYTES], literal.as_bytes());
        let legacy = decode(&old, &configuration).unwrap();
        assert_eq!(legacy.trace_refusal, None);
        assert_eq!(legacy.supervision, Some(report.clone()));
        assert_eq!(encode(&legacy, &configuration).unwrap(), old);

        let mut bounded = report;
        bounded.capture_complete = false;
        let mut typed = Report {
            phase: Phase::Captured,
            outcome: Some(Outcome::Io { errno: None }),
            stdout: vec![1; STREAM_BYTES],
            stderr: vec![2; STREAM_BYTES],
            supervision: Some(bounded.clone()),
            trace_refusal: Some(trace_failure()),
            sigsys_termination: None,
        };
        let bytes = encode(&typed, &configuration).unwrap();
        assert_eq!(decode(&bytes, &configuration).unwrap(), typed);
        assert_eq!(bytes.len(), SLOT_BYTES);
        for case in 0..5 {
            let mut bad = bounded.clone();
            match case {
                0 => bad.capture_complete = true,
                1 => bad.refused = true,
                2 => bad.last_error = Some("other policy failure".into()),
                3 => bad.can_execute = true,
                _ => bad.records[0].package = "x".repeat(5000),
            }
            typed.supervision = Some(bad);
            assert!(encode(&typed, &configuration).is_err(), "case {case}");
        }
    }
    #[test]
    fn oversized_capture_poisons_writer_without_overwriting_running_record() {
        let f = Fixture::new();
        let dir = File::open(&f.0).unwrap();
        let s = Stored::create(&dir, b"configuration").unwrap();
        s.begin().unwrap();
        assert!(
            s.capture(&Err(CaptureError {
                failure: Failure::OutputLimit,
                stdout: vec![1; STREAM_BYTES + 1],
                stderr: vec![]
            }))
            .is_err()
        );
        assert!(s.validate(&dir).is_err());
        assert!(s.stopped().is_err());
        assert_eq!(
            read(&f.0, &digest(b"configuration")).unwrap().phase,
            Phase::Running
        );
    }
}
