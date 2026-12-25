//! One fixed scratch buffer for input sealing and verification. Sealed pages and
//! source page cache still coexist; this is not whole-transaction RAM admission.
use super::{MAX_BYTES, SEALS, invalid};
use crate::package_workspace_image::raw_file;
use sha2::{Digest, Sha256};
use std::{
    fs::{File, Metadata},
    io::{self, Write},
    os::{fd::AsRawFd, unix::fs::FileExt},
};

const SCRATCH_BYTES: usize = crate::package_workload::memory::preparation::STREAM_READER_BYTES;

pub(super) fn create() -> io::Result<File> {
    raw_file(unsafe {
        libc::memfd_create(
            c"elysium-candidate-input".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    })
}
pub(super) fn finish(file: File) -> io::Result<File> {
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, SEALS) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}
fn source(file: &File, bytes: u64) -> io::Result<Metadata> {
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() != bytes || bytes > MAX_BYTES {
        return Err(invalid("input size or type differs"));
    }
    Ok(meta)
}
fn unchanged(before: &Metadata, after: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.len() == after.len()
        && before.mode() == after.mode()
        && before.uid() == after.uid()
        && before.gid() == after.gid()
        && before.nlink() == after.nlink()
        && before.mtime() == after.mtime()
        && before.mtime_nsec() == after.mtime_nsec()
        && before.ctime() == after.ctime()
        && before.ctime_nsec() == after.ctime_nsec()
}
fn transfer(
    file: &File,
    bytes: u64,
    mut write: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<String> {
    let before = source(file, bytes)?;
    let mut buffer = [0u8; SCRATCH_BYTES];
    let mut hash = Sha256::new();
    let mut offset = 0;
    while offset < bytes {
        let count = (bytes - offset).min(buffer.len() as u64) as usize;
        file.read_exact_at(&mut buffer[..count], offset)?;
        hash.update(&buffer[..count]);
        write(&buffer[..count])?;
        offset += count as u64;
    }
    if !unchanged(&before, &source(file, bytes)?) {
        return Err(invalid("candidate input changed during capture"));
    }
    Ok(format!("{:x}", hash.finalize()))
}
pub(super) fn digest(file: &File, bytes: u64) -> io::Result<String> {
    transfer(file, bytes, |_| Ok(()))
}
// Private byte snapshot only. This discovers a digest; it does not authenticate
// a source. Inputs::capture must keep its authenticated expected-hash check.
pub(super) fn snapshot_source(file: &File, bytes: u64) -> io::Result<(File, String)> {
    source(file, bytes)?;
    let layout = crate::package_workspace_mount::output_memory::Layout::source(file)?;
    layout.verify_file(file)?;
    let memory = crate::package_workload::memory::preparation::Capture::snapshot_source(
        bytes,
        layout.copies(),
    )?;
    let mut sealed = create()?;
    let hash = transfer(file, bytes, |chunk| sealed.write_all(chunk))?;
    let sealed = finish(sealed)?;
    layout.verify_file(file)?;
    memory.after_read()?;
    Ok((sealed, hash))
}

pub(super) fn capture(source_file: &File, bytes: u64, expected: &str) -> io::Result<File> {
    if !crate::package_transaction::fingerprint(expected) {
        return Err(invalid("invalid input expectation"));
    }
    source(source_file, bytes)?; // Reject size/type before creating a destination.
    let mut sealed = create()?;
    if transfer(source_file, bytes, |chunk| sealed.write_all(chunk))? != expected {
        return Err(invalid("candidate input hash differs"));
    }
    finish(sealed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    fn hash(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }
    #[test]
    fn streamed_snapshots_cover_chunk_edges_without_moving_source_offset() {
        for size in [
            0,
            1,
            SCRATCH_BYTES - 1,
            SCRATCH_BYTES,
            SCRATCH_BYTES + 1,
            26000,
        ] {
            let data = (0..size).map(|n| (n % 251) as u8).collect::<Vec<_>>();
            let mut original = create().unwrap();
            original.write_all(&data).unwrap();
            assert_eq!(
                unsafe { libc::lseek(original.as_raw_fd(), 3, libc::SEEK_SET) },
                3
            );
            let sealed = capture(&original, size as u64, &hash(&data)).unwrap();
            assert_eq!(digest(&sealed, size as u64).unwrap(), hash(&data));
            assert_eq!(super::super::read(&sealed, size as u64).unwrap(), data);
            assert_eq!(
                unsafe { libc::lseek(original.as_raw_fd(), 0, libc::SEEK_CUR) },
                3
            );
            assert_eq!(
                unsafe { libc::fcntl(sealed.as_raw_fd(), libc::F_GET_SEALS) },
                SEALS
            );
            assert_eq!(
                unsafe { libc::fcntl(sealed.as_raw_fd(), libc::F_GETFD) },
                libc::FD_CLOEXEC
            );
            assert!(sealed.write_at(b"x", 0).is_err());
            assert!(sealed.set_len(size as u64 + 1).is_err());
        }
    }
    #[test]
    fn stream_errors_close_partial_snapshots_and_never_publish_changed_bytes() {
        let mut original = create().unwrap();
        original.write_all(&[7; SCRATCH_BYTES + 1]).unwrap();
        let count = || std::fs::read_dir("/proc/self/fd").unwrap().count();
        let before = count();
        for (bytes, expected) in [
            (SCRATCH_BYTES as u64 + 1, "a".repeat(64)),
            (1, hash(b"a")),
            (MAX_BYTES + 1, "a".repeat(64)),
            (0, "invalid".into()),
        ] {
            assert!(capture(&original, bytes, &expected).is_err());
            assert_eq!(count(), before);
        }
        let error =
            transfer(&original, SCRATCH_BYTES as u64 + 1, |_| original.set_len(0)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        original.set_len(SCRATCH_BYTES as u64 + 1).unwrap();
        let mut changed = false;
        let error = transfer(&original, SCRATCH_BYTES as u64 + 1, |_| {
            if !changed {
                changed = true;
                // Deterministic metadata change even on coarse timestamp filesystems.
                assert_eq!(unsafe { libc::fchmod(original.as_raw_fd(), 0o400) }, 0);
            }
            Ok(())
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "candidate input changed during capture");
        assert_eq!(original.metadata().unwrap().mode() & 0o777, 0o400);
        assert_eq!(count(), before);
    }
    fn subprocess(test: &str, mode: &str) {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--test-threads=1", "--nocapture"])
            .env("ELYSIUM_TEST_INPUT_STREAM", mode)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"));
        print!("{stdout}");
    }
    #[test]
    fn real_inputs_capture_succeeds_when_a_whole_file_heap_copy_cannot_fit() {
        const TEST: &str = "package_candidate_inputs::stream::tests::real_inputs_capture_succeeds_when_a_whole_file_heap_copy_cannot_fit";
        if std::env::var("ELYSIUM_TEST_INPUT_STREAM").as_deref() != Ok("heap") {
            subprocess(TEST, "heap");
            return;
        }
        use super::super::{Inputs, Spec};
        use crate::package_transaction::Plan;
        let root =
            std::env::temp_dir().join(format!("elysium-input-stream-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(root.join("packages")).unwrap();
        let plan: Plan = serde_json::from_value(serde_json::json!({"action":"install","package":"mwan3","beforeFingerprint":"a".repeat(64),"changes":[{"action":"install","package":"mwan3","fromVersion":null,"toVersion":"2.12.0-r3"}]})).unwrap();
        let plan_bytes = serde_json::to_vec(&plan).unwrap();
        std::fs::write(root.join("plan.json"), &plan_bytes).unwrap();
        let length = MAX_BYTES - plan_bytes.len() as u64;
        let mut source = File::create(root.join("packages/input.apk")).unwrap();
        let buffer = [0x5a; SCRATCH_BYTES];
        let mut hash = Sha256::new();
        let mut remaining = length;
        while remaining > 0 {
            let count = remaining.min(buffer.len() as u64) as usize;
            source.write_all(&buffer[..count]).unwrap();
            hash.update(&buffer[..count]);
            remaining -= count as u64;
        }
        drop(source);
        let expected = format!("{:x}", hash.finalize());
        let pages: u64 = std::fs::read_to_string("/proc/self/statm")
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        assert!(page > 0);
        let maximum = pages.checked_mul(page as u64).unwrap() + 4 * 1024 * 1024;
        let limit = libc::rlimit {
            rlim_cur: maximum,
            rlim_max: maximum,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
        let mut impossible = Vec::<u8>::new();
        assert!(impossible.try_reserve_exact(length as usize).is_err());
        let inputs = Inputs::capture(
            &root,
            &plan,
            vec![Spec {
                destination: "/packages/input.apk".into(),
                bytes: length,
                sha256: expected.clone(),
            }],
        )
        .unwrap();
        inputs.validate(&root, &plan.digest()).unwrap();
        assert_eq!(digest(&inputs.entries[0].sealed, length).unwrap(), expected);
        assert_eq!(
            inputs.entries.iter().map(|e| e.spec.bytes).sum::<u64>(),
            MAX_BYTES
        );
        println!(
            "input_stream_memory_proof={}",
            serde_json::json!({
                "status":"PASS", "inputBytes":length, "totalSealedBytes":MAX_BYTES,
                "scratchBytes":SCRATCH_BYTES, "addressSpaceLimit":maximum,
                "wholeFileAllocationRefused":true, "originalInputsCapture":true,
                "sealedSha256":expected, "fullTransactionMemoryBudget":false
            })
        );
        drop(inputs);
        std::fs::remove_file(root.join("packages/input.apk")).unwrap();
        std::fs::remove_file(root.join("plan.json")).unwrap();
        std::fs::remove_dir(root.join("packages")).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
    #[test]
    fn real_kernel_write_refusal_closes_the_unpublished_stream() {
        const TEST: &str = "package_candidate_inputs::stream::tests::real_kernel_write_refusal_closes_the_unpublished_stream";
        if std::env::var("ELYSIUM_TEST_INPUT_STREAM").as_deref() != Ok("write") {
            subprocess(TEST, "write");
            return;
        }
        let mut source = create().unwrap();
        source.write_all(&[9; SCRATCH_BYTES + 1]).unwrap();
        let before = std::fs::read_dir("/proc/self/fd").unwrap().count();
        let limit = libc::rlimit {
            rlim_cur: 4096,
            rlim_max: 4096,
        };
        assert_ne!(
            unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) },
            libc::SIG_ERR
        );
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limit) }, 0);
        let error = capture(
            &source,
            SCRATCH_BYTES as u64 + 1,
            &hash(&[9; SCRATCH_BYTES + 1]),
        )
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EFBIG));
        assert_eq!(std::fs::read_dir("/proc/self/fd").unwrap().count(), before);
        assert_eq!(source.metadata().unwrap().len(), SCRATCH_BYTES as u64 + 1);
        println!(
            "input_stream_write_proof={}",
            serde_json::json!({
                "status":"PASS", "errno":error.raw_os_error(),
                "partialDestinationClosed":true, "sourceBytes":SCRATCH_BYTES+1
            })
        );
    }

    #[test]
    fn observed_source_snapshots_stream_edges_and_keep_authenticated_capture() {
        use std::io::{Seek, SeekFrom, Write};
        use std::os::fd::AsRawFd;
        for length in [0usize, 1, 8191, 8192, 8193, 1024 * 1024] {
            let path = std::env::temp_dir().join(format!(
                "elysium-stream-source-{}-{length}",
                std::process::id()
            ));
            assert!(!path.exists());
            let mut source = File::options()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            let chunk = [b'Z'; 8192];
            let mut left = length;
            let mut expected = Sha256::new();
            while left > 0 {
                let count = left.min(chunk.len());
                source.write_all(&chunk[..count]).unwrap();
                expected.update(&chunk[..count]);
                left -= count;
            }
            source.seek(SeekFrom::Start(7)).unwrap();
            let handles = std::fs::read_dir("/proc/self/fd").unwrap().count();
            let (sealed, observed) = snapshot_source(&source, length as u64).unwrap();
            assert_eq!(observed, format!("{:x}", expected.finalize()));
            assert_eq!(digest(&sealed, length as u64).unwrap(), observed);
            assert_eq!(source.stream_position().unwrap(), 7);
            assert_eq!(
                unsafe { libc::fcntl(sealed.as_raw_fd(), libc::F_GET_SEALS) },
                SEALS
            );
            assert!(sealed.set_len(length as u64 + 1).is_err());
            assert!(sealed.write_all_at(b"!", 0).is_err());
            drop(sealed);
            assert_eq!(std::fs::read_dir("/proc/self/fd").unwrap().count(), handles);
            // The authenticated entry must still reject a caller-supplied wrong
            // digest; discovery by the private snapshot grants no authority.
            assert!(capture(&source, length as u64, &"0".repeat(64)).is_err());
            assert_eq!(std::fs::read_dir("/proc/self/fd").unwrap().count(), handles);
            assert!(snapshot_source(&source, length as u64 + 1).is_err());
            assert_eq!(std::fs::read_dir("/proc/self/fd").unwrap().count(), handles);
            drop(source);
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    #[ignore = "requires a disposable OpenWrt guest and its actual memory controller"]
    fn streamed_source_physical_pressure_refuses_and_readmits() {
        const TEST: &str = "package_candidate_inputs::stream::tests::streamed_source_physical_pressure_refuses_and_readmits";
        crate::package_preparation_heap_tests::verify_streamed_physical(
            TEST,
            "privateObservedSourceStreamAdmissionOnly",
            |parent| {
                struct Fixture(std::path::PathBuf);
                impl Drop for Fixture {
                    fn drop(&mut self) {
                        let _ = std::fs::remove_dir_all(&self.0);
                    }
                }
                let root = parent.join(format!(
                    "elysium-streamed-source-fixture-{}",
                    std::process::id()
                ));
                std::fs::create_dir(&root).unwrap();
                let mut file = File::options()
                    .create_new(true)
                    .write(true)
                    .open(root.join("input"))
                    .unwrap();
                for _ in 0..128 {
                    file.write_all(&[b'Z'; 8192]).unwrap();
                }
                file.sync_all().unwrap();
                (Fixture(root.clone()), root, "/input")
            },
            |root| {
                let source = File::open(root.join("input"))?;
                let bytes = source.metadata()?.len();
                let (sealed, observed) =
                    crate::package_candidate_inputs::seal_source(&source, bytes)?;
                assert_eq!(digest(&sealed, bytes)?, observed);
                Ok((bytes, observed))
            },
        );
    }
}
