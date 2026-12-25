//! Pinned, bounded compressed input for original-worker policy preparation.
//! A private pread position leaves the original descriptor offset unchanged.
use super::{invalid, open, open_directory, stamp};
use crate::package_workload::memory::preparation::{COMPRESSED_READER_BYTES, Capture};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, Metadata},
    io::{self, BufRead, BufReader, Read},
    os::unix::fs::{FileExt, MetadataExt},
    path::Path,
};
const PATH: &str = "/lib/apk/db/scripts.tar.gz";
const LIMIT: u64 = 16 * 1024 * 1024;
struct Pinned<'a> {
    file: File,
    root: &'a Path,
    before: Metadata,
    position: u64,
    hash: Sha256,
    memory: Capture,
    layout: crate::package_workspace_mount::output_memory::Layout,
}
impl Pinned<'_> {
    fn unchanged(&self) -> io::Result<bool> {
        self.layout.verify_file(&self.file)?;
        let held = self.file.metadata()?;
        let named = open(self.root, PATH)?.metadata()?;
        Ok(stamp(&self.before) == stamp(&held)
            && stamp(&self.before) == stamp(&named)
            && held.nlink() == self.before.nlink()
            && named.nlink() == self.before.nlink())
    }
}
pub(super) struct Source<'a>(BufReader<Pinned<'a>>);
impl<'a> Source<'a> {
    pub(super) fn open(root: &'a Path) -> io::Result<Self> {
        let file = open(root, PATH)?;
        let before = file.metadata()?;
        if !before.is_file()
            || before.nlink() != 1
            || before.len() > LIMIT
            || before.uid() != unsafe { libc::geteuid() }
            || before.mode() & 0o7022 != 0
        {
            return Err(invalid());
        }
        let volume = open_directory(root)?;
        let layout = crate::package_workspace_mount::output_memory::Layout::open(&volume)?;
        layout.verify_file(&file)?;
        let memory = Capture::compressed(before.len(), layout.copies())?;
        Ok(Self(BufReader::with_capacity(
            COMPRESSED_READER_BYTES,
            Pinned {
                file,
                root,
                before,
                position: 0,
                hash: Sha256::new(),
                memory,
                layout,
            },
        )))
    }
    pub(super) fn finish(mut self) -> io::Result<String> {
        // Includes a positional EOF probe even for an exactly buffer-sized input.
        if !self.fill_buf()?.is_empty() {
            return Err(invalid());
        }
        let source = self.0.into_inner();
        if source.position != source.before.len() || !source.unchanged()? {
            return Err(invalid());
        }
        let expected = source.hash.clone().finalize();
        // Timestamp granularity can hide an in-place write to bytes already
        // buffered above. Re-read the held source with bounded positional IO;
        // metadata alone cannot establish that those bytes still match.
        let mut hash = Sha256::new();
        let mut scratch = [0; 8192];
        let mut offset = 0;
        while offset < source.before.len() {
            let length = scratch.len().min((source.before.len() - offset) as usize);
            source.file.read_exact_at(&mut scratch[..length], offset)?;
            hash.update(&scratch[..length]);
            offset += length as u64;
        }
        let mut extra = [0];
        if source.file.read_at(&mut extra, offset)? != 0
            || hash.finalize() != expected
            || !source.unchanged()?
        {
            return Err(invalid());
        }
        source.memory.after_read()?;
        Ok(format!("{expected:x}"))
    }
}
impl Read for Pinned<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if self.position == self.before.len() {
            let mut extra = [0];
            if self.file.read_at(&mut extra, self.position)? != 0 {
                return Err(invalid());
            }
            return Ok(0);
        }
        let length = buffer
            .len()
            .min((self.before.len() - self.position) as usize);
        let n = self.file.read_at(&mut buffer[..length], self.position)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.position += n as u64;
        self.hash.update(&buffer[..n]);
        Ok(n)
    }
}
impl Read for Source<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}
impl BufRead for Source<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.0.fill_buf()
    }
    fn consume(&mut self, amount: usize) {
        self.0.consume(amount);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Seek, SeekFrom, Write},
        os::unix::fs::{PermissionsExt, symlink},
        path::PathBuf,
    };
    struct Fixture(PathBuf);
    impl Fixture {
        fn new(label: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "elysium-archive-source-{label}-{}",
                std::process::id()
            ));
            std::fs::create_dir(&root).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::create_dir_all(root.join("lib/apk/db")).unwrap();
            Self(root)
        }
        fn path(&self) -> PathBuf {
            self.0.join("lib/apk/db/scripts.tar.gz")
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn positional_reads_hash_all_bytes_without_changing_the_held_offset() {
        let f = Fixture::new("offset");
        for length in [0, 1, 8191, 8192, 8193, 3 * 8192] {
            let bytes = vec![7; length];
            std::fs::write(f.path(), &bytes).unwrap();
            let mut source = Source::open(&f.0).unwrap();
            let mut held = source.0.get_ref().file.try_clone().unwrap();
            held.seek(SeekFrom::Start(7)).unwrap();
            let mut observed = Vec::new();
            source.read_to_end(&mut observed).unwrap();
            assert_eq!(observed, bytes);
            assert_eq!(
                source.finish().unwrap(),
                format!("{:x}", Sha256::digest(&bytes))
            );
            assert_eq!(held.stream_position().unwrap(), 7);
        }
    }
    #[test]
    fn pinned_parser_requires_complete_gzip_and_refuses_trailing_members() {
        let f = Fixture::new("gzip");
        let plan: crate::package_transaction::Plan = serde_json::from_value(serde_json::json!({"action":"remove","package":"demo","beforeFingerprint":"a".repeat(64),"changes":[{"action":"remove","package":"demo","fromVersion":"1-r1","toVersion":null}]})).unwrap();
        let database = format!("P:demo\nV:1-r1\nA:all\nC:X1{}\n", "01".repeat(20));
        let mut gzip = flate2::write::GzEncoder::new(vec![], flate2::Compression::default());
        gzip.write_all(&[0; 1024]).unwrap();
        let valid = gzip.finish().unwrap();
        let inspect = |bytes: &[u8]| {
            std::fs::write(f.path(), bytes).unwrap();
            crate::package_script_policy::inspect_installed_source(
                &plan,
                &database,
                Source::open(&f.0).unwrap(),
                "",
                |source| source.finish().map_err(|_| "invalidScriptArchiveSource"),
            )
        };
        assert_eq!(
            inspect(&valid).unwrap().archive_sha256,
            format!("{:x}", Sha256::digest(&valid))
        );
        for cut in [1, 4, 8] {
            assert!(inspect(&valid[..valid.len() - cut]).is_err());
        }
        for index in [valid.len() - 8, valid.len() - 4] {
            let mut bad = valid.clone();
            bad[index] ^= 1;
            assert!(inspect(&bad).is_err());
        }
        for suffix in [vec![0], valid.clone(), vec![0; 8192]] {
            let mut bad = valid.clone();
            bad.extend(suffix);
            assert!(inspect(&bad).is_err());
        }
    }
    #[test]
    fn original_source_identity_length_and_metadata_are_required_at_finish() {
        let f = Fixture::new("changed");
        for change in [
            "grow", "shrink", "write", "rename", "mode", "link", "symlink",
        ] {
            let path = f.path();
            std::fs::write(&path, vec![7; 16384]).unwrap();
            let mut source = Source::open(&f.0).unwrap();
            let mut first = [0; 1];
            source.read_exact(&mut first).unwrap();
            match change {
                "grow" => {
                    std::fs::OpenOptions::new()
                        .append(true)
                        .open(&path)
                        .unwrap()
                        .write_all(&[1])
                        .unwrap();
                }
                "shrink" => File::options()
                    .write(true)
                    .open(&path)
                    .unwrap()
                    .set_len(1)
                    .unwrap(),
                "write" => File::options()
                    .write(true)
                    .open(&path)
                    .unwrap()
                    .write_all_at(&[2], 0)
                    .unwrap(),
                "mode" => {
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap()
                }
                "link" => std::fs::hard_link(&path, f.0.join("link")).unwrap(),
                "rename" | "symlink" => {
                    std::fs::rename(&path, f.0.join("old")).unwrap();
                    if change == "rename" {
                        std::fs::write(&path, vec![7; 16384]).unwrap();
                    } else {
                        symlink(f.0.join("old"), &path).unwrap();
                    }
                }
                _ => unreachable!(),
            }
            if change == "write" {
                // Deterministically exercise the guest's indistinguishable
                // timestamp case; this does not change production metadata.
                source.0.get_mut().before = source.0.get_ref().file.metadata().unwrap();
            }
            let mut rest = Vec::new();
            let read = source.read_to_end(&mut rest);
            assert!(read.is_err() || source.finish().is_err(), "{change}");
            std::fs::remove_file(&path).unwrap();
            for other in ["link", "old"] {
                let _ = std::fs::remove_file(f.0.join(other));
            }
        }
        std::fs::write(f.path(), b"valid").unwrap();
        assert!(Source::open(&f.0).unwrap().finish().is_err()); // An unread source has no authority.
        std::fs::set_permissions(f.path(), std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(Source::open(&f.0).is_err());
        std::fs::set_permissions(f.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
        File::options()
            .write(true)
            .open(f.path())
            .unwrap()
            .set_len(LIMIT + 1)
            .unwrap();
        assert!(Source::open(&f.0).is_err());
    }
}
