//! Authenticate the whole private manifest before parsing, then authenticate
//! each bounded chunk before exposing it to serde. No complete raw JSON Vec.
use super::{Entry, MAX_MANIFEST, Manifest, Result, private_file};
use serde::{Deserialize, Deserializer, de};
use sha2::{Digest, Sha256};
use std::{cell::Cell, fs::File, io, marker::PhantomData, os::unix::fs::FileExt};

const CHUNK: usize = 8192;
pub(super) const MAX_ENTRIES: usize = 16384;
#[path = "package_backup_manifest_error.rs"]
mod json_error;
#[path = "package_backup_manifest_seed.rs"]
mod seed;

// Preserve the existing entry policy while rejecting the next value before
// decoding it or allowing the entries Vec to grow past that policy.
pub(super) fn entries<'de, D>(deserializer: D) -> std::result::Result<Vec<Entry>, D::Error>
where
    D: Deserializer<'de>,
{
    struct Entries;
    struct Extra;
    impl<'de> Deserialize<'de> for Extra {
        fn deserialize<D: Deserializer<'de>>(_: D) -> std::result::Result<Self, D::Error> {
            Err(de::Error::custom("backup manifest entry limit exceeded"))
        }
    }
    impl<'de> de::Visitor<'de> for Entries {
        type Value = Vec<Entry>;
        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a backup manifest entries array")
        }
        fn visit_seq<A: de::SeqAccess<'de>>(
            self,
            mut sequence: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut values = Vec::new();
            for _ in 0..MAX_ENTRIES {
                match sequence.next_element()? {
                    Some(value) => values.push(value),
                    None => return Ok(values),
                }
            }
            // End-of-array returns None without calling Extra::deserialize.
            // A further element is refused before its content is inspected.
            let _ = sequence.next_element::<Extra>()?;
            Ok(values)
        }
    }
    deserializer.deserialize_seq(Entries)
}
struct Authenticated {
    file: File,
    bytes: u64,
    hashes: Vec<[u8; 32]>,
    buffer: [u8; CHUNK],
    next: u64,
    position: usize,
    filled: usize,
    eof_checked: bool,
    failure: Option<&'static str>,
    #[cfg(test)]
    passes: usize,
}
fn read_at(file: &File, bytes: &mut [u8], offset: u64) -> Result<()> {
    file.read_exact_at(bytes, offset).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            "backupChanged"
        } else {
            "backupIoFailed"
        }
    })
}
fn eof(file: &File, offset: u64) -> Result<()> {
    loop {
        match file.read_at(&mut [0], offset) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err("backupChanged"),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("backupIoFailed"),
        }
    }
}
impl Authenticated {
    fn new(file: File, bytes: u64, expected: &str) -> Result<Self> {
        if bytes > MAX_MANIFEST {
            return Err("unsafeBackupFile");
        }
        let mut hashes = Vec::new();
        hashes
            .try_reserve_exact(bytes.div_ceil(CHUNK as u64) as usize)
            .map_err(|_| "backupIoFailed")?;
        let mut buffer = [0; CHUNK];
        let mut offset = 0;
        let mut full = Sha256::new();
        while offset < bytes {
            let n = (bytes - offset).min(CHUNK as u64) as usize;
            read_at(&file, &mut buffer[..n], offset)?;
            full.update(&buffer[..n]);
            hashes.push(Sha256::digest(&buffer[..n]).into());
            offset += n as u64;
        }
        eof(&file, bytes)?;
        if format!("{:x}", full.finalize()) != expected {
            return Err("backupManifestMismatch");
        }
        Ok(Self {
            file,
            bytes,
            hashes,
            buffer,
            next: 0,
            position: 0,
            filled: 0,
            eof_checked: false,
            failure: None,
            #[cfg(test)]
            passes: 0,
        })
    }
    fn fill(&mut self) -> Result<bool> {
        if self.next == self.bytes {
            if !self.eof_checked {
                eof(&self.file, self.bytes)?;
                self.eof_checked = true;
            }
            return Ok(false);
        }
        let n = (self.bytes - self.next).min(CHUNK as u64) as usize;
        read_at(&self.file, &mut self.buffer[..n], self.next)?;
        let hash: [u8; 32] = Sha256::digest(&self.buffer[..n]).into();
        if hash != self.hashes[self.next as usize / CHUNK] {
            return Err("backupManifestMismatch");
        }
        self.next += n as u64;
        self.position = 0;
        self.filled = n;
        Ok(true)
    }
    fn rewind(&mut self) -> Result<()> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        self.next = 0;
        self.position = 0;
        self.filled = 0;
        self.eof_checked = false;
        Ok(())
    }
    fn pass<S, T>(&mut self, seed: S) -> Result<T>
    where
        for<'de> S: de::DeserializeSeed<'de, Value = T>,
    {
        #[cfg(test)]
        {
            self.passes += 1;
        }
        let mut decoder = serde_json::Deserializer::from_reader(&mut *self);
        let value = seed.deserialize(json_error::Quiet(&mut decoder));
        let end = if value.is_ok() { decoder.end() } else { Ok(()) };
        drop(decoder);
        // Never reinterpret a latched read/authentication failure as a retry.
        if let Some(error) = self.failure {
            return Err(error);
        }
        let value = value.map_err(|_| "invalidBackupManifest")?;
        end.map_err(|_| "invalidBackupManifest")?;
        Ok(value)
    }
    fn parse(mut self) -> Result<Manifest> {
        self.parse_seeded()
    }
    fn parse_seeded(&mut self) -> Result<Manifest> {
        use seed::{IndexBuild, IndexContext, KnownBuild, ManifestSeed, ProbeBuild};
        let retry = Cell::new(false);
        let first = self.pass(ManifestSeed::<_, String>(ProbeBuild(&retry), PhantomData));
        match first {
            Ok(parts) => {
                return Ok(Manifest {
                    schema_version: parts.schema,
                    plan_sha256: parts.plan,
                    entries: parts.entries,
                });
            }
            Err(error) if error != "invalidBackupManifest" => return Err(error),
            Err(_) if !retry.get() => return Err("invalidBackupManifest"),
            Err(_) => (),
        }
        // The failed typed result and decoder scratch have dropped before indexing.
        // Reuse this held fd and its original trusted hashes; authenticate every pass.
        self.rewind()?;
        let metadata = self.pass(ManifestSeed::<_, de::IgnoredAny>(IndexBuild, PhantomData))?;
        let kinds = metadata.entries;
        let context = IndexContext {
            kinds: &kinds,
            position: Cell::new(0),
        };
        self.rewind()?;
        let parts = self.pass(ManifestSeed::<_, String>(KnownBuild(&context), PhantomData))?;
        if context.position.get() != kinds.len() {
            return Err("invalidBackupManifest");
        }
        Ok(Manifest {
            schema_version: parts.schema,
            plan_sha256: parts.plan,
            entries: parts.entries,
        })
    }
}
impl io::Read for Authenticated {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if let Some(error) = self.failure {
            return Err(io::Error::other(error));
        }
        if self.position == self.filled {
            match self.fill() {
                Ok(false) => return Ok(0),
                Ok(true) => (),
                Err(error) => {
                    self.failure = Some(error);
                    return Err(io::Error::other(error));
                }
            }
        }
        let n = output.len().min(self.filled - self.position);
        output[..n].copy_from_slice(&self.buffer[self.position..self.position + n]);
        self.position += n;
        Ok(n)
    }
}
pub(super) fn read(directory: &File, expected: &str) -> Result<Manifest> {
    let (file, bytes) = private_file(directory, "manifest.json", MAX_MANIFEST)?;
    Authenticated::new(file, bytes, expected)?.parse()
}

#[cfg(test)]
#[path = "package_backup_manifest_reader_tests.rs"]
mod tests;
