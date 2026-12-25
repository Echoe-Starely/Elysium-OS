//! Bound intermediate path copies and canonical metadata before retaining them.
//! Uses the existing manifest limit, not a smaller policy or execution permit.
use super::{Entry, MAX_MANIFEST, Manifest, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::{self, Write};

#[derive(Default)]
pub(crate) struct Paths {
    bytes: u64,
}
impl Paths {
    pub(crate) fn charge(&mut self, path: &str) -> Result<()> {
        self.bytes = self
            .bytes
            .checked_add(path.len() as u64)
            .filter(|n| *n <= MAX_MANIFEST)
            .ok_or("backupTooLarge")?;
        Ok(())
    }
}
struct Writer {
    bytes: u64,
    limit: u64,
    exceeded: bool,
    hash: Option<Sha256>,
}
impl Write for Writer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let Some(next) = self
            .bytes
            .checked_add(bytes.len() as u64)
            .filter(|n| *n <= self.limit)
        else {
            self.exceeded = true;
            return Err(io::Error::from_raw_os_error(libc::EFBIG));
        };
        self.bytes = next;
        if let Some(hash) = &mut self.hash {
            hash.update(bytes);
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn encode(value: &impl Serialize, limit: u64, hash: bool) -> Result<Writer> {
    let mut writer = Writer {
        bytes: 0,
        limit,
        exceeded: false,
        hash: hash.then(Sha256::new),
    };
    if serde_json::to_writer(&mut writer, value).is_err() {
        return Err(if writer.exceeded {
            "backupTooLarge"
        } else {
            "invalidBackupManifest"
        });
    }
    Ok(writer)
}
pub(super) struct Entries {
    bytes: u64,
    count: usize,
}
impl Entries {
    pub(super) fn new() -> Result<Self> {
        // Schemas 1..=5 have the same one-digit envelope width. Validated plan
        // digests have exactly 64 non-escaping hexadecimal bytes.
        let empty = Manifest {
            schema_version: 5,
            plan_sha256: "0".repeat(64),
            entries: Vec::new(),
        };
        Ok(Self {
            bytes: encode(&empty, MAX_MANIFEST, false)?.bytes,
            count: 0,
        })
    }
    pub(super) fn push(&mut self, entry: &Entry) -> Result<()> {
        let comma = u64::from(self.count > 0);
        let remaining = MAX_MANIFEST
            .checked_sub(self.bytes)
            .and_then(|n| n.checked_sub(comma))
            .ok_or("backupTooLarge")?;
        let bytes = encode(entry, remaining, false)?.bytes;
        self.bytes += comma + bytes;
        self.count += 1;
        Ok(())
    }
}
// Fixed stack scratch for canonical manifest publication. The already checked
// typed manifest stays immutable across size, write, hash and private readback.
struct Output<'a, W: Write> {
    destination: &'a mut W,
    buffer: [u8; 8192],
    used: usize,
    bytes: u64,
    expected: u64,
    hash: Sha256,
    io_failed: bool,
    exceeded: bool,
}
impl<W: Write> Output<'_, W> {
    fn drain(&mut self) -> io::Result<()> {
        self.destination
            .write_all(&self.buffer[..self.used])
            .inspect_err(|_| self.io_failed = true)?;
        self.used = 0;
        Ok(())
    }
}
impl<W: Write> Write for Output<'_, W> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        let Some(next) = self
            .bytes
            .checked_add(input.len() as u64)
            .filter(|n| *n <= self.expected)
        else {
            self.exceeded = true;
            return Err(io::Error::from_raw_os_error(libc::EFBIG));
        };
        let mut remaining = input;
        while !remaining.is_empty() {
            let count = remaining.len().min(self.buffer.len() - self.used);
            self.buffer[self.used..self.used + count].copy_from_slice(&remaining[..count]);
            self.used += count;
            remaining = &remaining[count..];
            if self.used == self.buffer.len() {
                self.drain()?;
            }
        }
        self.hash.update(input);
        self.bytes = next;
        Ok(input.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.drain()?;
        self.destination
            .flush()
            .inspect_err(|_| self.io_failed = true)
    }
}
pub(super) fn encoded_bytes(manifest: &Manifest) -> Result<u64> {
    encode(manifest, MAX_MANIFEST, false).map(|writer| writer.bytes)
}
pub(super) fn publish(
    manifest: &Manifest,
    destination: &mut impl Write,
    expected: u64,
) -> Result<String> {
    if expected > MAX_MANIFEST {
        return Err("backupTooLarge");
    }
    let mut output = Output {
        destination,
        buffer: [0; 8192],
        used: 0,
        bytes: 0,
        expected,
        hash: Sha256::new(),
        io_failed: false,
        exceeded: false,
    };
    if serde_json::to_writer(&mut output, manifest).is_err() {
        return Err(if output.io_failed {
            "backupIoFailed"
        } else {
            "invalidBackupManifest"
        });
    }
    if output.bytes != expected || output.exceeded {
        return Err("invalidBackupManifest");
    }
    output.flush().map_err(|_| "backupIoFailed")?;
    Ok(format!("{:x}", output.hash.finalize()))
}

pub(super) fn check(manifest: &Manifest) -> Result<()> {
    encode(manifest, MAX_MANIFEST, false).map(|_| ())
}
pub(super) fn digest(manifest: &Manifest) -> Result<String> {
    let writer = encode(manifest, MAX_MANIFEST, true)?;
    Ok(format!(
        "{:x}",
        writer.hash.expect("hash requested").finalize()
    ))
}

#[cfg(test)]
mod tests {
    use super::super::{Attributes, Object};
    use super::*;
    fn entry(path: &str, object: Object) -> Entry {
        Entry {
            path: path.into(),
            object,
        }
    }
    fn attrs() -> Attributes {
        Attributes {
            mode: 0o640,
            uid: 0,
            gid: 0,
            mtime: 0,
            mtime_nsec: 0,
            extended: vec![],
            file_flags: 0,
        }
    }
    #[test]
    fn canonical_size_and_streamed_digest_match_all_supported_envelopes() {
        for schema in 1..=5 {
            let mut link_attrs = attrs();
            link_attrs.mode = 0o777;
            let manifest = Manifest {
                schema_version: schema,
                plan_sha256: "a".repeat(64),
                entries: vec![
                    entry("quotes\"/unicode-中", Object::Missing),
                    entry(
                        "dir",
                        Object::Directory {
                            attributes: attrs(),
                        },
                    ),
                    entry(
                        "file",
                        Object::File {
                            attributes: attrs(),
                            bytes: 3,
                            sha256: "b".repeat(64),
                            links: 2,
                        },
                    ),
                    entry(
                        "link",
                        Object::Symlink {
                            attributes: link_attrs,
                            target: vec![0x61, 0xff],
                        },
                    ),
                    entry(
                        "other",
                        Object::Hardlink {
                            target: "file".into(),
                        },
                    ),
                ],
            };
            let bytes = serde_json::to_vec(&manifest).unwrap();
            let mut budget = Entries::new().unwrap();
            for entry in &manifest.entries {
                budget.push(entry).unwrap();
            }
            assert_eq!(budget.bytes, bytes.len() as u64);
            assert_eq!(
                digest(&manifest).unwrap(),
                format!("{:x}", Sha256::digest(&bytes))
            );
            check(&manifest).unwrap();
            assert_eq!(
                encode(&manifest, bytes.len() as u64, false).unwrap().bytes,
                bytes.len() as u64
            );
            assert_eq!(
                encode(&manifest, bytes.len() as u64 - 1, false).err(),
                Some("backupTooLarge")
            );
        }
    }
    #[test]
    fn real_limit_refuses_raw_paths_and_escaped_metadata_without_an_output_buffer() {
        let chunk = "a".repeat(4096);
        let mut paths = Paths::default();
        for _ in 0..MAX_MANIFEST / 4096 {
            paths.charge(&chunk).unwrap();
        }
        assert_eq!(paths.bytes, MAX_MANIFEST);
        assert_eq!(paths.charge("x"), Err("backupTooLarge"));
        assert_eq!(paths.bytes, MAX_MANIFEST);
        let escaped = entry(&"\"".repeat(4000), Object::Missing);
        let mut entries = Entries::new().unwrap();
        let mut accepted = 0;
        while entries.push(&escaped).is_ok() {
            accepted += 1;
        }
        assert!(accepted > 1000 && accepted < 1100);
        assert!(entries.bytes <= MAX_MANIFEST);
        assert_eq!(entries.push(&escaped), Err("backupTooLarge"));
    }
}
