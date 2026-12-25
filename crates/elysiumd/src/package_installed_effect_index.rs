//! Linux-only original-source index for diagnostic relations, never authority.
//! Keep original validated F/R segments without expanding full owned paths.
use super::{PathRef, ValidatedScope, validate_scope};
use crate::package_transaction::Plan;
use sha2::{Digest, Sha256};
use std::{cmp::Ordering, io};

const MAX_DATABASE: usize = 32 * 1024 * 1024;
fn invalid() -> io::Error {
    io::Error::other("original installed effect index differs")
}
fn allocation(_: std::collections::TryReserveError) -> io::Error {
    io::Error::from_raw_os_error(libc::ENOMEM)
}
#[derive(Clone, Copy, Default)]
struct Span {
    start: u32,
    end: u32,
}
impl Span {
    fn source(database: &str, part: &str) -> io::Result<Self> {
        if part.is_empty() {
            return Ok(Self::default());
        }
        // Only inspect addresses; never dereference or construct raw slices.
        let start = (part.as_ptr() as usize)
            .checked_sub(database.as_ptr() as usize)
            .ok_or_else(invalid)?;
        let end = start.checked_add(part.len()).ok_or_else(invalid)?;
        if database.get(start..end) != Some(part) {
            return Err(invalid());
        }
        Ok(Self {
            start: start.try_into().map_err(|_| invalid())?,
            end: end.try_into().map_err(|_| invalid())?,
        })
    }
    fn slice(self, arena: &str) -> &str {
        // Built only from checked UTF-8 source ranges, no deserialization/import.
        &arena[self.start as usize..self.end as usize]
    }
}
#[derive(Clone, Copy)]
struct Parts {
    directory: Span,
    name: Span,
}
struct Chunk {
    source: Span,
    start: u32,
}
pub(crate) struct Index {
    arena: String,
    files: Vec<Parts>,
    directories: Vec<Parts>,
    sha256: String,
    database_sha256: String,
    plan_sha256: String,
}
impl Index {
    pub(crate) fn capture(plan: &Plan, database: &str) -> io::Result<Self> {
        if database.len() > MAX_DATABASE {
            return Err(invalid());
        }
        let original = validate_scope(plan, database).map_err(io::Error::other)?;
        let mut index = Self::build(database, &original)?;
        index.plan_sha256 = plan.digest();
        Ok(index)
    }
    fn build(database: &str, original: &ValidatedScope<'_>) -> io::Result<Self> {
        let count = original.files.len() + original.directories.len();
        let mut segments = Vec::<Span>::new();
        segments.try_reserve_exact(count * 2).map_err(allocation)?;
        for path in original.files.iter().chain(&original.directories) {
            for part in [path.directory, path.name] {
                let span = Span::source(database, part)?;
                if span.start != span.end {
                    segments.push(span);
                }
            }
        }
        segments.sort_unstable_by_key(|s| (s.start, s.end));
        // Merge overlapping source ranges in place. Implicit directory parents
        // are substrings of F records, so they do not duplicate long prefixes.
        let mut length = 0usize;
        for i in 0..segments.len() {
            let next = segments[i];
            if length > 0 && next.start <= segments[length - 1].end {
                segments[length - 1].end = segments[length - 1].end.max(next.end);
            } else {
                segments[length] = next;
                length += 1;
            }
        }
        segments.truncate(length);
        let bytes: usize = segments.iter().map(|s| (s.end - s.start) as usize).sum();
        if bytes > database.len() || bytes > MAX_DATABASE {
            return Err(invalid());
        }
        let mut arena = Vec::<u8>::new();
        arena.try_reserve_exact(bytes).map_err(allocation)?;
        let mut chunks = Vec::<Chunk>::new();
        chunks
            .try_reserve_exact(segments.len())
            .map_err(allocation)?;
        for source in segments {
            chunks.push(Chunk {
                source,
                start: arena.len().try_into().map_err(|_| invalid())?,
            });
            arena.extend_from_slice(source.slice(database).as_bytes());
        }
        let translate = |part: &str| -> io::Result<Span> {
            let span = Span::source(database, part)?;
            if span.start == span.end {
                return Ok(Span::default());
            }
            let i = chunks.partition_point(|c| c.source.start <= span.start);
            let chunk = i
                .checked_sub(1)
                .and_then(|i| chunks.get(i))
                .ok_or_else(invalid)?;
            if span.end > chunk.source.end {
                return Err(invalid());
            }
            Ok(Span {
                start: chunk.start + span.start - chunk.source.start,
                end: chunk.start + span.end - chunk.source.start,
            })
        };
        let project = |paths: &std::collections::BTreeSet<PathRef<'_>>| -> io::Result<Vec<Parts>> {
            let mut entries = Vec::new();
            entries.try_reserve_exact(paths.len()).map_err(allocation)?;
            for path in paths {
                entries.push(Parts {
                    directory: translate(path.directory)?,
                    name: translate(path.name)?,
                });
            }
            Ok(entries)
        };
        let files = project(&original.files)?;
        let directories = project(&original.directories)?;
        let arena = String::from_utf8(arena).map_err(|_| invalid())?;
        let mut hash = Sha256::new();
        hash.update(b"originalInstalledEffectIndex-v1\0");
        hash.update((arena.len() as u64).to_be_bytes());
        hash.update(arena.as_bytes());
        for entries in [&files, &directories] {
            hash.update((entries.len() as u64).to_be_bytes());
            for p in entries {
                for value in [p.directory.start, p.directory.end, p.name.start, p.name.end] {
                    hash.update(value.to_be_bytes());
                }
            }
        }
        Ok(Self {
            arena,
            files,
            directories,
            sha256: format!("{:x}", hash.finalize()),
            database_sha256: format!("{:x}", Sha256::digest(database.as_bytes())),
            plan_sha256: String::new(),
        })
    }
    fn compare(&self, p: Parts, path: &str) -> Ordering {
        PathRef {
            directory: p.directory.slice(&self.arena),
            name: p.name.slice(&self.arena),
        }
        .cmp(&PathRef::whole(path))
    }
    pub(crate) fn relation(&self, path: &str) -> Option<bool> {
        if self
            .files
            .binary_search_by(|p| self.compare(*p, path))
            .is_ok()
        {
            Some(false)
        } else if self
            .directories
            .binary_search_by(|p| self.compare(*p, path))
            .is_ok()
        {
            Some(true)
        } else {
            None
        }
    }
    pub(crate) fn counts(&self) -> (usize, usize, usize) {
        (self.files.len(), self.directories.len(), self.arena.len())
    }
    pub(crate) fn sha256(&self) -> &str {
        &self.sha256
    }
}

impl Index {
    pub(crate) fn database_sha256(&self) -> &str {
        &self.database_sha256
    }
    pub(crate) fn validate(&self, plan: &str, database: &str) -> io::Result<()> {
        if self.plan_sha256 != plan || self.database_sha256 != database {
            return Err(invalid());
        }
        Ok(())
    }
}
#[cfg(test)]
#[path = "package_installed_effect_index_tests.rs"]
mod tests;
