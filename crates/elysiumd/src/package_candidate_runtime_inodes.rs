//! Count the original prepared copy graph, before publishing or mounting it.
//! This bounds only the private runtime tmpfs, not the whole transaction.
use serde::Serialize;
use std::io;

pub(super) const CAPACITY: u64 = 64;
fn invalid() -> io::Error {
    io::Error::other("candidate runtime inode budget exceeded")
}

#[derive(Default)]
pub(crate) struct Inodes {
    directories: u64,
    files: u64,
    symlinks: u64,
    file_bytes: Vec<u64>,
    link_bytes: Vec<u64>,
}
impl Inodes {
    fn add(target: &mut u64, count: usize) -> io::Result<()> {
        *target = target
            .checked_add(u64::try_from(count).map_err(|_| invalid())?)
            .ok_or_else(invalid)?;
        Ok(())
    }
    pub(crate) fn directories(&mut self, count: usize) -> io::Result<()> {
        Self::add(&mut self.directories, count)
    }
    pub(crate) fn file(&mut self, bytes: u64) -> io::Result<()> {
        if self.file_bytes.len() >= CAPACITY as usize {
            return Err(invalid());
        }
        Self::add(&mut self.files, 1)?;
        self.file_bytes.push(bytes);
        Ok(())
    }
    pub(crate) fn symlink(&mut self, bytes: u64) -> io::Result<()> {
        if self.link_bytes.len() >= CAPACITY as usize {
            return Err(invalid());
        }
        Self::add(&mut self.symlinks, 1)?;
        self.link_bytes.push(bytes);
        Ok(())
    }
    pub(crate) fn finish(self) -> io::Result<Report> {
        let required = self
            .directories
            .checked_add(self.files)
            .and_then(|n| n.checked_add(self.symlinks))
            .filter(|n| *n <= CAPACITY)
            .ok_or_else(invalid)?;
        if self.files != self.file_bytes.len() as u64
            || self.symlinks != self.link_bytes.len() as u64
        {
            return Err(invalid());
        }
        Ok(Report {
            scope: "preparedPrivateRuntimeInodesOnly",
            capacity: CAPACITY,
            directories: self.directories,
            files: self.files,
            symlinks: self.symlinks,
            required,
            data: super::bytes::assess(&self.file_bytes, &self.link_bytes)?,
            can_execute: false,
        })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Report {
    scope: &'static str,
    pub(crate) capacity: u64,
    pub(crate) directories: u64,
    pub(crate) files: u64,
    pub(crate) symlinks: u64,
    pub(crate) required: u64,
    #[serde(skip)]
    pub(crate) data: super::bytes::Report,
    can_execute: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_inodes_accept_exact_capacity_and_refuse_one_more_or_overflow() {
        let exact = Inodes {
            directories: 12,
            files: 50,
            symlinks: 2,
            file_bytes: vec![0; 50],
            link_bytes: vec![1; 2],
        }
        .finish()
        .unwrap();
        assert_eq!(exact.required, 64);
        assert_eq!(exact.capacity, CAPACITY);
        assert!(!exact.can_execute);
        assert_eq!(exact.data.regular_files, 50);
        assert_eq!(exact.data.symlinks, 2);
        for count in [
            Inodes {
                directories: 12,
                files: 51,
                symlinks: 2,
                ..Inodes::default()
            },
            Inodes {
                directories: u64::MAX,
                files: 1,
                symlinks: 0,
                ..Inodes::default()
            },
            Inodes {
                directories: u64::MAX - 1,
                files: 1,
                symlinks: 1,
                ..Inodes::default()
            },
        ] {
            assert!(count.finish().is_err());
        }
        let mut count = Inodes {
            directories: u64::MAX,
            ..Inodes::default()
        };
        assert!(count.directories(1).is_err());
        let mut bounded = Inodes::default();
        for _ in 0..64 {
            bounded.file(1).unwrap();
        }
        assert!(bounded.file(1).is_err());
        let mut links = Inodes::default();
        for _ in 0..64 {
            links.symlink(1).unwrap();
        }
        assert!(links.symlink(1).is_err());
        assert!(
            Inodes {
                files: 1,
                ..Inodes::default()
            }
            .finish()
            .is_err()
        );
    }
}
