//! Prepared input tmpfs data pages and object counts, not physical reservation.
use serde::Serialize;
use std::{collections::BTreeSet, io, path::PathBuf};

pub(super) const MAX_FILES: usize = 128;
pub(super) const MAX_BYTES: u64 = 32 * 1024 * 1024;
const MAX_DIRECTORIES: usize = 128;
pub(super) const CAPACITY: u64 = 33 * 1024 * 1024;
const INODES: usize = 512;
fn invalid() -> io::Error {
    io::Error::other("candidate input data or object budget exceeded")
}
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Report {
    scope: &'static str,
    capacity: u64,
    logical_capacity: u64,
    page_bytes: u64,
    regular_files: usize,
    directories: usize,
    inode_capacity: usize,
    required_inodes: usize,
    logical_file_bytes: u64,
    required_data_bytes: u64,
    includes_directory_and_kernel_metadata: bool,
    physical_reservation: bool,
    can_execute: bool,
}
pub(super) struct Layout {
    pub(super) directories: BTreeSet<PathBuf>,
    pub(super) report: Report,
}
fn page_size() -> io::Result<u64> {
    u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).map_err(|_| invalid())
}
fn assess(files: impl Iterator<Item = u64>, directories: usize, page: u64) -> io::Result<Report> {
    if !(4096..=65536).contains(&page) || !page.is_power_of_two() || directories > MAX_DIRECTORIES {
        return Err(invalid());
    }
    let mut count = 0usize;
    let mut logical = 0u64;
    let mut allocated = 0u64;
    for bytes in files {
        count = count
            .checked_add(1)
            .filter(|n| *n <= MAX_FILES)
            .ok_or_else(invalid)?;
        logical = logical
            .checked_add(bytes)
            .filter(|n| *n <= MAX_BYTES)
            .ok_or_else(invalid)?;
        let rounded = bytes.checked_add(page - 1).ok_or_else(invalid)? / page * page;
        allocated = allocated
            .checked_add(rounded)
            .filter(|n| *n <= CAPACITY)
            .ok_or_else(invalid)?;
    }
    // Include the tmpfs root. Directory metadata is not charged as data pages.
    let required_inodes = count
        .checked_add(directories)
        .and_then(|n| n.checked_add(1))
        .filter(|n| *n <= INODES)
        .ok_or_else(invalid)?;
    if count == 0 || logical == 0 {
        return Err(invalid());
    }
    Ok(Report {
        scope: "preparedPrivateInputDataPagesAndObjectsOnly",
        capacity: CAPACITY,
        logical_capacity: MAX_BYTES,
        page_bytes: page,
        regular_files: count,
        directories,
        inode_capacity: INODES,
        required_inodes,
        logical_file_bytes: logical,
        required_data_bytes: allocated,
        includes_directory_and_kernel_metadata: false,
        physical_reservation: false,
        can_execute: false,
    })
}
impl Layout {
    pub(super) fn prepare<'a>(files: impl Iterator<Item = (&'a str, u64)>) -> io::Result<Self> {
        let mut directories = BTreeSet::new();
        let mut lengths = Vec::new();
        for (destination, bytes) in files {
            if lengths.len() >= MAX_FILES {
                return Err(invalid());
            }
            let path = std::path::Path::new(destination)
                .strip_prefix("/")
                .map_err(|_| invalid())?;
            if path
                .components()
                .any(|p| !matches!(p, std::path::Component::Normal(_)))
                || path.as_os_str().is_empty()
            {
                return Err(invalid());
            }
            let mut parent = path.parent();
            while let Some(path) = parent.filter(|p| !p.as_os_str().is_empty()) {
                directories.insert(path.to_path_buf());
                if directories.len() > MAX_DIRECTORIES {
                    return Err(invalid());
                }
                parent = path.parent();
            }
            lengths.push(bytes);
        }
        Ok(Self {
            report: assess(lengths.into_iter(), directories.len(), page_size()?)?,
            directories,
        })
    }
}
impl Report {
    /// No allocation or pathname construction; safe for the existing pre-exec path.
    pub(super) fn validate(
        &self,
        files: impl Iterator<Item = u64>,
        directories: usize,
    ) -> io::Result<()> {
        if *self != assess(files, directories, page_size()?)? {
            return Err(invalid());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn input_pages_round_every_copy_and_preserve_original_limits() {
        let r = assess([1, 4096, 4097, 0, 1].into_iter(), 3, 4096).unwrap();
        assert_eq!(
            (
                r.logical_file_bytes,
                r.required_data_bytes,
                r.required_inodes
            ),
            (8195, 20480, 9)
        );
        assert!(
            !r.physical_reservation && !r.includes_directory_and_kernel_metadata && !r.can_execute
        );
        assert!(assess([MAX_BYTES].into_iter(), 0, 4096).is_ok());
        assert!(assess([MAX_BYTES + 1].into_iter(), 0, 4096).is_err());
        assert!(assess([u64::MAX].into_iter(), 0, 4096).is_err());
        assert!(assess([0].into_iter(), 0, 4096).is_err());
        assert!(assess([1; 129].into_iter(), 0, 4096).is_err());
        assert!(assess([1].into_iter(), 129, 4096).is_err());
        let mut lengths = [1; 128];
        lengths[127] = MAX_BYTES - 127;
        assert!(assess(lengths.into_iter(), 128, 4096).is_ok());
        assert!(assess(lengths.into_iter(), 128, 65536).is_err());
        for page in [0, 1, 4095, 6000, 131072, u64::MAX] {
            assert!(assess([1].into_iter(), 0, page).is_err());
        }
    }
    #[test]
    fn input_layout_counts_shared_parents_and_checks_actual_copy_lengths() {
        let layout = Layout::prepare(
            [
                ("/packages/shared/a", 1),
                ("/packages/shared/b", 4097),
                ("/plan.json", 12),
            ]
            .into_iter(),
        )
        .unwrap();
        assert_eq!(
            layout.directories,
            [PathBuf::from("packages"), PathBuf::from("packages/shared")]
                .into_iter()
                .collect()
        );
        assert_eq!(layout.report.required_inodes, 6);
        layout
            .report
            .validate([1, 4097, 12].into_iter(), 2)
            .unwrap();
        assert!(layout.report.validate([1, 4097].into_iter(), 2).is_err());
        assert!(
            layout
                .report
                .validate([2, 4097, 12].into_iter(), 2)
                .is_err()
        );
        assert!(
            layout
                .report
                .validate([1, 4097, 12].into_iter(), 3)
                .is_err()
        );
        let deep = format!("/packages/{}/file", vec!["a"; 128].join("/"));
        assert!(Layout::prepare([(deep.as_str(), 1)].into_iter()).is_err());
    }
}
