//! Page-rounded data of the prepared runtime copy graph, not RAM reservation.
//! Directories, inode/dentry metadata, page tables and sealed sources are outside
//! this local tmpfs data-capacity check and remain part of transaction budgeting.
use serde::Serialize;
use std::io;

pub(super) const CAPACITY: u64 = 17 * 1024 * 1024;
fn invalid() -> io::Error {
    io::Error::other("candidate runtime data budget exceeded")
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Report {
    scope: &'static str,
    pub(crate) capacity: u64,
    pub(crate) page_bytes: u64,
    pub(crate) regular_files: usize,
    pub(crate) logical_file_bytes: u64,
    pub(crate) allocated_file_bytes: u64,
    pub(crate) symlinks: usize,
    pub(crate) conservative_symlink_bytes: u64,
    pub(crate) required_data_bytes: u64,
    includes_directory_and_kernel_metadata: bool,
    physical_reservation: bool,
    can_execute: bool,
}
pub(super) fn assess(files: &[u64], symlinks: &[u64]) -> io::Result<Report> {
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    assess_with_page(files, symlinks, u64::try_from(page).map_err(|_| invalid())?)
}
fn assess_with_page(files: &[u64], symlinks: &[u64], page: u64) -> io::Result<Report> {
    if !(4096..=65536).contains(&page)
        || !page.is_power_of_two()
        || files
            .len()
            .checked_add(symlinks.len())
            .is_none_or(|n| n > 64)
    {
        return Err(invalid());
    }
    let rounded = |bytes: u64| {
        bytes
            .checked_add(page - 1)
            .map(|n| n / page * page)
            .ok_or_else(invalid)
    };
    let logical = files.iter().try_fold(0u64, |sum, bytes| {
        sum.checked_add(*bytes).ok_or_else(invalid)
    })?;
    let allocated = files.iter().try_fold(0u64, |sum, bytes| {
        sum.checked_add(rounded(*bytes)?).ok_or_else(invalid)
    })?;
    // Conservatively charge a page even for short inline links. Include NUL
    // for a longer target; never assume inline storage saves available capacity.
    let links = symlinks.iter().try_fold(0u64, |sum, bytes| {
        sum.checked_add(rounded(bytes.checked_add(1).ok_or_else(invalid)?)?)
            .ok_or_else(invalid)
    })?;
    let required = allocated
        .checked_add(links)
        .filter(|n| *n <= CAPACITY)
        .ok_or_else(invalid)?;
    Ok(Report {
        scope: "preparedPrivateRuntimeDataPagesOnly",
        capacity: CAPACITY,
        page_bytes: page,
        regular_files: files.len(),
        logical_file_bytes: logical,
        allocated_file_bytes: allocated,
        symlinks: symlinks.len(),
        conservative_symlink_bytes: links,
        required_data_bytes: required,
        includes_directory_and_kernel_metadata: false,
        physical_reservation: false,
        can_execute: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runtime_data_rounds_each_copy_and_charges_links_without_deduplication() {
        let report = assess_with_page(&[1, 4096, 4097, 0, 1], &[5, 4096], 4096).unwrap();
        assert_eq!(report.logical_file_bytes, 8195);
        assert_eq!(report.allocated_file_bytes, 5 * 4096);
        assert_eq!(report.conservative_symlink_bytes, 3 * 4096);
        assert_eq!(report.required_data_bytes, 8 * 4096);
        assert_eq!(report.regular_files, 5);
        assert_eq!(report.symlinks, 2);
        assert!(!report.physical_reservation);
        assert!(!report.includes_directory_and_kernel_metadata);
        assert!(!report.can_execute);
    }
    #[test]
    fn runtime_data_refuses_one_page_over_and_overflow_with_original_capacity() {
        assert_eq!(
            assess_with_page(&[CAPACITY], &[], 4096)
                .unwrap()
                .required_data_bytes,
            CAPACITY
        );
        assert!(assess_with_page(&[CAPACITY, 1], &[], 4096).is_err());
        assert!(assess_with_page(&[CAPACITY], &[1], 4096).is_err());
        for (files, links) in [
            (vec![u64::MAX], vec![]),
            (vec![], vec![u64::MAX]),
            (vec![1; 65], vec![]),
        ] {
            assert!(assess_with_page(&files, &links, 4096).is_err());
        }
        for page in [0, 1, 4095, 6000, 131072, u64::MAX] {
            assert!(assess_with_page(&[], &[], page).is_err());
        }
        // Equal logical data can fit on 4KiB pages and exceed the same capacity
        // on 64KiB pages. The graph is assessed using this kernel's page size.
        let files = vec![256 * 1024 + 1; 64];
        assert!(assess_with_page(&files, &[], 4096).is_ok());
        assert!(assess_with_page(&files, &[], 65536).is_err());
    }
}
