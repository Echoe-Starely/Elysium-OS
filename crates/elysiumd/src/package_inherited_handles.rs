//! One-shot process-entry transport. Numbers are borrowed, never adopted owners.
//! Call before starting threads; semantic admission remains with each receiver.
use std::{fs::File, io, os::fd::FromRawFd};

pub(crate) fn duplicate<const N: usize>(arguments: &[String]) -> io::Result<[File; N]> {
    if N == 0 || arguments.len() != N {
        return Err(io::Error::other("inherited descriptor count differs"));
    }
    let mut raw = Vec::with_capacity(N);
    for value in arguments {
        let fd = value
            .parse::<i32>()
            .map_err(|_| io::Error::other("invalid inherited descriptor"))?;
        if fd <= 2 || fd.to_string() != *value {
            return Err(io::Error::other("invalid inherited descriptor"));
        }
        if raw.contains(&fd) || unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
            return Err(io::Error::other(
                "duplicate or unavailable inherited descriptor",
            ));
        }
        raw.push(fd);
    }
    // Do not let an earlier duplicate occupy a supplied number. Every supplied
    // handle has also been checked before any flag change or allocation.
    let floor = raw
        .iter()
        .max()
        .and_then(|fd| fd.checked_add(1))
        .ok_or_else(|| io::Error::other("inherited descriptor range exhausted"))?;
    let mut files = Vec::with_capacity(N);
    for fd in raw {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, floor) };
        if owned < 0 {
            return Err(io::Error::last_os_error());
        }
        files.push(unsafe { File::from_raw_fd(owned) });
    }
    files
        .try_into()
        .map_err(|_| io::Error::other("inherited descriptor count differs"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::{fd::AsRawFd, unix::fs::MetadataExt};

    fn flags(file: &File) -> i32 {
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0);
        flags
    }

    #[test]
    fn invalid_arguments_leave_original_flags_and_ownership_unchanged() {
        let file = File::open("/dev/null").unwrap();
        let raw = file.as_raw_fd();
        assert_eq!(unsafe { libc::fcntl(raw, libc::F_SETFD, 0) }, 0);
        let valid = raw.to_string();
        for wrong in [
            "0".into(),
            "2".into(),
            "-1".into(),
            "+3".into(),
            format!("0{raw}"),
            "3 ".into(),
            "2147483648".into(),
            "".into(),
            valid.clone(),
        ] {
            assert!(duplicate::<2>(&[valid.clone(), wrong]).is_err());
            assert_eq!(flags(&file), 0);
        }
        assert!(duplicate::<2>(std::slice::from_ref(&valid)).is_err());
        assert!(duplicate::<0>(&[]).is_err());
        assert_eq!(flags(&file), 0);
    }

    #[test]
    fn unavailable_handle_is_rejected_before_duplication_or_flag_changes() {
        let file = File::open("/dev/null").unwrap();
        let raw = file.as_raw_fd();
        assert_eq!(unsafe { libc::fcntl(raw, libc::F_SETFD, 0) }, 0);
        // Above Linux's descriptor-table maximum, avoiding a close/reopen race
        // with other test threads and assumptions about the soft resource limit.
        let missing = i32::MAX;
        assert_eq!(unsafe { libc::fcntl(missing, libc::F_GETFD) }, -1);
        let error = duplicate::<2>(&[raw.to_string(), missing.to_string()])
            .err()
            .unwrap();
        assert!(error.to_string().contains("unavailable"));
        assert_eq!(flags(&file), 0);
    }

    #[test]
    fn owned_copies_close_on_exec_and_drop_without_closing_originals() {
        let originals = [
            File::open("/dev/null").unwrap(),
            File::open("/dev/zero").unwrap(),
        ];
        let raw = originals.each_ref().map(AsRawFd::as_raw_fd);
        for fd in raw {
            assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) }, 0);
        }
        let copies = duplicate::<2>(&raw.map(|fd| fd.to_string())).unwrap();
        for (original, copy) in originals.iter().zip(&copies) {
            assert!(copy.as_raw_fd() > *raw.iter().max().unwrap());
            assert_eq!(flags(original) & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
            assert_eq!(flags(copy) & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
            assert_eq!(
                original.metadata().unwrap().rdev(),
                copy.metadata().unwrap().rdev()
            );
        }
        drop(copies);
        for file in &originals {
            assert_eq!(flags(file) & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
        }
    }
}
