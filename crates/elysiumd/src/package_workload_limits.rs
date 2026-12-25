//! Original cgroup policy at admission. Identity-only stop/recovery stays usable
//! if these controls drift. Not a memory forecast or a physical reservation.
use std::{
    ffi::CStr,
    fs::File,
    io,
    os::fd::{AsRawFd, FromRawFd},
};

pub(crate) const PARENT: [(&CStr, &[u8]); 4] = [
    (c"pids.max", b"128"),
    (c"memory.max", b"536870912"),
    (c"memory.swap.max", b"0"),
    (c"cpu.max", b"20000 100000"),
];
pub(crate) const PAYLOAD: [(&CStr, &[u8]); 4] = [
    (c"pids.max", b"64"),
    (c"memory.max", b"268435456"),
    (c"memory.swap.max", b"0"),
    (c"cpu.max", b"100000 100000"),
];

pub(crate) fn payload_oci_resources() -> serde_json::Map<String, serde_json::Value> {
    let mut values = PAYLOAD
        .into_iter()
        .map(|(name, value)| {
            (
                name.to_str()
                    .expect("fixed control name is ASCII")
                    .to_owned(),
                serde_json::Value::String(
                    std::str::from_utf8(value)
                        .expect("fixed limit is ASCII")
                        .to_owned(),
                ),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    // Ujail applies this at payload creation, after the original worker's
    // setup. It is not a prerequisite for identity-only emergency cleanup.
    values.insert("memory.oom.group".to_owned(), "1".into());
    values
}

pub(crate) struct Pinned {
    files: [File; 4],
    payload: bool,
}
impl Pinned {
    /// Only original, separately verified cgroup directory handles. Keeping the
    /// four control FDs permits the final fork check without opening paths,
    /// allocating, seeking, or sharing a mutable descriptor read position.
    pub(crate) fn open(directory: &File, payload: bool) -> io::Result<Self> {
        let policy = if payload { PAYLOAD } else { PARENT };
        let open = |index: usize| {
            let fd = unsafe {
                libc::openat(
                    directory.as_raw_fd(),
                    policy[index].0.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(unsafe { File::from_raw_fd(fd) })
        };
        let value = Self {
            files: [open(0)?, open(1)?, open(2)?, open(3)?],
            payload,
        };
        value.verify()?;
        Ok(value)
    }
    pub(crate) fn verify(&self) -> io::Result<()> {
        let policy = if self.payload { PAYLOAD } else { PARENT };
        for (file, (_, expected)) in self.files.iter().zip(policy) {
            // A control may be changed after preparation but before spawn.
            // Fixed buffers/raw errors also keep this usable from pre_exec.
            let mut bytes = [0u8; 64];
            let mut n = 0usize;
            loop {
                if n == bytes.len() {
                    return Err(io::Error::from_raw_os_error(libc::EPERM));
                }
                let read = unsafe {
                    libc::pread(
                        file.as_raw_fd(),
                        bytes[n..].as_mut_ptr().cast(),
                        bytes.len() - n,
                        n as libc::off_t,
                    )
                };
                if read == 0 {
                    break;
                }
                if read > 0 {
                    n += read as usize;
                    continue;
                }
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
            if !matches_value(&bytes[..n], expected) {
                return Err(io::Error::from_raw_os_error(libc::EPERM));
            }
        }
        Ok(())
    }
}

fn matches_value(bytes: &[u8], expected: &[u8]) -> bool {
    // cgroup's kernel text adds one newline. Do not normalize "max", units,
    // extra tokens, embedded NUL, duplicate lines or a partially read prefix.
    bytes == expected || bytes.strip_suffix(b"\n") == Some(expected)
}

pub(crate) struct Admission {
    parent: Pinned,
    payload: Option<Pinned>,
}
impl Admission {
    pub(crate) fn open(parent: &File, payload: Option<&File>) -> io::Result<Self> {
        Ok(Self {
            parent: Pinned::open(parent, false)?,
            payload: payload.map(|file| Pinned::open(file, true)).transpose()?,
        })
    }
    pub(crate) fn verify(&self) -> io::Result<()> {
        self.parent.verify()?;
        if let Some(payload) = &self.payload {
            payload.verify()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::FileExt;
    fn control(bytes: &[u8]) -> File {
        let fd = unsafe { libc::memfd_create(c"cgroup-control-unit".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0);
        let file = unsafe { File::from_raw_fd(fd) };
        file.write_all_at(bytes, 0).unwrap();
        file
    }
    fn pinned(payload: bool) -> Pinned {
        let policy = if payload { PAYLOAD } else { PARENT };
        Pinned {
            files: policy.map(|(_, bytes)| control(bytes)),
            payload,
        }
    }
    #[test]
    fn kernel_control_text_requires_the_fixed_value_without_ambiguous_prefixes() {
        for (_, expected) in PARENT.into_iter().chain(PAYLOAD) {
            assert!(matches_value(expected, expected));
            assert!(matches_value(&[expected, b"\n"].concat(), expected));
            for suffix in [b"0".as_slice(), b"\n\n", b"\0", b" extra", b"\nmax"] {
                assert!(!matches_value(&[expected, suffix].concat(), expected));
            }
            assert!(!matches_value(b"max\n", expected));
            assert!(!matches_value(b"", expected));
        }
    }
    #[test]
    fn pinned_reads_recheck_changes_without_advancing_or_resetting_shared_offsets() {
        use std::io::{Seek, SeekFrom};
        for payload in [false, true] {
            let value = pinned(payload);
            value.verify().unwrap();
            for (index, file) in value.files.iter().enumerate() {
                let original = if payload {
                    PAYLOAD[index].1
                } else {
                    PARENT[index].1
                };
                let mut shared = file.try_clone().unwrap();
                shared.seek(SeekFrom::Start(2)).unwrap();
                value.verify().unwrap();
                assert_eq!(shared.stream_position().unwrap(), 2);
                file.set_len(0).unwrap();
                file.write_all_at(b"max\n", 0).unwrap();
                assert_eq!(
                    value.verify().unwrap_err().raw_os_error(),
                    Some(libc::EPERM)
                );
                file.set_len(0).unwrap();
                file.write_all_at(original, 0).unwrap();
                value.verify().unwrap();
            }
        }
    }
    #[test]
    fn one_changed_parent_or_payload_control_refuses_the_whole_admission() {
        let value = Admission {
            parent: pinned(false),
            payload: Some(pinned(true)),
        };
        value.verify().unwrap();
        value.payload.as_ref().unwrap().files[1]
            .write_all_at(b"9", 0)
            .unwrap();
        assert!(value.verify().is_err());
        let value = Admission {
            parent: pinned(false),
            payload: None,
        };
        value.verify().unwrap();
        value.parent.files[3].write_all_at(b"9", 0).unwrap();
        assert!(value.verify().is_err());
    }
}
