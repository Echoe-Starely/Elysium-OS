//! Rechecked headroom for known future execution data plus a fixed operating
//! floor. This is not a complete heap/metadata forecast or physical reservation.
//! Original identity-only stop/recovery must never depend on this admission.
#[path = "package_preparation_memory.rs"]
pub(crate) mod preparation;
use std::{
    ffi::CStr,
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
};

const PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;
const OPERATING_FLOOR: u64 = 64 * 1024 * 1024;
pub(crate) const REQUIRED_BYTES: u64 = PAYLOAD_BYTES
    + crate::package_candidate_inputs::DATA_CAPACITY
    + crate::package_candidate_runtime::DATA_CAPACITY
    + crate::package_candidate_bundle::LAUNCHER_DATA_CAPACITY
    + OPERATING_FLOOR;

fn invalid() -> io::Error {
    io::Error::from_raw_os_error(libc::EINVAL)
}
fn short() -> io::Error {
    io::Error::from_raw_os_error(libc::ENOMEM)
}
fn open(directory: &File, name: &CStr, is_directory: bool) -> io::Result<File> {
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | libc::O_CLOEXEC
                | if is_directory { libc::O_DIRECTORY } else { 0 },
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn same(a: &File, b: &File) -> io::Result<bool> {
    let a = a.metadata()?;
    let b = b.metadata()?;
    Ok((a.dev(), a.ino()) == (b.dev(), b.ino()))
}
fn trusted(file: &File, magic: i128, directory: bool) -> io::Result<()> {
    let m = file.metadata()?;
    let mut s = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(file.as_raw_fd(), s.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if m.uid() != 0
        || (directory && (!m.is_dir() || m.mode() & 0o022 != 0))
        || i128::from(unsafe { s.assume_init() }.f_type) != magic
    {
        return Err(invalid());
    }
    Ok(())
}
// Fixed buffer, positional reads, complete EOF and no shared seek position.
fn read<'a>(file: &File, buffer: &'a mut [u8]) -> io::Result<&'a [u8]> {
    let mut at = 0;
    loop {
        if at == buffer.len() {
            return Err(invalid());
        }
        let n = unsafe {
            libc::pread(
                file.as_raw_fd(),
                buffer[at..].as_mut_ptr().cast(),
                buffer.len() - at,
                at as libc::off_t,
            )
        };
        if n == 0 {
            return Ok(&buffer[..at]);
        }
        if n > 0 {
            at += n as usize;
            continue;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}
fn number(bytes: &[u8]) -> io::Result<u64> {
    if bytes.is_empty() || bytes.len() > 20 {
        return Err(invalid());
    }
    bytes.iter().try_fold(0u64, |n, b| {
        if !b.is_ascii_digit() {
            return Err(invalid());
        }
        n.checked_mul(10)
            .and_then(|n| n.checked_add(u64::from(b - b'0')))
            .ok_or_else(invalid)
    })
}
fn text(bytes: &[u8]) -> &[u8] {
    bytes.strip_suffix(b"\n").unwrap_or(bytes)
}
fn headroom(current: &[u8], maximum: &[u8], required: u64) -> io::Result<()> {
    let current = number(text(current))?;
    let maximum = text(maximum);
    if maximum == b"max" {
        return Ok(());
    }
    if number(maximum)?
        .checked_sub(current)
        .is_none_or(|n| n < required)
    {
        return Err(short());
    }
    Ok(())
}
fn available(bytes: &[u8]) -> io::Result<u64> {
    let mut found = None;
    for line in bytes.split(|b| *b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"MemAvailable:") {
            if found.is_some() {
                return Err(invalid());
            }
            let mut words = rest
                .split(|b| b.is_ascii_whitespace())
                .filter(|w| !w.is_empty());
            let n = number(words.next().ok_or_else(invalid)?)?;
            if words.next() != Some(b"kB".as_slice()) || words.next().is_some() {
                return Err(invalid());
            }
            found = Some(n.checked_mul(1024).ok_or_else(invalid)?);
        }
    }
    found.ok_or_else(invalid)
}
struct Group {
    current: File,
    maximum: File,
    original_parent: bool,
}
impl Group {
    fn open(directory: &File, original_parent: bool) -> io::Result<Self> {
        trusted(directory, 0x63677270, true)?;
        Ok(Self {
            current: open(directory, c"memory.current", false)?,
            maximum: open(directory, c"memory.max", false)?,
            original_parent,
        })
    }
    fn verify(&self) -> io::Result<()> {
        self.verify_demand(REQUIRED_BYTES)
    }
    fn verify_demand(&self, required: u64) -> io::Result<()> {
        let mut current = [0u8; 64];
        let mut maximum = [0u8; 64];
        let current = read(&self.current, &mut current)?;
        let maximum = read(&self.maximum, &mut maximum)?;
        if self.original_parent && text(maximum) != super::limits::PARENT[1].1 {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        headroom(current, maximum, required)
    }
}
pub(crate) struct Admission {
    groups: [Group; 2],
    meminfo: File,
}
impl Admission {
    /// Caller must have verified the original owned run handle. Its only
    /// ancestors are the fixed service and host cgroup root, checked here.
    pub(crate) fn open(parent: &File) -> io::Result<Self> {
        trusted(parent, 0x63677270, true)?;
        let service = open(parent, c"..", true)?;
        let root = open(&service, c"..", true)?;
        let host = File::open("/sys/fs/cgroup")?;
        trusted(&root, 0x63677270, true)?;
        if !same(&root, &host)? || !same(&service, &open(&host, c"elysium-packages", true)?)? {
            return Err(invalid());
        }
        let meminfo = File::open("/proc/meminfo")?;
        trusted(&meminfo, 0x9fa0, false)?;
        let value = Self {
            groups: [Group::open(parent, true)?, Group::open(&service, false)?],
            meminfo,
        };
        value.verify()?;
        Ok(value)
    }
    /// Reused immediately before fork membership / private copies. Only raw
    /// reads and stack buffers: safe for the single-threaded worker pre_exec.
    pub(crate) fn verify(&self) -> io::Result<()> {
        for group in &self.groups {
            group.verify()?;
        }
        let mut bytes = [0u8; 16384];
        if available(read(&self.meminfo, &mut bytes)?)? < REQUIRED_BYTES {
            return Err(short());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Seek, SeekFrom},
        os::unix::fs::FileExt,
    };
    fn control(bytes: &[u8]) -> File {
        let fd =
            unsafe { libc::memfd_create(c"memory-admission-unit".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0);
        let file = unsafe { File::from_raw_fd(fd) };
        file.write_all_at(bytes, 0).unwrap();
        file
    }
    fn snapshot() -> Admission {
        Admission {
            groups: [
                Group {
                    current: control(b"0\n"),
                    maximum: control(b"536870912\n"),
                    original_parent: true,
                },
                Group {
                    current: control(b"0"),
                    maximum: control(b"max\n"),
                    original_parent: false,
                },
            ],
            meminfo: control(b"MemTotal: 2000000 kB\nMemAvailable: 1000000 kB\n"),
        }
    }
    fn replace(file: &File, bytes: &[u8]) {
        file.set_len(0).unwrap();
        file.write_all_at(bytes, 0).unwrap();
    }
    #[test]
    fn known_future_data_uses_original_capacities_and_explicit_nonproof_floor() {
        assert_eq!(REQUIRED_BYTES, 379 * 1024 * 1024);
        assert_eq!(
            super::super::limits::PAYLOAD[1].1,
            PAYLOAD_BYTES.to_string().as_bytes()
        );
        assert!(headroom(b"139460608", b"536870912", REQUIRED_BYTES).is_ok());
        assert_eq!(
            headroom(b"139460609", b"536870912", REQUIRED_BYTES)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOMEM)
        );
    }
    #[test]
    fn snapshot_refuses_parent_ancestor_and_system_pressure_independently() {
        let s = snapshot();
        s.verify().unwrap();
        for index in 0..2 {
            replace(&s.groups[index].maximum, b"536870912");
            replace(&s.groups[index].current, b"201326592");
            assert_eq!(s.verify().unwrap_err().raw_os_error(), Some(libc::ENOMEM));
            replace(&s.groups[index].current, b"0");
            s.verify().unwrap();
        }
        replace(&s.meminfo, b"MemAvailable: 388095 kB\n");
        assert_eq!(s.verify().unwrap_err().raw_os_error(), Some(libc::ENOMEM));
        replace(&s.meminfo, b"MemAvailable: 388096 kB\n");
        s.verify().unwrap();
    }
    #[test]
    fn malformed_kernel_text_and_overflow_never_turn_into_unlimited_memory() {
        for bad in [
            b"".as_slice(),
            b"+1",
            b"-1",
            b"1\n\n",
            b"1 extra",
            b"18446744073709551616",
            b"max\0",
        ] {
            assert!(headroom(b"0", bad, 1).is_err());
            assert!(headroom(bad, b"max", 1).is_err());
        }
        for bad in [
            b"MemFree: 1000000 kB\n".as_slice(),
            b"MemAvailable: 1000000 MB\n",
            b"MemAvailable: 1000000 kB extra\n",
            b"MemAvailable: 1 kB\nMemAvailable: 2 kB\n",
            b"MemAvailable: 18446744073709551615 kB\n",
        ] {
            assert!(available(bad).is_err());
        }
        assert!(headroom(b"536870913", b"536870912", 0).is_err());
    }
    #[test]
    fn late_checks_preserve_shared_offsets_and_detect_growth_or_truncation() {
        let s = snapshot();
        let mut shared = s.groups[0].current.try_clone().unwrap();
        shared.seek(SeekFrom::Start(1)).unwrap();
        for _ in 0..8 {
            s.verify().unwrap();
        }
        assert_eq!(shared.stream_position().unwrap(), 1);
        replace(&s.groups[0].current, b"201326592\n");
        assert!(s.verify().is_err());
        replace(&s.groups[0].current, b"");
        assert!(s.verify().is_err());
        replace(&s.groups[0].current, &[b'0'; 64]);
        assert!(s.verify().is_err());
        replace(&s.groups[0].current, b"0");
        replace(&s.groups[0].maximum, b"max\n");
        assert_eq!(s.verify().unwrap_err().raw_os_error(), Some(libc::EPERM));
    }
}
