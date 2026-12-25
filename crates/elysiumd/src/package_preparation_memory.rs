//! Current-process preparation costs before an owned execution group exists.
//! Kernel membership selects the hierarchy; callers supply no cgroup path or
//! policy. Known source/heap/sealed data plus an operating floor, not full RAM.
use super::{Group, OPERATING_FLOOR, available, invalid, open, read, trusted};
use std::{ffi::CStr, fs::File, io, os::unix::fs::MetadataExt};
const LEVELS: usize = 64;
const MEMBERSHIP_BYTES: usize = 4097;
pub(crate) const COMPRESSED_READER_BYTES: usize = 8192;
pub(crate) const STREAM_READER_BYTES: usize = 8192;
// Known peak request components of the digest-only native tree snapshot, from
// PACKAGE_METADATA_STREAMING_ERROR_COMPONENT.md. This includes directory-only
// metadata; per-body admission alone cannot cover it. Not a physical RAM bound.
const NATIVE_SNAPSHOT_REQUEST_BYTES: u64 = 83_073_417;
#[derive(Debug, PartialEq, Eq)]
struct Demand {
    initial: u64,
    after_read: u64,
}
impl Demand {
    fn native_snapshot(page: u64) -> io::Result<Self> {
        let initial = Self::rounded(NATIVE_SNAPSHOT_REQUEST_BYTES, page)?
            .checked_add(Self::rounded(STREAM_READER_BYTES as u64, page)?)
            .and_then(|n| n.checked_add(OPERATING_FLOOR))
            .ok_or_else(invalid)?;
        Ok(Self {
            initial,
            after_read: OPERATING_FLOOR,
        })
    }
    fn rounded(bytes: u64, page: u64) -> io::Result<u64> {
        if !(4096..=65536).contains(&page) || !page.is_power_of_two() {
            return Err(invalid());
        }
        Ok(bytes.checked_add(page - 1).ok_or_else(invalid)? / page * page)
    }
    // Fresh three-copy branch remains a historical unit-test comparison only.
    // Fresh captures stream; Runtime also admits observed source cache layers.
    // Receive passes false and does not acquire new-source permission.
    fn runtime(bytes: u64, fresh: bool, page: u64) -> io::Result<Self> {
        if !(64..=crate::package_candidate_runtime::MAX_BYTES).contains(&bytes) {
            return Err(invalid());
        }
        let rounded = Self::rounded(bytes, page)?;
        // Fresh capture: cold source + heap + new seal. Receive: only the
        // existing sealed source pages; a read-only view creates no heap copy.
        // Do not subtract unproven cache reclamation from kernel accounting.
        let initial = rounded
            .checked_mul(if fresh { 3 } else { 1 })
            .and_then(|n| n.checked_add(OPERATING_FLOOR))
            .ok_or_else(invalid)?;
        let after_read = OPERATING_FLOOR
            .checked_add(if fresh { rounded } else { 0 })
            .ok_or_else(invalid)?;
        Ok(Self {
            initial,
            after_read,
        })
    }
    fn text(bytes: u64, page: u64) -> io::Result<Self> {
        if bytes > 32 * 1024 * 1024 {
            return Err(invalid());
        }
        // Cold source pages and the new heap copy; no sealed text copy exists.
        let initial = Self::rounded(bytes, page)?
            .checked_mul(2)
            .and_then(|n| n.checked_add(OPERATING_FLOOR))
            .ok_or_else(invalid)?;
        Ok(Self {
            initial,
            after_read: OPERATING_FLOOR,
        })
    }
    fn streamed_source(bytes: u64, page: u64) -> io::Result<Self> {
        if bytes > 32 * 1024 * 1024 {
            return Err(invalid());
        }
        // Cold source and new sealed pages coexist during fixed-buffer copying.
        // No complete heap copy; do not subtract unproven cache reclamation.
        let scratch = Self::rounded(STREAM_READER_BYTES as u64, page)?;
        let initial = Self::rounded(bytes, page)?
            .checked_mul(2)
            .and_then(|n| n.checked_add(scratch))
            .and_then(|n| n.checked_add(OPERATING_FLOOR))
            .ok_or_else(invalid)?;
        Ok(Self {
            initial,
            after_read: OPERATING_FLOOR,
        })
    }
    fn text_source(bytes: u64, cache_copies: u64, page: u64) -> io::Result<Self> {
        if !(1..=2).contains(&cache_copies) {
            return Err(invalid());
        }
        let mut demand = Self::text(bytes, page)?;
        let outer = Self::rounded(bytes, page)?
            .checked_mul(cache_copies - 1)
            .ok_or_else(invalid)?;
        let scratch = Self::rounded(STREAM_READER_BYTES as u64, page)?;
        demand.initial = demand
            .initial
            .checked_add(outer)
            .and_then(|n| n.checked_add(scratch))
            .ok_or_else(invalid)?;
        Ok(demand)
    }
    fn runtime_source(bytes: u64, cache_copies: u64, page: u64) -> io::Result<Self> {
        if !(64..=crate::package_candidate_runtime::MAX_BYTES).contains(&bytes)
            || !(1..=2).contains(&cache_copies)
        {
            return Err(invalid());
        }
        // Keep the original streamed source + seal + scratch, adding only the
        // directly observed outer cache. Other streamed-source callers retain
        // their original demand until their own inputs have been evaluated.
        let mut demand = Self::streamed_source(bytes, page)?;
        demand.initial = Self::rounded(bytes, page)?
            .checked_mul(cache_copies - 1)
            .and_then(|n| n.checked_add(demand.initial))
            .ok_or_else(invalid)?;
        Ok(demand)
    }
    fn inputs_source(bytes: u64, cache_copies: u64, page: u64) -> io::Result<Self> {
        if !(1..=2).contains(&cache_copies) {
            return Err(invalid());
        }
        // Original streamed limit includes empty files and at most 32MiB.
        // No bulk heap copy; admit visible source caches and the new seal.
        let mut demand = Self::streamed_source(bytes, page)?;
        demand.initial = Self::rounded(bytes, page)?
            .checked_mul(cache_copies - 1)
            .and_then(|n| n.checked_add(demand.initial))
            .ok_or_else(invalid)?;
        Ok(demand)
    }
    fn compressed_source(bytes: u64, cache_copies: u64, page: u64) -> io::Result<Self> {
        if !(1..=2).contains(&cache_copies) {
            return Err(invalid());
        }
        // The original compressed allowance already includes its fixed reader.
        // Decoder, indexes and kernel objects are not a complete physical bound.
        let mut demand = Self::compressed(bytes, page)?;
        demand.initial = Self::rounded(bytes, page)?
            .checked_mul(cache_copies - 1)
            .and_then(|n| n.checked_add(demand.initial))
            .ok_or_else(invalid)?;
        Ok(demand)
    }
    fn backup_source(bytes: u64, cache_copies: u64, page: u64) -> io::Result<Self> {
        if bytes > 16 * 1024 * 1024 || !(1..=2).contains(&cache_copies) {
            return Err(invalid());
        }
        // Keep the conservative heap allowance even for a digest-only read.
        // Existing source pages/bodies are already in current. Do not subtract
        // presumed cache residency or reclaim from the upcoming read's cost.
        let scratch = Self::rounded(STREAM_READER_BYTES as u64, page)?;
        let initial = Self::rounded(bytes, page)?
            .checked_mul(cache_copies + 1)
            .and_then(|n| n.checked_add(scratch))
            .and_then(|n| n.checked_add(OPERATING_FLOOR))
            .ok_or_else(invalid)?;
        Ok(Self {
            initial,
            after_read: OPERATING_FLOOR,
        })
    }
    fn file_output(bytes: u64, copies: u64, page: u64) -> io::Result<Self> {
        if bytes > 16 * 1024 * 1024 || !(1..=2).contains(&copies) {
            return Err(invalid());
        }
        // Already held bodies/source pages belong to current accounting. Only
        // the upcoming file and its observed single buffered backing are new.
        let scratch = Self::rounded(STREAM_READER_BYTES as u64, page)?;
        let initial = Self::rounded(bytes, page)?
            .checked_mul(copies)
            .and_then(|n| n.checked_add(scratch))
            .and_then(|n| n.checked_add(OPERATING_FLOOR))
            .ok_or_else(invalid)?;
        Ok(Self {
            initial,
            after_read: OPERATING_FLOOR,
        })
    }
    fn compressed(bytes: u64, page: u64) -> io::Result<Self> {
        if bytes > 16 * 1024 * 1024 {
            return Err(invalid());
        }
        // The compressed Vec no longer exists. Charge only cold source pages
        // and the fixed reader heap; decoder/metadata remain outside this model.
        let initial = Self::rounded(bytes, page)?
            .checked_add(Self::rounded(COMPRESSED_READER_BYTES as u64, page)?)
            .and_then(|n| n.checked_add(OPERATING_FLOOR))
            .ok_or_else(invalid)?;
        Ok(Self {
            initial,
            after_read: OPERATING_FLOOR,
        })
    }
}
fn membership(bytes: &[u8]) -> io::Result<&[u8]> {
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let path = bytes.strip_prefix(b"0::/").ok_or_else(invalid)?;
    if path.is_empty() {
        return Ok(path);
    }
    let mut levels = 0;
    for component in path.split(|b| *b == b'/') {
        levels += 1;
        if levels > LEVELS
            || component.is_empty()
            || component == b"."
            || component == b".."
            || component.len() > 255
            || component.iter().any(|b| matches!(b, 0 | b'\n' | b'\r'))
        {
            return Err(invalid());
        }
    }
    Ok(path)
}
fn optional_group(directory: &File, host_root: bool) -> io::Result<Option<Group>> {
    trusted(directory, 0x63677270, true)?;
    let maximum = match open(directory, c"memory.max", false) {
        Ok(file) => file,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
            // Host cgroup2 root has no memory.max. Below root, skip only a
            // genuinely disabled memory controller (both interface files absent).
            if host_root {
                return Ok(None);
            }
            return match open(directory, c"memory.current", false) {
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
                Err(e) => Err(e),
                Ok(_) => Err(invalid()),
            };
        }
        Err(e) => return Err(e),
    };
    Ok(Some(Group {
        maximum,
        current: open(directory, c"memory.current", false)?,
        original_parent: false,
    }))
}
pub(crate) struct Capture {
    pid: libc::pid_t,
    member: File,
    original: [u8; MEMBERSHIP_BYTES],
    original_len: usize,
    groups: [Option<Group>; LEVELS + 1],
    meminfo: File,
    demand: Demand,
}
impl Capture {
    pub(crate) fn native_snapshot() -> io::Result<Self> {
        Self::open(Demand::native_snapshot(Self::page()?)?)
    }
    pub(crate) fn receive(bytes: u64) -> io::Result<Self> {
        Self::open(Demand::runtime(bytes, false, Self::page()?)?)
    }
    pub(crate) fn text(bytes: u64, cache_copies: u64) -> io::Result<Self> {
        Self::open(Demand::text_source(bytes, cache_copies, Self::page()?)?)
    }
    pub(crate) fn snapshot_source(bytes: u64, cache_copies: u64) -> io::Result<Self> {
        // Same streamed 0..32MiB source/seal/scratch cost already covered for Inputs.
        Self::open(Demand::inputs_source(bytes, cache_copies, Self::page()?)?)
    }
    pub(crate) fn runtime_source(bytes: u64, cache_copies: u64) -> io::Result<Self> {
        Self::open(Demand::runtime_source(bytes, cache_copies, Self::page()?)?)
    }
    // Hold the observation once for the collection, but observe current limits
    // and membership again before each file. This reserves no physical memory.
    pub(crate) fn inputs() -> io::Result<Self> {
        Self::open(Demand::inputs_source(0, 1, Self::page()?)?)
    }
    pub(crate) fn before_input_source(&self, bytes: u64, cache_copies: u64) -> io::Result<()> {
        self.verify(Demand::inputs_source(bytes, cache_copies, Self::page()?)?.initial)
    }
    pub(crate) fn compressed(bytes: u64, cache_copies: u64) -> io::Result<Self> {
        Self::open(Demand::compressed_source(
            bytes,
            cache_copies,
            Self::page()?,
        )?)
    }
    pub(crate) fn publication() -> io::Result<Self> {
        Self::open(Demand::file_output(0, 1, Self::page()?)?)
    }
    pub(crate) fn backup_source(bytes: u64, cache_copies: u64) -> io::Result<Self> {
        Self::open(Demand::backup_source(bytes, cache_copies, Self::page()?)?)
    }
    pub(crate) fn before_backup_source(&self, bytes: u64, cache_copies: u64) -> io::Result<()> {
        Self::verify_host_namespace()?;
        self.verify(Demand::backup_source(bytes, cache_copies, Self::page()?)?.initial)
    }
    pub(crate) fn before_file_output(&self, bytes: u64, copies: u64) -> io::Result<()> {
        self.verify(Demand::file_output(bytes, copies, Self::page()?)?.initial)
    }
    fn page() -> io::Result<u64> {
        u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).map_err(|_| invalid())
    }
    fn verify_host_namespace() -> io::Result<()> {
        if std::fs::metadata("/proc/self/ns/cgroup")?.ino()
            != std::fs::metadata("/proc/1/ns/cgroup")?.ino()
        {
            return Err(invalid());
        }
        Ok(())
    }
    fn open(demand: Demand) -> io::Result<Self> {
        Self::verify_host_namespace()?;
        let member = File::open("/proc/self/cgroup")?;
        trusted(&member, 0x9fa0, false)?;
        let mut original = [0u8; MEMBERSHIP_BYTES];
        let observed = read(&member, &mut original)?;
        let original_len = observed.len();
        let path = membership(observed)?;
        let mut directory = File::open("/sys/fs/cgroup")?;
        trusted(&directory, 0x63677270, true)?;
        let mut groups = std::array::from_fn(|_| None);
        groups[0] = optional_group(&directory, true)?;
        if !path.is_empty() {
            for (index, component) in path.split(|b| *b == b'/').enumerate() {
                let mut name = [0u8; 256];
                name[..component.len()].copy_from_slice(component);
                let name = CStr::from_bytes_with_nul(&name[..component.len() + 1])
                    .map_err(|_| invalid())?;
                directory = open(&directory, name, true)?;
                groups[index + 1] = optional_group(&directory, false)?;
            }
        }
        let meminfo = File::open("/proc/meminfo")?;
        trusted(&meminfo, 0x9fa0, false)?;
        let value = Self {
            pid: unsafe { libc::getpid() },
            member,
            original,
            original_len,
            groups,
            meminfo,
            demand,
        };
        value.verify(value.demand.initial)?;
        Ok(value)
    }
    fn verify(&self, required: u64) -> io::Result<()> {
        if unsafe { libc::getpid() } != self.pid {
            return Err(invalid());
        }
        let mut current = [0u8; MEMBERSHIP_BYTES];
        if read(&self.member, &mut current)? != &self.original[..self.original_len] {
            return Err(invalid());
        }
        for group in self.groups.iter().flatten() {
            group.verify_demand(required)?;
        }
        let mut bytes = [0u8; 16384];
        if available(read(&self.meminfo, &mut bytes)?)? < required {
            return Err(super::short());
        }
        Ok(())
    }
    // The heap and cold source now exist in kernel accounting. Only a fresh
    // sealed destination remains to be allocated; do not demand three copies again.
    pub(crate) fn after_read(&self) -> io::Result<()> {
        self.verify(self.demand.after_read)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::FileExt,
    };
    fn control(bytes: &[u8]) -> File {
        let fd =
            unsafe { libc::memfd_create(c"preparation-memory-unit".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0);
        let file = unsafe { File::from_raw_fd(fd) };
        file.write_all_at(bytes, 0).unwrap();
        file
    }
    fn snapshot() -> Capture {
        let member = control(b"0::/service/preparation\n");
        let mut original = [0u8; MEMBERSHIP_BYTES];
        let n = read(&member, &mut original).unwrap().len();
        let mut groups = std::array::from_fn(|_| None);
        groups[0] = Some(Group {
            current: control(b"0"),
            maximum: control(b"max"),
            original_parent: false,
        });
        groups[1] = Some(Group {
            current: control(b"1048576"),
            maximum: control(b"134217728"),
            original_parent: false,
        });
        Capture {
            pid: unsafe { libc::getpid() },
            member,
            original,
            original_len: n,
            groups,
            meminfo: control(b"MemAvailable: 1000000 kB\n"),
            demand: Demand::runtime(8388608, true, 4096).unwrap(),
        }
    }
    #[test]
    fn native_snapshot_admits_metadata_before_collection_and_rechecks_held_limits() {
        for (page, initial) in [(4096, 150_192_128), (65536, 150_274_048)] {
            let demand = Demand::native_snapshot(page).unwrap();
            assert_eq!(demand.initial, initial);
            assert_eq!(demand.after_read, 67_108_864);
        }
        for page in [0, 2048, 6000, 131072, u64::MAX] {
            assert!(Demand::native_snapshot(page).is_err());
        }
        let mut value = snapshot();
        value.demand = Demand::native_snapshot(4096).unwrap();
        value.groups[1].as_mut().unwrap().maximum = control(b"71303168");
        value.groups[1].as_mut().unwrap().current = control(b"290816");
        // The old empty-body allowance passes the same initial state; the
        // directory-only metadata allowance must refuse before collecting it.
        value
            .verify(Demand::backup_source(0, 1, 4096).unwrap().initial)
            .unwrap();
        assert_eq!(
            value
                .verify(value.demand.initial)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOMEM)
        );
        value.groups[1].as_mut().unwrap().maximum = control(b"167772160");
        value.verify(value.demand.initial).unwrap();
        value.groups[1].as_mut().unwrap().current = control(b"100663296");
        value.after_read().unwrap();
        value.groups[1].as_mut().unwrap().current = control(b"100663297");
        assert_eq!(
            value.after_read().unwrap_err().raw_os_error(),
            Some(libc::ENOMEM)
        );
        value.groups[1].as_mut().unwrap().current = control(b"0");
        value.member = control(b"0::/changed\n");
        assert_eq!(
            value.after_read().unwrap_err().raw_os_error(),
            Some(libc::EINVAL)
        );
    }
    #[test]
    fn inputs_source_reuses_held_ancestor_observation_and_admits_known_pages_per_file() {
        for page in [4096u64, 65536] {
            for bytes in [0u64, 1, 4097, 32505856, 33554432] {
                for copies in [1u64, 2] {
                    let demand = Demand::inputs_source(bytes, copies, page).unwrap();
                    assert_eq!(
                        demand.initial,
                        bytes.div_ceil(page) * page * (copies + 1)
                            + (STREAM_READER_BYTES as u64).div_ceil(page) * page
                            + OPERATING_FLOOR
                    );
                    assert_eq!(demand.after_read, OPERATING_FLOOR);
                    assert_eq!(
                        demand.initial - Demand::streamed_source(bytes, page).unwrap().initial,
                        bytes.div_ceil(page) * page * (copies - 1)
                    );
                }
            }
        }
        for (bytes, copies, page) in [
            (33554433, 1, 4096),
            (0, 0, 4096),
            (1, 3, 4096),
            (1, 1, 0),
            (1, 1, 6000),
            (u64::MAX, 2, 4096),
        ] {
            assert!(Demand::inputs_source(bytes, copies, page).is_err());
        }
        let mut value = snapshot();
        value.demand = Demand::inputs_source(0, 1, 4096).unwrap();
        value.groups[1].as_mut().unwrap().maximum = control(b"157286400");
        value.groups[1].as_mut().unwrap().current = control(b"2097152");
        value.verify(value.demand.initial).unwrap();
        assert_eq!(
            value
                .before_input_source(32505856, 2)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOMEM)
        );
        value.groups[1].as_mut().unwrap().maximum = control(b"167772160");
        value.before_input_source(32505856, 2).unwrap();
        value.groups[1].as_mut().unwrap().current = control(b"100663296");
        value.after_read().unwrap();
        assert_eq!(
            value.before_input_source(1, 2).unwrap_err().raw_os_error(),
            Some(libc::ENOMEM)
        );
        value.groups[1].as_mut().unwrap().current = control(b"100663297");
        assert_eq!(
            value.after_read().unwrap_err().raw_os_error(),
            Some(libc::ENOMEM)
        );
        value.groups[1].as_mut().unwrap().maximum = control(b"268435456");
        value.groups[1].as_mut().unwrap().current = control(b"2097152");
        value.before_input_source(32505856, 2).unwrap();
        value.member = control(b"0::/changed\n");
        assert_eq!(
            value.before_input_source(1, 1).unwrap_err().raw_os_error(),
            Some(libc::EINVAL)
        );
    }
    #[test]
    fn runtime_source_admits_known_layers_before_sealing_without_changing_shared_streams() {
        for page in [4096u64, 65536] {
            for bytes in [64u64, 65, 4097, 8388608] {
                let original = Demand::streamed_source(bytes, page).unwrap();
                for copies in [1u64, 2] {
                    let demand = Demand::runtime_source(bytes, copies, page).unwrap();
                    assert_eq!(
                        demand.initial,
                        bytes.div_ceil(page) * page * (copies + 1)
                            + (STREAM_READER_BYTES as u64).div_ceil(page) * page
                            + OPERATING_FLOOR
                    );
                    assert_eq!(demand.after_read, OPERATING_FLOOR);
                    assert_eq!(
                        demand.initial - original.initial,
                        bytes.div_ceil(page) * page * (copies - 1)
                    );
                }
            }
        }
        for (bytes, copies, page) in [
            (0, 1, 4096),
            (63, 1, 4096),
            (8388609, 1, 4096),
            (64, 0, 4096),
            (64, 3, 4096),
            (64, 1, 6000),
            (u64::MAX, 2, 4096),
        ] {
            assert!(Demand::runtime_source(bytes, copies, page).is_err());
        }
        let mut value = snapshot();
        value.groups[1].as_mut().unwrap().current = control(b"2097152");
        for limit in [b"88080384", b"92274688"] {
            value.groups[1].as_mut().unwrap().maximum = control(limit);
            value.demand = Demand::streamed_source(8388608, 4096).unwrap();
            value.verify(value.demand.initial).unwrap();
            value.demand = Demand::runtime_source(8388608, 2, 4096).unwrap();
            assert_eq!(
                value
                    .verify(value.demand.initial)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ENOMEM)
            );
        }
        value.groups[1].as_mut().unwrap().maximum = control(b"134217728");
        value.verify(value.demand.initial).unwrap();
        value.groups[1].as_mut().unwrap().current = control(b"67108864");
        value.after_read().unwrap();
        value.groups[1].as_mut().unwrap().current = control(b"67108865");
        assert_eq!(
            value.after_read().unwrap_err().raw_os_error(),
            Some(libc::ENOMEM)
        );
        value.groups[1].as_mut().unwrap().current = control(b"0");
        value.member = control(b"0::/changed\n");
        assert_eq!(
            value
                .verify(value.demand.initial)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
    }
    #[test]
    fn policy_sources_keep_text_heap_and_stream_reader_and_refuse_known_loop_cost_before_read() {
        for page in [4096u64, 65536] {
            for bytes in [0u64, 1, 4097, 16777216, 33554432] {
                for copies in [1u64, 2] {
                    let demand = Demand::text_source(bytes, copies, page).unwrap();
                    assert_eq!(
                        demand.initial,
                        bytes.div_ceil(page) * page * (copies + 1)
                            + (STREAM_READER_BYTES as u64).div_ceil(page) * page
                            + OPERATING_FLOOR
                    );
                    assert_eq!(demand.after_read, OPERATING_FLOOR);
                    assert!(demand.initial >= Demand::text(bytes, page).unwrap().initial);
                    if bytes <= 16777216 {
                        let stream = Demand::compressed_source(bytes, copies, page).unwrap();
                        assert_eq!(
                            stream.initial,
                            bytes.div_ceil(page) * page * copies
                                + (COMPRESSED_READER_BYTES as u64).div_ceil(page) * page
                                + OPERATING_FLOOR
                        );
                        assert_eq!(stream.after_read, OPERATING_FLOOR);
                        assert!(stream.initial >= Demand::compressed(bytes, page).unwrap().initial);
                    }
                }
            }
        }
        for (bytes, copies, page) in [
            (33554433, 1, 4096),
            (0, 0, 4096),
            (1, 3, 4096),
            (1, 1, 6000),
            (u64::MAX, 2, 4096),
        ] {
            assert!(Demand::text_source(bytes, copies, page).is_err());
        }
        for (bytes, copies, page) in [
            (16777217, 1, 4096),
            (0, 0, 4096),
            (1, 3, 4096),
            (1, 1, 6000),
            (u64::MAX, 2, 4096),
        ] {
            assert!(Demand::compressed_source(bytes, copies, page).is_err());
        }
        let mut value = snapshot();
        value.groups[1].as_mut().unwrap().maximum = control(b"150994944");
        value.groups[1].as_mut().unwrap().current = control(b"4194304");
        value.demand = Demand::text_source(33554432, 1, 4096).unwrap();
        value.verify(value.demand.initial).unwrap();
        value.demand = Demand::text_source(33554432, 2, 4096).unwrap();
        assert_eq!(
            value
                .verify(value.demand.initial)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOMEM)
        );
        value.groups[1].as_mut().unwrap().maximum = control(b"167772160");
        assert_eq!(
            value
                .verify(value.demand.initial)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOMEM)
        );
        value.groups[1].as_mut().unwrap().maximum = control(b"402653184");
        value.verify(value.demand.initial).unwrap();
        value.groups[1].as_mut().unwrap().current = control(b"335544321");
        assert_eq!(
            value.after_read().unwrap_err().raw_os_error(),
            Some(libc::ENOMEM)
        );
        value.groups[1].as_mut().unwrap().current = control(b"0");
        value.member = control(b"0::/changed\n");
        assert_eq!(
            value
                .verify(value.demand.initial)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
    }
    #[test]
    fn backup_source_checks_known_cache_layers_before_read_and_keeps_ancestor_floor() {
        let mut value = snapshot();
        value.demand = Demand::backup_source(16 * 1024 * 1024, 2, 4096).unwrap();
        value.groups[1].as_mut().unwrap().maximum = control(b"209715200");
        value.groups[1].as_mut().unwrap().current = control(b"109043712");
        assert_eq!(
            value
                .verify(value.demand.initial)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOMEM)
        );
        value.demand = Demand::backup_source(16 * 1024 * 1024, 1, 4096).unwrap();
        value.verify(value.demand.initial).unwrap();
        value.groups[1].as_mut().unwrap().current = control(b"142606337");
        assert_eq!(
            value.after_read().unwrap_err().raw_os_error(),
            Some(libc::ENOMEM)
        );
        value.groups[1].as_mut().unwrap().current = control(b"0");
        value.member = control(b"0::/changed\n");
        assert_eq!(
            value
                .verify(value.demand.initial)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
        for page in [4096u64, 65536] {
            for bytes in [0u64, 1, 4097, 16777216] {
                for copies in [1u64, 2] {
                    let demand = Demand::backup_source(bytes, copies, page).unwrap();
                    assert_eq!(
                        demand.initial,
                        bytes.div_ceil(page) * page * (copies + 1)
                            + (STREAM_READER_BYTES as u64).div_ceil(page) * page
                            + OPERATING_FLOOR
                    );
                    assert_eq!(demand.after_read, OPERATING_FLOOR);
                    assert!(demand.initial >= Demand::text(bytes, page).unwrap().initial);
                }
            }
        }
        for (bytes, copies, page) in [
            (16777217, 1, 4096),
            (1, 0, 4096),
            (1, 3, 4096),
            (1, 1, 6000),
            (u64::MAX, 2, 4096),
        ] {
            assert!(Demand::backup_source(bytes, copies, page).is_err());
        }
    }
    #[test]
    fn reused_backup_admission_checks_each_file_and_current_limits() {
        let mut value = snapshot();
        value.demand = Demand::backup_source(1, 2, 4096).unwrap();
        let group = value.groups[1].as_mut().unwrap();
        group.maximum = control(b"209715200");
        group.current = control(b"109043712");
        value.before_backup_source(1, 2).unwrap();
        assert_eq!(
            value
                .before_backup_source(16 * 1024 * 1024, 2)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOMEM),
        );
        value.before_backup_source(16 * 1024 * 1024, 1).unwrap();
        let group = value.groups[1].as_mut().unwrap();
        group.current = control(b"142606337");
        assert_eq!(
            value.after_read().unwrap_err().raw_os_error(),
            Some(libc::ENOMEM)
        );
        value.groups[1].as_mut().unwrap().current = control(b"0");
        value.member = control(b"0::/changed\n");
        assert_eq!(
            value.before_backup_source(1, 2).unwrap_err().raw_os_error(),
            Some(libc::EINVAL)
        );
    }

    #[test]
    fn file_output_refuses_before_new_pages_and_rechecks_ancestor_floor_and_membership() {
        let mut value = snapshot();
        value.demand = Demand::file_output(0, 1, 4096).unwrap();
        value.groups[1].as_mut().unwrap().maximum = control(b"335544320");
        value.groups[1].as_mut().unwrap().current = control(b"234881024");
        value.before_file_output(16 * 1024 * 1024, 1).unwrap();
        assert_eq!(
            value
                .before_file_output(16 * 1024 * 1024, 2)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOMEM)
        );
        value.groups[1].as_mut().unwrap().current = control(b"234872832");
        value.before_file_output(16 * 1024 * 1024, 2).unwrap();
        value.groups[1].as_mut().unwrap().current = control(b"268435457");
        assert_eq!(
            value.after_read().unwrap_err().raw_os_error(),
            Some(libc::ENOMEM)
        );
        value.groups[1].as_mut().unwrap().current = control(b"0");
        value.member = control(b"0::/different\n");
        assert_eq!(
            value.before_file_output(1, 1).unwrap_err().raw_os_error(),
            Some(libc::EINVAL)
        );
        for page in [4096, 65536] {
            for bytes in [0u64, 1, 4097, 8388608, 16777216] {
                for copies in [1, 2] {
                    let demand = Demand::file_output(bytes, copies, page).unwrap();
                    assert_eq!(
                        demand.initial,
                        OPERATING_FLOOR
                            + bytes.div_ceil(page) * page * copies
                            + (STREAM_READER_BYTES as u64).div_ceil(page) * page
                    );
                    assert_eq!(demand.after_read, OPERATING_FLOOR);
                }
            }
        }
        for (bytes, copies, page) in [
            (16777217, 1, 4096),
            (0, 0, 4096),
            (0, 3, 4096),
            (1, 1, 6000),
            (u64::MAX, 2, 4096),
        ] {
            assert!(Demand::file_output(bytes, copies, page).is_err());
        }
    }
    #[test]
    fn text_costs_round_cold_source_and_heap_without_a_sealed_copy() {
        for page in [4096, 65536] {
            for bytes in [0u64, 1, 4097, 1024 * 1024, 32 * 1024 * 1024] {
                let demand = Demand::text(bytes, page).unwrap();
                assert_eq!(
                    demand.initial,
                    OPERATING_FLOOR + 2 * bytes.div_ceil(page) * page
                );
                assert_eq!(demand.after_read, OPERATING_FLOOR);
            }
        }
        assert!(Demand::text(32 * 1024 * 1024 + 1, 4096).is_err());
        for page in [0, 4095, 6000, u64::MAX] {
            assert!(Demand::text(1, page).is_err());
        }
        assert!(Demand::text(u64::MAX, 4096).is_err());
    }
    #[test]
    fn compressed_costs_charge_cold_source_and_only_fixed_reader_heap() {
        for page in [4096, 65536] {
            for bytes in [0u64, 1, 8193, 16 * 1024 * 1024] {
                let demand = Demand::compressed(bytes, page).unwrap();
                assert_eq!(
                    demand.initial,
                    OPERATING_FLOOR
                        + bytes.div_ceil(page) * page
                        + (COMPRESSED_READER_BYTES as u64).div_ceil(page) * page
                );
                assert_eq!(demand.after_read, OPERATING_FLOOR);
            }
        }
        assert!(Demand::compressed(16 * 1024 * 1024 + 1, 4096).is_err());
        for page in [0, 4095, 6000, u64::MAX] {
            assert!(Demand::compressed(1, page).is_err());
        }
        assert!(Demand::compressed(u64::MAX, 4096).is_err());
    }
    #[test]
    fn text_snapshot_refuses_ancestor_shortage_and_rechecks_remaining_floor() {
        let mut value = snapshot();
        value.demand = Demand::text(32 * 1024 * 1024, 4096).unwrap();
        assert_eq!(
            value
                .verify(value.demand.initial)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOMEM)
        );
        // Use complete new kernel-text fixtures, never leave trailing old digits.
        value.groups[1].as_mut().unwrap().current = control(b"0");
        value.verify(value.demand.initial).unwrap();
        value.groups[1].as_mut().unwrap().current = control(b"67108864");
        value.after_read().unwrap();
        value.groups[1].as_mut().unwrap().current = control(b"67108865");
        assert_eq!(
            value.after_read().unwrap_err().raw_os_error(),
            Some(libc::ENOMEM)
        );
    }
    #[test]
    fn runtime_costs_round_cold_source_heap_and_only_new_sealed_copies() {
        for (bytes, page) in [
            (64u64, 4096u64),
            (4097, 4096),
            (65537, 65536),
            (8388608, 4096),
        ] {
            let rounded = bytes.div_ceil(page) * page;
            let fresh = Demand::runtime(bytes, true, page).unwrap();
            let received = Demand::runtime(bytes, false, page).unwrap();
            assert_eq!(fresh.initial, OPERATING_FLOOR + 3 * rounded);
            assert_eq!(fresh.after_read, OPERATING_FLOOR + rounded);
            assert_eq!(received.initial, OPERATING_FLOOR + rounded);
            assert_eq!(received.after_read, OPERATING_FLOOR);
        }
        for (bytes, page) in [
            (0, 4096),
            (63, 4096),
            (8388609, 4096),
            (u64::MAX, 4096),
            (64, 0),
            (64, 8193),
        ] {
            assert!(Demand::runtime(bytes, true, page).is_err());
        }
    }
    #[test]
    fn kernel_membership_rejects_escape_multiple_lines_and_excess_depth_before_open() {
        assert_eq!(membership(b"0::/\n").unwrap(), b"");
        assert_eq!(
            membership(b"0::/service/preparation\n").unwrap(),
            b"service/preparation"
        );
        for bad in [
            b"0::/../outside\n".as_slice(),
            b"0::/a//b",
            b"0::/a/.",
            b"0::/a/",
            b"1:memory:/a",
            b"0::/a\n0::/b",
            b"0::/a\0b",
            b"0::/a\rb",
        ] {
            assert!(membership(bad).is_err());
        }
        let deep = format!(
            "0::/{}",
            std::iter::repeat_n("a", 65).collect::<Vec<_>>().join("/")
        );
        assert!(membership(deep.as_bytes()).is_err());
        let long = format!("0::/{}", "a".repeat(256));
        assert!(membership(long.as_bytes()).is_err());
    }
    #[test]
    fn preparation_snapshot_rechecks_actual_ancestor_and_refuses_membership_migration() {
        let mut value = snapshot();
        value.verify(value.demand.initial).unwrap();
        let max = &value.groups[1].as_ref().unwrap().maximum;
        max.set_len(0).unwrap();
        max.write_all_at(b"67108864", 0).unwrap();
        assert_eq!(
            value
                .verify(value.demand.initial)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOMEM)
        );
        max.set_len(0).unwrap();
        max.write_all_at(b"134217728", 0).unwrap();
        value.verify(value.demand.initial).unwrap();
        value
            .member
            .write_all_at(b"0::/service/other-group\n", 0)
            .unwrap();
        assert!(value.after_read().is_err());
        value.pid += 1;
        assert!(value.after_read().is_err());
    }
    #[test]
    fn completed_read_demands_only_remaining_copy_and_closes_all_snapshot_handles() {
        let before = std::fs::read_dir("/proc/self/fd").unwrap().count();
        {
            let value = snapshot();
            let maximum = &value.groups[1].as_ref().unwrap().maximum;
            maximum.set_len(0).unwrap();
            maximum.write_all_at(b"77594624", 0).unwrap(); // 74MiB, used1MiB.
            assert!(value.verify(value.demand.initial).is_err());
            value.after_read().unwrap();
            assert_eq!(
                unsafe { libc::fcntl(value.member.as_raw_fd(), libc::F_GETFD) },
                libc::FD_CLOEXEC
            );
        }
        assert_eq!(std::fs::read_dir("/proc/self/fd").unwrap().count(), before);
    }

    #[test]
    fn streamed_source_costs_allow_empty_hooks_and_do_not_reserve_a_heap_copy() {
        let empty = Demand::streamed_source(0, 4096).unwrap();
        assert_eq!(empty.initial, OPERATING_FLOOR + 8192);
        assert_eq!(empty.after_read, OPERATING_FLOOR);
        let one_mib = Demand::streamed_source(1048576, 4096).unwrap();
        assert_eq!(one_mib.initial, OPERATING_FLOOR + 2097152 + 8192);
        assert!(one_mib.initial < Demand::runtime(1048576, true, 4096).unwrap().initial);
        assert_eq!(
            Demand::streamed_source(1, 65536).unwrap().initial,
            OPERATING_FLOOR + 3 * 65536
        );
        assert_eq!(
            Demand::streamed_source(33554432, 4096).unwrap().initial,
            OPERATING_FLOOR + 67108864 + 8192
        );
        for bytes in [33554433, u64::MAX] {
            assert!(Demand::streamed_source(bytes, 4096).is_err());
        }
        for page in [0, 4095, 6000, 131072, u64::MAX] {
            assert!(Demand::streamed_source(0, page).is_err());
        }
    }
    #[test]
    fn streamed_source_snapshot_refuses_ancestor_and_rechecks_only_remaining_floor() {
        let mut value = snapshot();
        value.demand = Demand::streamed_source(1048576, 4096).unwrap();
        value.groups[1].as_mut().unwrap().current = control(b"65003521");
        assert_eq!(
            value
                .verify(value.demand.initial)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOMEM)
        );
        value.groups[1].as_mut().unwrap().current = control(b"0");
        value.verify(value.demand.initial).unwrap();
        value.groups[1].as_mut().unwrap().current = control(b"67108864");
        value.after_read().unwrap();
        value.groups[1].as_mut().unwrap().current = control(b"67108865");
        assert_eq!(
            value.after_read().unwrap_err().raw_os_error(),
            Some(libc::ENOMEM)
        );
    }
}
