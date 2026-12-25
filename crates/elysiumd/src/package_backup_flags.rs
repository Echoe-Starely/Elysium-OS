//! Linux inode flags are separate from xattrs. Never silently drop semantics.
//! Supported private filesystems: ext2/3/4 and tmpfs with fileattr ioctls.
use std::{fs::File, os::fd::AsRawFd};
type Result<T> = std::result::Result<T, &'static str>;
pub(crate) const NOATIME: u32 = 0x80;
pub(crate) const SUPPORTED: u32 = 0x8 | 0x40 | NOATIME | 0x10000; // sync, nodump, noatime, dirsync
const LAYOUT: u32 = 0x1000 | 0x80000; // ext4 directory index / extents; not restored layout
const GET_FLAGS: libc::c_ulong = 0x80086601; // x86_64 _IOR('f',1,long)
const SET_FLAGS: libc::c_ulong = 0x40086602;
const GET_EXTENDED: libc::c_ulong = 0x801c581f; // _IOR('X',31,struct fsxattr)
#[repr(C)]
#[derive(Default)]
struct FsXattr {
    flags: u32,
    extent_size: u32,
    nextents: u32,
    project: u32,
    cow_extent_size: u32,
    padding: [u8; 8],
}
fn layout(file: &File) -> Result<()> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err("backupFileFlagsUnavailable");
    }
    let kind = i128::from(unsafe { stat.assume_init() }.f_type);
    if kind != 0xef53 && kind != i128::from(libc::TMPFS_MAGIC) {
        return Err("unsupportedBackupFlagFilesystem");
    }
    Ok(())
}
fn raw(file: &File) -> Result<u32> {
    layout(file)?;
    let mut flags = 0u32;
    if unsafe { libc::ioctl(file.as_raw_fd(), GET_FLAGS as _, &mut flags) } != 0 {
        return Err("backupFileFlagsUnavailable");
    }
    let directory = file.metadata().map_err(|_| "backupIoFailed")?.is_dir();
    if flags & !(SUPPORTED | LAYOUT) != 0 || (!directory && flags & 0x10000 != 0) {
        return Err("unsupportedBackupFileFlags");
    }
    // Project IDs exist even without PROJINHERIT. GETFLAGS alone is insufficient.
    let mut extended = FsXattr::default();
    if unsafe { libc::ioctl(file.as_raw_fd(), GET_EXTENDED as _, &mut extended) } != 0 {
        return Err("backupFileFlagsUnavailable");
    }
    let expected = (if flags & 0x8 != 0 { 0x20 } else { 0 })
        | (if flags & 0x40 != 0 { 0x80 } else { 0 })
        | (if flags & 0x80 != 0 { 0x40 } else { 0 });
    if extended.flags != expected
        || extended.project != 0
        || extended.extent_size != 0
        || extended.cow_extent_size != 0
        || extended.nextents != 0
    {
        return Err("unsupportedBackupFileFlags");
    }
    Ok(flags)
}
pub(crate) fn validate(flags: u32, directory: bool) -> Result<()> {
    if flags & !SUPPORTED != 0 || (!directory && flags & 0x10000 != 0) {
        return Err("unsupportedBackupFileFlags");
    }
    Ok(())
}
pub(crate) fn read(file: &File) -> Result<u32> {
    Ok(raw(file)? & SUPPORTED)
}
pub(crate) fn apply(file: &File, flags: u32) -> Result<()> {
    validate(
        flags,
        file.metadata().map_err(|_| "backupIoFailed")?.is_dir(),
    )?;
    let current = raw(file)?;
    if current & SUPPORTED != flags {
        let replacement = (current & LAYOUT) | flags;
        if unsafe { libc::ioctl(file.as_raw_fd(), SET_FLAGS as _, &replacement) } != 0 {
            return Err("restoreFileFlagsFailed");
        }
    }
    if read(file)? != flags {
        return Err("restoreFileFlagsMismatch");
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_security_storage_and_unknown_flag_semantics() {
        for flag in [
            0x10, 0x20, 0x800, 0x100000, 0x800000, 0x2000000, 0x20000000, 0x40000000, 0x80000000,
        ] {
            assert!(validate(flag, true).is_err());
        }
        assert!(validate(SUPPORTED, true).is_ok());
        assert!(validate(0x10000, false).is_err());
        assert!(validate(0xc8, false).is_ok());
        assert_eq!(std::mem::size_of::<FsXattr>(), 28);
    }
}
