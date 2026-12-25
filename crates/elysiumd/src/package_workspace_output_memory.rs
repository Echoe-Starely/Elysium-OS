//! Held volume identity for known file-data admission during new work.
//! One inner file cache, plus one observable buffered-loop backing file cache.
//! Other kernel/metadata costs are not a complete physical-memory forecast.
use super::{LoopInfo, invalid, mount_id};
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    },
};

#[derive(Clone, Copy, PartialEq, Eq)]
struct LoopIdentity {
    device: u64,
    inode: u64,
    number: u32,
}
fn buffered(info: &LoopInfo, device: u64) -> io::Result<LoopIdentity> {
    if info.number != libc::minor(device)
        || info.device == 0
        || info.inode == 0
        || info.rdevice != 0
        || libc::major(info.device) == 7
        || info.offset != 0
        || info.size_limit != 0
        || info.flags != 4
        || info.encrypt_type != 0
        || info.encrypt_key_size != 0
    {
        return Err(invalid("unsupported or nested backup output loop"));
    }
    Ok(LoopIdentity {
        device: info.device,
        inode: info.inode,
        number: info.number,
    })
}
fn observe(loop_file: &File, device: u64) -> io::Result<LoopIdentity> {
    let metadata = loop_file.metadata()?;
    if !metadata.file_type().is_block_device() || metadata.rdev() != device {
        return Err(invalid("output loop device changed"));
    }
    let mut info: LoopInfo = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(loop_file.as_raw_fd(), 0x4c05, &mut info) } != 0 {
        return Err(io::Error::last_os_error());
    }
    buffered(&info, device)
}
pub(crate) struct Layout {
    directory: File,
    source_inode: Option<u64>,
    namespace: (u64, u64),
    pid: u32,
    mount_id: u64,
    device: u64,
    loop_file: Option<(File, LoopIdentity)>,
}
impl Layout {
    pub(crate) fn open(directory: &File) -> io::Result<Self> {
        let metadata = directory.metadata()?;
        if !metadata.is_dir() {
            return Err(invalid("output directory required"));
        }
        Self::open_held(directory, None)
    }
    pub(crate) fn source(file: &File) -> io::Result<Self> {
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(invalid("regular source file required"));
        }
        Self::open_held(file, Some(metadata.ino()))
    }
    fn open_held(directory: &File, source_inode: Option<u64>) -> io::Result<Self> {
        let device = directory.metadata()?.dev();
        let loop_file = if libc::major(device) == 7 {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(format!("/dev/loop{}", libc::minor(device)))?;
            let identity = observe(&file, device)?;
            Some((file, identity))
        } else {
            None
        };
        let namespace = fs::metadata("/proc/self/ns/mnt")?;
        let value = Self {
            directory: directory.try_clone()?,
            source_inode,
            namespace: (namespace.dev(), namespace.ino()),
            pid: std::process::id(),
            mount_id: mount_id(directory)?,
            device,
            loop_file,
        };
        if source_inode.is_some() {
            value.verify_file(directory)?;
        } else {
            value.verify_directory(directory)?;
        }
        Ok(value)
    }
    pub(crate) fn copies(&self) -> u64 {
        if self.loop_file.is_some() { 2 } else { 1 }
    }
    pub(crate) fn verify_directory(&self, directory: &File) -> io::Result<()> {
        if self.source_inode.is_some() || !directory.metadata()?.is_dir() {
            return Err(invalid("directory required for volume identity"));
        }
        self.verify_mount(directory)
    }
    pub(crate) fn verify_file(&self, file: &File) -> io::Result<()> {
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || self
                .source_inode
                .is_some_and(|inode| metadata.ino() != inode)
        {
            return Err(invalid("regular source file required"));
        }
        self.verify_mount(file)
    }
    fn verify_mount(&self, directory: &File) -> io::Result<()> {
        let namespace = fs::metadata("/proc/self/ns/mnt")?;
        let held = self.directory.metadata()?;
        if self.pid != std::process::id()
            || self.namespace != (namespace.dev(), namespace.ino())
            || held.dev() != self.device
            || self.source_inode.is_some_and(|inode| held.ino() != inode)
            || directory.metadata()?.dev() != self.device
            || mount_id(&self.directory)? != self.mount_id
            || mount_id(directory)? != self.mount_id
        {
            return Err(invalid("output mount identity changed"));
        }
        if let Some((file, expected)) = &self.loop_file
            && observe(file, self.device)? != *expected
        {
            return Err(invalid("output backing identity changed"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn held_file_layout_binds_original_inode_and_preserves_shared_offset() {
        let source = File::open("/proc/version").unwrap();
        assert_eq!(
            unsafe { libc::lseek(source.as_raw_fd(), 31, libc::SEEK_SET) },
            31
        );
        let mut layout = Layout::source(&source).unwrap();
        assert_eq!(layout.copies(), 1);
        layout.verify_file(&source).unwrap();
        layout.verify_file(&source.try_clone().unwrap()).unwrap();
        layout
            .verify_file(&File::open("/proc/version").unwrap())
            .unwrap();
        assert!(
            layout
                .verify_file(&File::open("/proc/cpuinfo").unwrap())
                .is_err()
        );
        assert!(
            layout
                .verify_file(&File::open("/dev/null").unwrap())
                .is_err()
        );
        assert!(
            layout
                .verify_directory(&File::open("/proc").unwrap())
                .is_err()
        );
        assert!(Layout::source(&File::open("/proc").unwrap()).is_err());
        assert!(Layout::source(&File::open("/dev/null").unwrap()).is_err());
        assert_eq!(
            unsafe { libc::lseek(source.as_raw_fd(), 0, libc::SEEK_CUR) },
            31
        );
        layout.source_inode = Some(source.metadata().unwrap().ino() + 1);
        assert!(layout.verify_file(&source).is_err());
        layout.source_inode = Some(source.metadata().unwrap().ino());
        layout.pid += 1;
        assert!(layout.verify_file(&source).is_err());
    }
    #[test]
    fn held_source_requires_regular_file_on_the_original_mount() {
        let directory = File::open("/proc").unwrap();
        let layout = Layout::open(&directory).unwrap();
        layout.verify_directory(&directory).unwrap();
        layout
            .verify_file(&File::open("/proc/version").unwrap())
            .unwrap();
        assert!(layout.verify_file(&directory).is_err());
        assert!(
            layout
                .verify_file(&File::open("/dev/null").unwrap())
                .is_err()
        );
        assert!(
            layout
                .verify_directory(&File::open("/proc/version").unwrap())
                .is_err()
        );
        assert!(layout.verify_directory(&File::open("/").unwrap()).is_err());
    }
    #[test]
    fn output_loop_identity_refuses_direct_io_offsets_nested_and_changed_backing() {
        let mut info: LoopInfo = unsafe { std::mem::zeroed() };
        info.number = 3;
        info.device = libc::makedev(8, 1);
        info.inode = 19;
        info.flags = 4;
        let device = libc::makedev(7, 3);
        let original = buffered(&info, device).unwrap();
        info.inode += 1;
        assert!(buffered(&info, device).unwrap() != original);
        info.inode -= 1;
        for flags in [0, 1, 8, 12, u32::MAX] {
            info.flags = flags;
            assert!(buffered(&info, device).is_err());
        }
        info.flags = 4;
        info.offset = 1;
        assert!(buffered(&info, device).is_err());
        info.offset = 0;
        info.size_limit = 4096;
        assert!(buffered(&info, device).is_err());
        info.size_limit = 0;
        info.rdevice = libc::makedev(8, 2);
        assert!(buffered(&info, device).is_err());
        info.rdevice = 0;
        info.device = libc::makedev(7, 1);
        assert!(buffered(&info, device).is_err());
        info.device = libc::makedev(8, 1);
        info.encrypt_type = 1;
        assert!(buffered(&info, device).is_err());
        info.encrypt_type = 0;
        assert!(buffered(&info, libc::makedev(7, 4)).is_err());
        info.inode = 0;
        assert!(buffered(&info, device).is_err());
    }
}
