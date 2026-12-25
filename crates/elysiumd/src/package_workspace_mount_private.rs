//! Dedicated worker only. Namespace entry is permanent until worker exit.
//! Do not call in the multithreaded HTTP service or run third-party callbacks.
use super::{LoopInfo, Policy, Receipt, invalid, verify_policy};
use crate::package_transaction_store::directory;
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io,
    marker::PhantomData,
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    rc::Rc,
};

#[repr(C)]
struct LoopConfig {
    fd: u32,
    block_size: u32,
    info: LoopInfo,
    reserved: [u64; 8],
}

pub struct Namespace {
    namespace: (u64, u64),
    pid: u32,
    poisoned: bool,
    // Namespace membership is thread-local; this token cannot cross threads.
    _thread: PhantomData<Rc<()>>,
}
// Live mount ownership, never serialized or reconstructed from a receipt. The
// backing open description is independent of the registry's locked description.
struct Mounted {
    target: PathBuf,
    covered: File,
    root: File,
    loop_file: File,
    backing: File,
    receipt: Receipt,
    policy: Policy,
}
fn identity() -> io::Result<(u64, u64)> {
    let meta = fs::metadata("/proc/self/ns/mnt")?;
    Ok((meta.dev(), meta.ino()))
}
fn single_thread() -> io::Result<()> {
    let mut threads = fs::read_dir("/proc/self/task")?;
    if threads.next().transpose()?.is_none() || threads.next().transpose()?.is_some() {
        return Err(invalid(
            "private mounts require dedicated single-thread worker",
        ));
    }
    Ok(())
}
fn reject_attached_image(image: &File) -> io::Result<()> {
    let expected = image.metadata()?;
    let mut count = 0;
    for entry in fs::read_dir("/sys/block")? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(index) = name.to_str().and_then(|n| n.strip_prefix("loop")) else {
            continue;
        };
        let index = index
            .parse::<u32>()
            .map_err(|_| invalid("invalid loop inventory"))?;
        count += 1;
        if count > 1024 {
            return Err(invalid("loop inventory exceeds limit"));
        }
        // Unbound loop devices may not have a /dev node; sysfs exposes the
        // backing attribute only for configured devices. Unknown errors fail.
        if !entry.path().join("loop/backing_file").try_exists()? {
            continue;
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(format!("/dev/loop{index}"))?;
        let meta = file.metadata()?;
        if !meta.file_type().is_block_device()
            || libc::major(meta.rdev()) != 7
            || libc::minor(meta.rdev()) != index
        {
            return Err(invalid("loop inventory node mismatch"));
        }
        let mut info: LoopInfo = unsafe { std::mem::zeroed() };
        if unsafe { libc::ioctl(file.as_raw_fd(), 0x4c05, &mut info) } != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENXIO) {
                continue;
            }
            return Err(error);
        }
        if (info.device, info.inode) == (expected.dev(), expected.ino()) {
            return Err(invalid("recovery image already attached to loop device"));
        }
    }
    Ok(())
}
impl Namespace {
    /// Changes this dedicated worker's namespace permanently; never restores host membership.
    pub fn enter() -> io::Result<Self> {
        single_thread()?;
        let before = identity()?;
        if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe {
            libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let namespace = identity()?;
        if namespace == before {
            return Err(invalid("mount namespace did not change"));
        }
        Ok(Self {
            namespace,
            pid: std::process::id(),
            poisoned: false,
            _thread: PhantomData,
        })
    }
    fn validate(&self) -> io::Result<()> {
        if self.poisoned {
            return Err(invalid("private mount worker changed or requires exit"));
        }
        self.validate_membership()
    }
    fn validate_membership(&self) -> io::Result<()> {
        single_thread()?;
        if self.pid != std::process::id() || identity()? != self.namespace {
            return Err(invalid("private mount worker changed or requires exit"));
        }
        Ok(())
    }
    /// Image must already be formatted and held in a registry scope. An already
    /// attached image is rejected before configuring a new loop device.
    /// Target must be precreated, private and empty. No formatting or deletion.
    pub fn with_mount<T>(
        &mut self,
        image: &File,
        target: &Path,
        operation: impl FnOnce(&Path, &Receipt) -> io::Result<T>,
    ) -> io::Result<T> {
        self.with_policy(
            image,
            target,
            Policy::Recovery,
            false,
            |_, root, receipt| operation(root, receipt),
        )
    }
    /// Dedicated candidate worker only. Caller holds the candidate registry and
    /// transaction scope and must stop every sandbox descendant before returning.
    /// A mounted candidate does not authorize activation of the live system.
    pub fn with_candidate_mount<T>(
        &mut self,
        image: &File,
        target: &Path,
        readonly: bool,
        operation: impl FnOnce(&Path, &Receipt) -> io::Result<T>,
    ) -> io::Result<T> {
        self.with_policy(
            image,
            target,
            if readonly {
                Policy::CandidateReadonly
            } else {
                Policy::CandidateWritable
            },
            false,
            |_, root, receipt| operation(root, receipt),
        )
    }
    /// Trusted preparation only. Both original registry image descriptors remain
    /// held by the caller. Reverse-order cleanup runs even if the inner scope
    /// poisons this token; a poisoned token never admits another mount.
    pub fn with_workspace_pair<T>(
        &mut self,
        recovery: &File,
        recovery_root: &Path,
        candidate: &File,
        candidate_root: &Path,
        operation: impl FnOnce(&Receipt, &Receipt) -> io::Result<T>,
    ) -> io::Result<T> {
        self.pair(
            recovery,
            recovery_root,
            candidate,
            candidate_root,
            false,
            operation,
        )
    }
    /// Only the allocator may initialize roots of images created in this scope.
    pub(crate) fn with_fresh_workspace_pair<T>(
        &mut self,
        recovery: &File,
        recovery_root: &Path,
        candidate: &File,
        candidate_root: &Path,
        operation: impl FnOnce(&Receipt, &Receipt) -> io::Result<T>,
    ) -> io::Result<T> {
        self.pair(
            recovery,
            recovery_root,
            candidate,
            candidate_root,
            true,
            operation,
        )
    }
    fn pair<T>(
        &mut self,
        recovery: &File,
        recovery_root: &Path,
        candidate: &File,
        candidate_root: &Path,
        initialize: bool,
        operation: impl FnOnce(&Receipt, &Receipt) -> io::Result<T>,
    ) -> io::Result<T> {
        self.with_policy(
            recovery,
            recovery_root,
            Policy::Recovery,
            initialize,
            |namespace, _, recovery_mount| {
                namespace.with_policy(
                    candidate,
                    candidate_root,
                    Policy::CandidateWritable,
                    initialize,
                    |_, _, candidate_mount| operation(recovery_mount, candidate_mount),
                )
            },
        )
    }
    fn with_policy<T>(
        &mut self,
        image: &File,
        target: &Path,
        policy: Policy,
        initialize: bool,
        operation: impl FnOnce(&mut Self, &Path, &Receipt) -> io::Result<T>,
    ) -> io::Result<T> {
        let result = (|| {
            let mounted = self.mount(image, target, policy, initialize)?;
            let operation_result = operation(self, target, &mounted.receipt);
            self.unmount(mounted, image)?;
            operation_result
        })();
        result.inspect_err(|_| self.poisoned = true)
    }
    /// Original configured service only. Release the catalog scopes before the
    /// fixed child opens them, retaining a private mount and its original pins.
    pub(crate) fn with_registered_recovery<T, G>(
        &mut self,
        catalog: &Path,
        images: &Path,
        plan: &str,
        target: &Path,
        operation: impl FnOnce(&File) -> io::Result<(io::Result<T>, G)>,
    ) -> io::Result<T> {
        use crate::package_workspace_registry::Registry;
        let result = (|| {
            let mounted = {
                let mut registry = Registry::open(catalog, images)?;
                registry.with_recovery_plan(plan, |image| {
                    self.mount(image, target, Policy::Recovery, false)
                })?
            };
            // Outer refusal means no original stop proof: retain this mount
            // until dedicated-process exit. A clean callback may still return
            // an inner phase error, which is preserved after normal cleanup.
            let (operation_result, _stop_guard) = operation(&mounted.root)?;
            let mut registry = Registry::open(catalog, images)?;
            registry.with_recovery_plan(plan, |image| self.unmount(mounted, image))?;
            operation_result
        })();
        result.inspect_err(|_| self.poisoned = true)
    }
    fn mount(
        &mut self,
        image: &File,
        target: &Path,
        policy: Policy,
        initialize: bool,
    ) -> io::Result<Mounted> {
        let result = (|| {
            self.validate()?;
            let target_dir = directory(target, false)?;
            if target_dir.metadata()?.mode() & 0o7777 != 0o700
                || fs::read_dir(format!("/proc/self/fd/{}", target_dir.as_raw_fd()))?
                    .next()
                    .is_some()
            {
                return Err(invalid("fresh empty private mountpoint required"));
            }
            let parent = directory(
                target
                    .parent()
                    .ok_or_else(|| invalid("mountpoint parent missing"))?,
                false,
            )?;
            if super::mount_id(&target_dir)? != super::mount_id(&parent)? {
                return Err(invalid("mountpoint already mounted"));
            }
            drop(parent);
            let meta = image.metadata()?;
            if !meta.is_file()
                || meta.nlink() != 1
                || meta.mode() & 0o7777 != 0o600
                || meta.uid() != unsafe { libc::geteuid() }
                || meta.len() == 0
                || meta
                    .blocks()
                    .checked_mul(512)
                    .is_none_or(|b| b < meta.len())
            {
                return Err(invalid("allocated private image required"));
            }
            reject_attached_image(image)?;
            let control = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open("/dev/loop-control")?;
            let control_meta = control.metadata()?;
            if !control_meta.file_type().is_char_device()
                || libc::major(control_meta.rdev()) != 10
                || libc::minor(control_meta.rdev()) != 237
            {
                return Err(invalid("invalid loop controller"));
            }
            let index = unsafe { libc::ioctl(control.as_raw_fd(), 0x4c82) };
            if !(0..=1024).contains(&index) {
                return Err(io::Error::last_os_error());
            }
            let loop_file = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(format!("/dev/loop{index}"))?;
            let loop_meta = loop_file.metadata()?;
            if !loop_meta.file_type().is_block_device()
                || libc::major(loop_meta.rdev()) != 7
                || libc::minor(loop_meta.rdev()) != index as u32
            {
                return Err(invalid("invalid private loop device"));
            }
            let mut config: LoopConfig = unsafe { std::mem::zeroed() };
            // LOOP_CONFIGURE retains its backing open description. Reopening
            // the original descriptor prevents the loop from retaining the
            // registry's flock after that scope is intentionally released.
            let backing = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(format!("/proc/self/fd/{}", image.as_raw_fd()))?;
            let pinned = backing.metadata()?;
            if (pinned.dev(), pinned.ino(), pinned.len()) != (meta.dev(), meta.ino(), meta.len()) {
                return Err(invalid("loop backing descriptor differs"));
            }
            config.fd = backing.as_raw_fd() as u32;
            config.info.flags = 4;
            if unsafe { libc::ioctl(loop_file.as_raw_fd(), 0x4c0a, &config) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let source = CString::new(format!("/proc/self/fd/{}", loop_file.as_raw_fd()))
                .map_err(io::Error::other)?;
            let destination = CString::new(format!("/proc/self/fd/{}", target_dir.as_raw_fd()))
                .map_err(io::Error::other)?;
            if unsafe {
                libc::mount(
                    source.as_ptr(),
                    destination.as_ptr(),
                    c"ext4".as_ptr(),
                    libc::MS_NOSUID
                        | libc::MS_NODEV
                        | if policy.noexec() { libc::MS_NOEXEC } else { 0 }
                        | if policy.readonly() {
                            libc::MS_RDONLY
                        } else {
                            0
                        },
                    c"nodiscard".as_ptr().cast(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            // The pre-mount directory descriptor pins the covered inode, not the
            // new root. Verification opens the new root and checks its mount ID.
            if initialize {
                let root = crate::package_candidate_resources::open_directory(target)?;
                let meta = root.metadata()?;
                // Before changing the fresh formatter default, prove this root
                // belongs to the loop we just configured from the held image.
                if meta.dev() != loop_meta.rdev()
                    || meta.ino() != 2
                    || super::mount_id(&root)? == super::mount_id(&target_dir)?
                {
                    return Err(invalid("fresh workspace root differs"));
                }
                root.set_permissions(fs::Permissions::from_mode(0o700))?;
                root.sync_all()?;
            }
            let receipt = verify_policy(image, target, policy)?;
            let root = crate::package_candidate_resources::open_directory(target)?;
            Ok(Mounted {
                target: target.to_owned(),
                covered: target_dir,
                root,
                loop_file,
                backing,
                receipt,
                policy,
            })
        })();
        result.inspect_err(|_| self.poisoned = true)
    }
    fn unmount(&mut self, mounted: Mounted, image: &File) -> io::Result<()> {
        let result = (|| {
            // An inner phase error prevents reuse, not cleanup of the outer
            // mount. Membership and mount identity must still be unchanged.
            self.validate_membership()?;
            let after = verify_policy(image, &mounted.target, mounted.policy)?;
            if mounted.receipt != after
                || super::mount_id(&mounted.root)? != after.mount_id
                || (
                    mounted.backing.metadata()?.dev(),
                    mounted.backing.metadata()?.ino(),
                ) != (after.backing_device, after.backing_inode)
            {
                return Err(invalid("private recovery mount changed"));
            }
            if unsafe { libc::syncfs(mounted.root.as_raw_fd()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let target_c = CString::new(mounted.target.as_os_str().as_encoded_bytes())
                .map_err(io::Error::other)?;
            // A held mounted-root descriptor would itself keep the mount busy.
            drop(mounted.root);
            if unsafe { libc::umount2(target_c.as_ptr(), 0) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let restored = crate::package_candidate_resources::open_directory(&mounted.target)?;
            let expected = mounted.covered.metadata()?;
            let actual = restored.metadata()?;
            if (actual.dev(), actual.ino(), super::mount_id(&restored)?)
                != (
                    expected.dev(),
                    expected.ino(),
                    super::mount_id(&mounted.covered)?,
                )
            {
                return Err(invalid("covered mountpoint changed"));
            }
            drop(mounted.loop_file); // AUTOCLEAR after the last mounted-root pin.
            image.sync_all()?;
            Ok(())
        })();
        result.inspect_err(|_| self.poisoned = true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn worker_admission_rejects_multithreaded_process_without_namespace_change() {
        let before = identity().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _ = rx.recv();
        });
        assert!(Namespace::enter().is_err());
        assert_eq!(identity().unwrap(), before);
        tx.send(()).unwrap();
        worker.join().unwrap();
    }
}
