//! Read-only verification of an existing recovery mount. Never mounts or formats.
use crate::{package_transaction_store::directory, package_workspace_image::ext4};
use serde::Serialize;
use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    },
    path::Path,
};

#[repr(C)]
struct LoopInfo {
    device: u64,
    inode: u64,
    rdevice: u64,
    offset: u64,
    size_limit: u64,
    number: u32,
    encrypt_type: u32,
    encrypt_key_size: u32,
    flags: u32,
    file_name: [u8; 64],
    crypt_name: [u8; 64],
    encrypt_key: [u8; 32],
    init: [u64; 2],
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Receipt {
    pub scope: &'static str,
    pub mount_id: u64,
    pub device: u64,
    pub backing_inode: u64,
    pub backing_device: u64,
    pub can_execute: bool,
}
fn invalid(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}
fn read(path: &str, limit: u64) -> io::Result<String> {
    let mut text = String::new();
    File::open(path)?
        .take(limit + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > limit {
        return Err(invalid("mount information exceeds limit"));
    }
    Ok(text)
}
fn mount_id_text(root: &File) -> io::Result<u64> {
    let text = read(&format!("/proc/self/fdinfo/{}", root.as_raw_fd()), 4096)?;
    let mut ids = text.lines().filter_map(|line| line.strip_prefix("mnt_id:"));
    let id = ids
        .next()
        .ok_or_else(|| invalid("mount identity missing"))?
        .trim()
        .parse::<u64>()
        .map_err(io::Error::other)?;
    if id == 0 || ids.next().is_some() {
        return Err(invalid("invalid mount identity"));
    }
    Ok(id)
}
fn mount_id_statx(root: &File) -> io::Result<Option<u64>> {
    // Fixed Linux statx UAPI buffer. This musl target predates libc's exported
    // statx wrapper; use the kernel syscall without changing the libc baseline.
    #[repr(C, align(8))]
    struct StatxBuffer([u8; 256]);
    const MOUNT_ID: u32 = 0x1000;
    let mut observed = StatxBuffer([0; 256]);
    if unsafe {
        libc::syscall(
            libc::SYS_statx,
            root.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            MOUNT_ID,
            observed.0.as_mut_ptr(),
        )
    } != 0
    {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL) => Ok(None),
            _ => Err(error),
        };
    }
    let mask = u32::from_ne_bytes(observed.0[..4].try_into().unwrap());
    if mask & MOUNT_ID == 0 {
        return Ok(None);
    }
    let id = u64::from_ne_bytes(observed.0[144..152].try_into().unwrap());
    if id == 0 {
        return Err(invalid("invalid mount identity"));
    }
    Ok(Some(id))
}
pub(crate) fn mount_id(root: &File) -> io::Result<u64> {
    // Query the same held inode, including O_PATH and symlinks. Keep the
    // original bounded fdinfo parser for kernels lacking this statx field.
    // This neither caches an identity nor removes any mount-boundary check.
    match mount_id_statx(root)? {
        Some(id) => Ok(id),
        None => mount_id_text(root),
    }
}
fn decode(text: &str) -> io::Result<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let escape = bytes
                .get(i + 1..i + 4)
                .ok_or_else(|| invalid("invalid mount escape"))?;
            out.push(match escape {
                b"040" => b' ',
                b"011" => b'\t',
                b"012" => b'\n',
                b"134" => b'\\',
                _ => return Err(invalid("invalid mount escape")),
            });
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(io::Error::other)
}
#[derive(Clone, Copy)]
enum Policy {
    Recovery,
    CandidateWritable,
    CandidateReadonly,
}
impl Policy {
    fn readonly(self) -> bool {
        matches!(self, Self::CandidateReadonly)
    }
    fn noexec(self) -> bool {
        !matches!(self, Self::CandidateWritable)
    }
}
fn check_mountinfo(
    text: &str,
    id: u64,
    device: u64,
    path: &Path,
    policy: Policy,
) -> io::Result<()> {
    let mut found = false;
    for line in text.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.first().and_then(|v| v.parse::<u64>().ok()) != Some(id) {
            continue;
        }
        if found {
            return Err(invalid("duplicate mount identity"));
        }
        found = true;
        let separator = fields
            .iter()
            .position(|v| *v == "-")
            .ok_or_else(|| invalid("invalid mount record"))?;
        if separator < 6 || fields.len() != separator + 4 {
            return Err(invalid("invalid mount record"));
        }
        let options = fields[5].split(',').collect::<Vec<_>>();
        let super_options = fields[separator + 3].split(',').collect::<Vec<_>>();
        if fields[2] != format!("{}:{}", libc::major(device), libc::minor(device))
            || fields[3] != "/"
            || Path::new(&decode(fields[4])?) != path
            || fields[separator + 1] != "ext4"
            || ["nosuid", "nodev"].iter().any(|v| !options.contains(v))
            || options.contains(&"noexec") != policy.noexec()
            || options.contains(&"ro") != policy.readonly()
            || options.contains(&"rw") == policy.readonly()
            || super_options.contains(&"ro") != policy.readonly()
            || super_options.contains(&"rw") == policy.readonly()
            || super_options
                .iter()
                .any(|v| *v == "discard" || v.starts_with("discard="))
        {
            return Err(invalid("unsafe or different recovery mount"));
        }
    }
    if !found {
        return Err(invalid("recovery mount not visible"));
    }
    Ok(())
}
/// Snapshot only. Call inside a held registry scope and revalidate after use.
pub fn verify(image: &File, path: &Path) -> io::Result<Receipt> {
    verify_policy(image, path, Policy::Recovery)
}
/// Candidate mount observation only, inside a held candidate registry scope.
/// No mount or execution authorization is provided by this receipt.
pub fn verify_candidate(image: &File, path: &Path, readonly: bool) -> io::Result<Receipt> {
    verify_policy(
        image,
        path,
        if readonly {
            Policy::CandidateReadonly
        } else {
            Policy::CandidateWritable
        },
    )
}
fn verify_policy(image: &File, path: &Path, policy: Policy) -> io::Result<Receipt> {
    let root = directory(path, false)?;
    ext4(&root)?;
    let root_meta = root.metadata()?;
    let backing = image.metadata()?;
    if !backing.is_file()
        || backing.nlink() != 1
        || backing.uid() != unsafe { libc::geteuid() }
        || backing.mode() & 0o7777 != 0o600
        || libc::major(root_meta.dev()) != 7
    {
        return Err(invalid("registered image and loop root required"));
    }
    let id = mount_id(&root)?;
    check_mountinfo(
        &read("/proc/self/mountinfo", 4 * 1024 * 1024)?,
        id,
        root_meta.dev(),
        path,
        policy,
    )?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatvfs(root.as_raw_fd(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let required = libc::ST_NOSUID | libc::ST_NODEV;
    if stat.f_flag & required != required
        || (stat.f_flag & libc::ST_RDONLY != 0) != policy.readonly()
        || (stat.f_flag & libc::ST_NOEXEC != 0) != policy.noexec()
    {
        return Err(invalid("recovery mount flags changed"));
    }
    let minor = libc::minor(root_meta.dev());
    let loop_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(format!("/dev/loop{minor}"))?;
    let meta = loop_file.metadata()?;
    if !meta.file_type().is_block_device() || meta.rdev() != root_meta.dev() {
        return Err(invalid("loop device node mismatch"));
    }
    let mut info: LoopInfo = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(loop_file.as_raw_fd(), 0x4c05, &mut info) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if info.device != backing.dev()
        || info.inode != backing.ino()
        || info.number != minor
        || info.offset != 0
        || info.size_limit != 0
        || info.flags != 4
        || info.encrypt_type != 0
        || info.encrypt_key_size != 0
    {
        return Err(invalid("mounted backing differs from registered image"));
    }
    if mount_id(&root)? != id {
        return Err(invalid("mount changed during verification"));
    }
    Ok(Receipt {
        scope: match policy {
            Policy::Recovery => "registeredRecoveryMountObservationOnly",
            _ => "registeredCandidateMountObservationOnly",
        },
        mount_id: id,
        device: root_meta.dev(),
        backing_inode: backing.ino(),
        backing_device: backing.dev(),
        can_execute: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn held_mount_id_statx_matches_fdinfo_for_files_directories_and_path_symlinks() {
        use std::os::fd::FromRawFd;
        let mut observed = Vec::new();
        for name in [
            c"/",
            c"/proc",
            c"/proc/version",
            c"/proc/self/exe",
            c"/dev/null",
        ] {
            let raw = unsafe {
                libc::open(
                    name.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            assert!(raw >= 0);
            let held = unsafe { File::from_raw_fd(raw) };
            let original = mount_id_text(&held).unwrap();
            assert_eq!(mount_id_statx(&held).unwrap(), Some(original));
            assert_eq!(mount_id(&held).unwrap(), original);
            assert_eq!(mount_id(&held.try_clone().unwrap()).unwrap(), original);
            observed.push(original);
        }
        assert_ne!(observed[0], observed[1]);
        assert_eq!(observed[1], observed[2]);
        assert_eq!(observed[1], observed[3]);
        let file = File::open("/proc/version").unwrap();
        assert_eq!(
            unsafe { libc::lseek(file.as_raw_fd(), 31, libc::SEEK_SET) },
            31
        );
        let start = std::time::Instant::now();
        for _ in 0..256 {
            assert_eq!(mount_id(&file).unwrap(), observed[2]);
        }
        let direct_nanos = start.elapsed().as_nanos();
        let start = std::time::Instant::now();
        for _ in 0..256 {
            assert_eq!(mount_id_text(&file).unwrap(), observed[2]);
        }
        let text_nanos = start.elapsed().as_nanos();
        assert_eq!(
            unsafe { libc::lseek(file.as_raw_fd(), 0, libc::SEEK_CUR) },
            31
        );
        println!(
            "mount_identity_proof={}",
            serde_json::json!({
                "status":"PASS_HELD_IDENTITY_ONLY", "sameMountIdsAsOriginalFdinfo":true,
                "heldOpathSymlinkNotFollowed":true,"sourceOffsetUnchanged":true,
                "observationsPerMethod":256,"directElapsedNanos":direct_nanos,
                "textElapsedNanos":text_nanos,"timingIsSingleComponentSample":true,
                "identityCached":false,"mountChecksRemoved":false,"oldKernelFallbackRetained":true,
                "wholeLifecyclePerformanceProven":false,"canExecute":false
            })
        );
    }
    const VALID: &str =
        "44 22 7:3 / /root/recovery rw,nosuid,nodev,noexec,relatime - ext4 /dev/loop3 rw\n";
    #[test]
    fn mount_policy_rejects_wrong_backing_view_and_unsafe_flags() {
        let device = libc::makedev(7, 3);
        let path = Path::new("/root/recovery");
        check_mountinfo(VALID, 44, device, path, Policy::Recovery).unwrap();
        for broken in [
            VALID.replace("7:3", "7:4"),
            VALID.replace(" / ", " /subdir "),
            VALID.replace("/root/recovery", "/root/other"),
            VALID.replace(",noexec", ""),
            VALID.replace(",nosuid", ""),
            VALID.replace(",nodev", ""),
            VALID.replace("- ext4", "- tmpfs"),
            VALID.replace("loop3 rw", "loop3 rw,discard"),
            VALID.replace("rw,nosuid", "ro,nosuid"),
            format!("{VALID}{VALID}"),
        ] {
            assert!(
                check_mountinfo(&broken, 44, device, path, Policy::Recovery).is_err(),
                "{broken}"
            );
        }
        assert!(check_mountinfo(VALID, 55, device, path, Policy::Recovery).is_err());
    }
    #[test]
    fn candidate_mount_modes_require_exact_readonly_and_execution_flags() {
        let device = libc::makedev(7, 3);
        let path = Path::new("/root/recovery");
        let writable = VALID.replace(",noexec", "");
        let readonly = VALID.replace("rw", "ro");
        check_mountinfo(&writable, 44, device, path, Policy::CandidateWritable).unwrap();
        check_mountinfo(&readonly, 44, device, path, Policy::CandidateReadonly).unwrap();
        for (text, mode) in [
            (VALID.to_owned(), Policy::CandidateWritable),
            (VALID.to_owned(), Policy::CandidateReadonly),
            (writable.clone(), Policy::Recovery),
            (writable.clone(), Policy::CandidateReadonly),
            (readonly.clone(), Policy::CandidateWritable),
            (readonly.replace(",noexec", ""), Policy::CandidateReadonly),
            (writable.replace(",nosuid", ""), Policy::CandidateWritable),
            (writable.replace(",nodev", ""), Policy::CandidateWritable),
            (
                readonly.replace("loop3 ro", "loop3 rw"),
                Policy::CandidateReadonly,
            ),
        ] {
            assert!(check_mountinfo(&text, 44, device, path, mode).is_err());
        }
    }

    #[test]
    fn mount_paths_decode_kernel_escapes_without_accepting_malformed_records() {
        assert_eq!(
            decode(r"/space\040name\134file").unwrap(),
            "/space name\\file"
        );
        assert!(decode(r"/broken\04").is_err());
        assert!(decode(r"/broken\000").is_err());
        assert!(
            check_mountinfo(
                "44 22 - ext4",
                44,
                libc::makedev(7, 3),
                Path::new("/root/recovery"),
                Policy::Recovery,
            )
            .is_err()
        );
    }
}

#[path = "package_workspace_mount_private.rs"]
pub mod private;

#[path = "package_workspace_output_memory.rs"]
pub(crate) mod output_memory;
