//! Consume only original-worker-selected readonly init aliases at exec stops.
use crate::{package_candidate_script_policy::InitEntryReport, package_command::ExecStop};
use serde::{Deserialize, Serialize};
#[cfg(target_arch = "x86_64")]
use std::os::unix::fs::FileExt;
use std::{
    ffi::CString,
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStringExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
};
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Record {
    pub pid: u32,
    pub package: String,
    pub version: String,
    pub origin: String,
    pub original_path: String,
    pub alias_path: String,
    #[serde(default)]
    pub source_bytes: usize,
    #[serde(default)]
    pub source_sha256: String,
    #[serde(default)]
    pub recipe: String,
    pub bytes: usize,
    pub sha256: String,
    pub device: u64,
    pub inode: u64,
    pub argument_frame_bytes: usize,
    pub argument_count: usize,
    pub readonly_copy: bool,
    pub noexec_copy: bool,
    pub arguments_retargeted: bool,
}
fn invalid() -> io::Error {
    io::Error::other("candidate readonly init consumption refused")
}
fn open(root: &File, path: &str) -> io::Result<File> {
    let parts = path.trim_start_matches('/').split('/').collect::<Vec<_>>();
    let mut file = root.try_clone()?;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || [".", ".."].contains(part) {
            return Err(invalid());
        }
        let part = CString::new(*part).map_err(io::Error::other)?;
        let flags = libc::O_RDONLY
            | libc::O_NOFOLLOW
            | libc::O_CLOEXEC
            | libc::O_NONBLOCK
            | if i + 1 < parts.len() {
                libc::O_DIRECTORY
            } else {
                0
            };
        let fd = unsafe { libc::openat(file.as_raw_fd(), part.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        file = unsafe { File::from_raw_fd(fd) };
    }
    Ok(file)
}
fn readonly(file: &File, directory: bool) -> io::Result<()> {
    let m = file.metadata()?;
    let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
    let flags = libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV | libc::ST_NOEXEC;
    if m.is_dir() != directory
        || m.uid() != unsafe { libc::geteuid() }
        || m.gid() != unsafe { libc::getegid() }
        || m.mode() & 0o7777 != if directory { 0o500 } else { 0o400 }
        || (!directory && (!m.is_file() || m.nlink() != 1))
        || unsafe { libc::fstatvfs(file.as_raw_fd(), &mut stats) } != 0
        || stats.f_flag & flags != flags
    {
        return Err(invalid());
    }
    Ok(())
}
fn names(dir: &File, expected: &[String]) -> io::Result<()> {
    let mut actual = Vec::new();
    for entry in
        std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))?.take(expected.len() + 1)
    {
        actual.push(entry?.file_name().into_vec());
    }
    let mut wanted = expected
        .iter()
        .map(|e| e.as_bytes().to_vec())
        .collect::<Vec<_>>();
    wanted.sort();
    actual.sort();
    if actual != wanted {
        return Err(invalid());
    }
    Ok(())
}
fn stamp(m: &std::fs::Metadata) -> (u64, u64, u64, u32, u32, u32, i64, i64, i64, i64) {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.mode(),
        m.uid(),
        m.gid(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
pub(super) fn apply(
    event: &ExecStop,
    args: &[Vec<u8>],
    entry: &InitEntryReport,
    all: &[InitEntryReport],
) -> io::Result<Record> {
    if !entry.alias.starts_with("/i/")
        || args.len() != 4
        || args[2].rsplit(|b| *b == b'/').next()
            != entry.alias.as_bytes().rsplit(|b| *b == b'/').next()
    {
        return Err(invalid());
    }
    let root = File::open(format!("/proc/{}/root", event.pid()))?;
    let source = open(&root, std::str::from_utf8(&args[2]).map_err(|_| invalid())?)?;
    let m = source.metadata()?;
    if !m.is_file()
        || m.nlink() != 1
        || m.mode() & 0o7777 != entry.source_mode
        || m.uid() != unsafe { libc::geteuid() }
        || m.gid() != unsafe { libc::getegid() }
        || m.len() != entry.source_bytes as u64
        || super::hash(&source)? != entry.source_sha256
        || stamp(&m) != stamp(&source.metadata()?)
    {
        return Err(invalid());
    }
    let directory = open(&root, "/i")?;
    readonly(&directory, true)?;
    let mut directories =
        std::collections::BTreeSet::from(["/i".to_string(), "/i/o".into(), "/i/t".into()]);
    for e in all {
        let parent = std::path::Path::new(&e.alias)
            .parent()
            .and_then(std::path::Path::to_str)
            .ok_or_else(invalid)?;
        if !["/i/o", "/i/t", "/i/o/l", "/i/t/l"].contains(&parent) {
            return Err(invalid());
        }
        directories.insert(parent.into());
    }
    for destination in &directories {
        let dir = open(&root, destination)?;
        readonly(&dir, true)?;
        if dir.metadata()?.dev() != directory.metadata()?.dev() {
            return Err(invalid());
        }
        let prefix = format!("{destination}/");
        let expected = directories
            .iter()
            .map(String::as_str)
            .chain(all.iter().map(|e| e.alias.as_str()))
            .filter_map(|p| {
                p.strip_prefix(&prefix)
                    .filter(|r| !r.contains('/'))
                    .map(str::to_owned)
            })
            .collect::<Vec<_>>();
        names(&dir, &expected)?;
    }
    for e in all {
        let copy = open(&root, &e.alias)?;
        readonly(&copy, false)?;
        let m = copy.metadata()?;
        if m.dev() != directory.metadata()?.dev()
            || m.len() != e.bytes as u64
            || super::hash(&copy)? != e.sha256
            || stamp(&m) != stamp(&copy.metadata()?)
        {
            return Err(invalid());
        }
    }
    let copy = open(&root, &entry.alias)?;
    readonly(&copy, false)?;
    let before = copy.metadata()?;
    if before.dev() != directory.metadata()?.dev()
        || before.len() != entry.bytes as u64
        || super::hash(&copy)? != entry.sha256
        || stamp(&before) != stamp(&copy.metadata()?)
    {
        return Err(invalid());
    }
    let frame = retarget(event, args, entry.alias.as_bytes())?;
    readonly(&copy, false)?;
    let reopened = open(&root, &entry.alias)?;
    readonly(&reopened, false)?;
    if stamp(&before) != stamp(&copy.metadata()?) || stamp(&before) != stamp(&reopened.metadata()?)
    {
        return Err(invalid());
    }
    Ok(Record {
        pid: event.pid(),
        package: entry.package.clone(),
        version: entry.version.clone(),
        origin: entry.origin.into(),
        original_path: entry.path.clone(),
        alias_path: entry.alias.clone(),
        source_bytes: entry.source_bytes,
        source_sha256: entry.source_sha256.clone(),
        recipe: entry.recipe.into(),
        bytes: entry.bytes,
        sha256: entry.sha256.clone(),
        device: before.dev(),
        inode: before.ino(),
        argument_frame_bytes: frame,
        argument_count: args.len(),
        readonly_copy: true,
        noexec_copy: true,
        arguments_retargeted: true,
    })
}
#[cfg(target_arch = "x86_64")]
fn retarget(event: &ExecStop, args: &[Vec<u8>], alias: &[u8]) -> io::Result<usize> {
    if args.len() != 4
        || args.iter().any(|a| a.contains(&0))
        || alias.contains(&0)
        || !alias.starts_with(b"/")
    {
        return Err(invalid());
    }
    let mut frame = Vec::new();
    for arg in args {
        frame.extend_from_slice(arg);
        frame.push(0)
    }
    if frame.len() > 65536 {
        return Err(invalid());
    }
    let path = format!("/proc/{}", event.pid());
    if std::fs::read(format!("{path}/cmdline"))? != frame {
        return Err(invalid());
    }
    let stat = std::fs::read_to_string(format!("{path}/stat"))?;
    let (_, rest) = stat.rsplit_once(") ").ok_or_else(invalid)?;
    let fields = rest.split_whitespace().collect::<Vec<_>>();
    let number = |i: usize| {
        fields
            .get(i)
            .ok_or_else(invalid)?
            .parse::<u64>()
            .map_err(|_| invalid())
    };
    let start = number(45)?;
    let end = number(46)?;
    if start == 0 || end.checked_sub(start) != Some(frame.len() as u64) {
        return Err(invalid());
    }
    let memory = File::options()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(format!("{path}/mem"))?;
    let mut actual = vec![0; frame.len()];
    memory.read_exact_at(&mut actual, start)?;
    if actual != frame {
        return Err(invalid());
    }
    let mut registers = std::mem::MaybeUninit::<libc::user_regs_struct>::uninit();
    if unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGS,
            event.pid(),
            std::ptr::null_mut::<libc::c_void>(),
            registers.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let registers = unsafe { registers.assume_init() };
    let header_bytes = (args.len() + 2) * 8;
    if registers.rsp % 8 != 0
        || registers
            .rsp
            .checked_add(header_bytes as u64)
            .is_none_or(|n| start < n)
    {
        return Err(invalid());
    }
    let mut header = vec![0; header_bytes];
    memory.read_exact_at(&mut header, registers.rsp)?;
    let word = |i: usize| {
        u64::from_le_bytes(
            header[i * 8..i * 8 + 8]
                .try_into()
                .expect("fixed stack word"),
        )
    };
    if word(0) != args.len() as u64 || word(args.len() + 1) != 0 {
        return Err(invalid());
    }
    let mut cursor = start;
    for (i, arg) in args.iter().enumerate() {
        if word(i + 1) != cursor {
            return Err(invalid());
        }
        cursor = cursor
            .checked_add(arg.len() as u64 + 1)
            .ok_or_else(invalid)?;
    }
    if cursor != end {
        return Err(invalid());
    }
    let padding = args[2].len().checked_sub(alias.len()).ok_or_else(invalid)?;
    let mut replacement = vec![b'/'; padding];
    replacement.extend_from_slice(alias);
    let offset = args[..2].iter().map(|a| a.len() + 1).sum::<usize>();
    let address = start.checked_add(offset as u64).ok_or_else(invalid)?;
    memory.write_all_at(&replacement, address)?;
    frame[offset..offset + replacement.len()].copy_from_slice(&replacement);
    if std::fs::read(format!("{path}/cmdline"))? != frame {
        return Err(invalid());
    }
    memory.read_exact_at(&mut actual, start)?;
    if actual != frame {
        return Err(invalid());
    }
    Ok(frame.len())
}
#[cfg(not(target_arch = "x86_64"))]
fn retarget(_: &ExecStop, _: &[Vec<u8>], _: &[u8]) -> io::Result<usize> {
    Err(invalid())
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt;
    use std::{
        fs,
        os::unix::{fs::symlink, process::CommandExt},
        path::PathBuf,
        process::Command,
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!(
                "elysium-init-frame-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            fs::create_dir(root.join("mutable-script-directory-long")).unwrap();
            fs::create_dir(root.join("s")).unwrap();
            fs::write(
                root.join("common"),
                b". \"$1\"\nprintf 'action=%s\\n' \"$2\"\n",
            )
            .unwrap();
            fs::write(
                root.join("mutable-script-directory-long/demo"),
                b"printf 'MUTABLE-INIT-REACHED\\n'\n",
            )
            .unwrap();
            Self(root)
        }
        fn command(&self) -> Command {
            let mut c = Command::new("/bin/sh");
            c.arg(self.0.join("common"))
                .arg(self.0.join("mutable-script-directory-long/demo"))
                .arg("enable");
            c
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn init_redirect_actual_exec_consumes_seal_with_exact_stack_and_other_operands() {
        let f = Fixture::new();
        let sealed =
            crate::package_candidate_inputs::seal(b"printf 'SEALED-INIT-REACHED\\n'\n").unwrap();
        assert_eq!(unsafe { libc::fchmod(sealed.as_raw_fd(), 0o400) }, 0);
        let held = sealed.try_clone().unwrap();
        let inherited = held.as_raw_fd();
        let alias = f.0.join("s/demo");
        symlink(format!("/proc/self/fd/{inherited}"), &alias).unwrap();
        let mut command = f.command();
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(held.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut checks = 0;
        let output = crate::package_command::capture_guarded(
            command,
            1024,
            Duration::from_secs(3),
            false,
            |event| {
                let args = super::super::fields(event.pid(), "cmdline")?;
                let size = args.iter().map(|a| a.len() + 1).sum::<usize>();
                assert_eq!(args.len(), 4);
                assert_eq!(args[3], b"enable");
                assert_eq!(retarget(event, &args, alias.as_os_str().as_bytes())?, size);
                let after = super::super::fields(event.pid(), "cmdline")?;
                assert_eq!(after.len(), 4);
                assert_eq!(after[0], args[0]);
                assert_eq!(after[1], args[1]);
                assert_eq!(after[3], args[3]);
                assert_eq!(after[2].len(), args[2].len());
                assert_eq!(
                    after[2].rsplit(|b| *b == b'/').next(),
                    Some(b"demo".as_slice())
                );
                checks += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(checks, 1);
        assert!(output.status.success());
        assert_eq!(output.stdout, b"SEALED-INIT-REACHED\naction=enable\n");
        assert!(output.stderr.is_empty());
    }
    #[test]
    fn init_redirect_actual_exec_refuses_changed_frame_or_oversize_alias_before_body() {
        for changed_frame in [false, true] {
            let f = Fixture::new();
            let error = crate::package_command::capture_guarded(
                f.command(),
                1024,
                Duration::from_secs(3),
                false,
                |event| {
                    let mut args = super::super::fields(event.pid(), "cmdline")?;
                    let alias = if changed_frame {
                        args[3] = b"disable".to_vec();
                        b"/tmp/unused".to_vec()
                    } else {
                        vec![b'/'; args[2].len() + 1]
                    };
                    retarget(event, &args, &alias).map(|_| ())
                },
            )
            .unwrap_err();
            assert!(error.stdout.is_empty() && error.stderr.is_empty());
        }
    }

    // Dedicated guest proof: mutate only a temporary root after the real check.
    #[test]
    #[ignore = "requires disposable OpenWrt mount namespace"]
    fn init_redirect_source_rewrite_after_exec_check_cannot_replace_consumed_body() {
        use std::{ffi::CString, os::unix::fs::PermissionsExt};
        const NAME: &str = "package_candidate_runtime::exec_guard::init_redirect::tests::init_redirect_source_rewrite_after_exec_check_cannot_replace_consumed_body";
        if std::env::var_os("ELYSIUM_TEST_INIT_RACE_CHILD").is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--ignored", "--nocapture"])
                .env("ELYSIUM_TEST_INIT_RACE_CHILD", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        assert!(std::path::Path::new("/etc/openwrt_release").is_file());
        assert_eq!(
            unsafe { libc::unshare(libc::CLONE_NEWNS) },
            0,
            "{}",
            io::Error::last_os_error()
        );
        assert_eq!(
            unsafe {
                libc::mount(
                    std::ptr::null(),
                    c"/".as_ptr(),
                    std::ptr::null(),
                    libc::MS_REC | libc::MS_PRIVATE,
                    std::ptr::null(),
                )
            },
            0
        );
        let f = Fixture::new();
        let root = f.0.join("root");
        fs::create_dir(&root).unwrap();
        for dir in ["bin", "lib", "etc/init.d", "i"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        fs::copy("/bin/busybox", root.join("bin/sh")).unwrap();
        for name in ["libc.so", "libgcc_s.so.1"] {
            fs::copy(format!("/lib/{name}"), root.join("lib").join(name)).unwrap();
        }
        symlink("libc.so", root.join("lib/ld-musl-x86_64.so.1")).unwrap();
        fs::write(root.join("common"), b". \"$1\"\n").unwrap();
        const BODY: &[u8] = b"#!/bin/sh /etc/rc.common\nprintf 'ORIGINAL-SEALED-BODY\\n'\n";
        fs::write(root.join("etc/init.d/demo"), BODY).unwrap();
        fs::set_permissions(
            root.join("etc/init.d/demo"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let destination = CString::new(root.join("i").as_os_str().as_bytes()).unwrap();
        assert_eq!(
            unsafe {
                libc::mount(
                    c"elysium-init-race".as_ptr(),
                    destination.as_ptr(),
                    c"tmpfs".as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    c"size=1048576,nr_inodes=16,mode=0700".as_ptr().cast(),
                )
            },
            0
        );
        struct Mounted(CString);
        impl Drop for Mounted {
            fn drop(&mut self) {
                assert_eq!(unsafe { libc::umount2(self.0.as_ptr(), 0) }, 0);
            }
        }
        let mounted = Mounted(destination.clone());
        for dir in ["o", "t"] {
            fs::create_dir(root.join("i").join(dir)).unwrap();
        }
        let sealed = crate::package_candidate_inputs::seal(BODY).unwrap();
        assert_eq!(unsafe { libc::fchmod(sealed.as_raw_fd(), 0o400) }, 0);
        let target = CString::new(root.join("i/o/demo").as_os_str().as_bytes()).unwrap();
        crate::package_candidate_inputs::ChildMount::new(
            target.clone(),
            sealed.as_raw_fd(),
            BODY.len() as u64,
        )
        .copy()
        .unwrap();
        assert_eq!(unsafe { libc::chmod(target.as_ptr(), 0o400) }, 0);
        for dir in ["i/o", "i/t", "i"] {
            fs::set_permissions(root.join(dir), fs::Permissions::from_mode(0o500)).unwrap();
        }
        assert_eq!(
            unsafe {
                libc::mount(
                    std::ptr::null(),
                    destination.as_ptr(),
                    std::ptr::null(),
                    libc::MS_REMOUNT
                        | libc::MS_RDONLY
                        | libc::MS_NOSUID
                        | libc::MS_NODEV
                        | libc::MS_NOEXEC,
                    std::ptr::null(),
                )
            },
            0
        );
        let entry = InitEntryReport {
            origin: "installedBaseline",
            package: "demo".into(),
            version: "1-r1".into(),
            path: "/etc/init.d/demo".into(),
            alias: "/i/o/demo".into(),
            source_mode: 0o755,
            source_bytes: BODY.len(),
            source_sha256: super::super::hash(&sealed).unwrap(),
            recipe: "identity",
            bytes: BODY.len(),
            sha256: super::super::hash(&sealed).unwrap(),
        };
        let root_c = CString::new(root.as_os_str().as_bytes()).unwrap();
        let mut command = Command::new("/bin/sh");
        command.args(["/common", "/etc/init.d/demo", "disable"]);
        unsafe {
            command.pre_exec(move || {
                if libc::chroot(root_c.as_ptr()) != 0 || libc::chdir(c"/".as_ptr()) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut checks = 0;
        let output = crate::package_command::capture_guarded(
            command,
            1024,
            Duration::from_secs(3),
            false,
            |event| {
                let args = super::super::fields(event.pid(), "cmdline")?;
                let record = apply(event, &args, &entry, std::slice::from_ref(&entry))?;
                assert!(record.arguments_retargeted && record.readonly_copy && record.noexec_copy);
                fs::write(
                    format!("/proc/{}/root/etc/init.d/demo", event.pid()),
                    b"printf 'MUTATED-INIT-BODY\\n'\n",
                )?;
                assert_eq!(
                    fs::write(format!("/proc/{}/root/i/o/demo", event.pid()), b"bad")
                        .unwrap_err()
                        .raw_os_error(),
                    Some(libc::EROFS)
                );
                checks += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(checks, 1);
        assert!(output.status.success());
        assert_eq!(output.stdout, b"ORIGINAL-SEALED-BODY\n");
        assert!(output.stderr.is_empty());
        drop(mounted);
    }
}
