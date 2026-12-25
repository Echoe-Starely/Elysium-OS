//! Mandatory kernel prerequisite for native APK writes, not a per-script guard.
//! Uses the frozen APK's executable memfd flags and all six seal bits. Nothing
//! from the candidate, environment or caller selects the bytes or expectations.
use std::{
    fs::File,
    io::{self, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{FileExt, MetadataExt},
    },
};

const BODY: &[u8] = b"elysium APK script seal prerequisite\n";
const SEALS: i32 = libc::F_SEAL_SEAL
    | libc::F_SEAL_SHRINK
    | libc::F_SEAL_GROW
    | libc::F_SEAL_WRITE
    | libc::F_SEAL_FUTURE_WRITE
    | libc::F_SEAL_EXEC;

fn invalid() -> io::Error {
    io::Error::other("candidate APK executable script seals unavailable")
}
fn create(flags: u32) -> io::Result<File> {
    let fd = unsafe { libc::memfd_create(c"elysium-apk-script-seals".as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn verify(file: &File) -> io::Result<()> {
    let before = file.metadata()?;
    if !before.is_file()
        || before.nlink() != 0
        || before.len() != BODY.len() as u64
        || before.mode() & 0o111 != 0o111
        || unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) } != SEALS
    {
        return Err(invalid());
    }
    let mut bytes = [0; BODY.len()];
    file.read_exact_at(&mut bytes, 0)?;
    if bytes != BODY || file.metadata()?.len() != before.len() {
        return Err(invalid());
    }
    Ok(())
}
fn prerequisite() -> io::Result<()> {
    // CLOEXEC is additional descriptor hygiene for this probe. APK retains its
    // own script FD across exec; this prerequisite never passes its FD onward.
    let mut file = create(libc::MFD_CLOEXEC | libc::MFD_EXEC | libc::MFD_ALLOW_SEALING)?;
    file.write_all(BODY)?;
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, SEALS) } != 0 {
        return Err(io::Error::last_os_error());
    }
    verify(&file)
}
pub(crate) fn admit_write<T>(write: impl FnOnce() -> T) -> io::Result<T> {
    prerequisite().map_err(|error| io::Error::other(format!("{}: {error}", invalid())))?;
    // prerequisite's FD has already closed. Any failure returns before the
    // caller can spawn the native write command, without a fallback or retry.
    Ok(write())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, process::Command};

    #[test]
    fn complete_executable_seals_admit_native_write_exactly_once() {
        let called = Cell::new(0);
        let result = admit_write(|| {
            called.set(called.get() + 1);
            7
        })
        .unwrap();
        assert_eq!(result, 7);
        assert_eq!(called.get(), 1);
    }

    #[test]
    fn missing_seals_wrong_body_and_nonexecutable_memfd_are_refused() {
        let mut changed = BODY.to_vec();
        changed[0] ^= 1;
        for (flags, seals, body) in [
            (libc::MFD_EXEC, 0, BODY),
            (libc::MFD_EXEC, SEALS & !libc::F_SEAL_EXEC, BODY),
            (libc::MFD_EXEC, SEALS, b"bad".as_slice()),
            (libc::MFD_EXEC, SEALS, changed.as_slice()),
            (libc::MFD_NOEXEC_SEAL, SEALS, BODY),
        ] {
            let mut file = create(flags | libc::MFD_ALLOW_SEALING | libc::MFD_CLOEXEC).unwrap();
            file.write_all(body).unwrap();
            assert_eq!(
                unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) },
                0
            );
            assert!(verify(&file).is_err());
        }
    }

    // Only compiled into the test ELF. A fresh subprocess avoids adding a
    // seccomp filter to the test runner or using post-fork Rust allocation.
    #[test]
    fn kernel_refusals_prevent_native_write_and_close_the_probe() {
        const CASE: &str = "ELYSIUM_TEST_SCRIPT_SEALS_DENIAL";
        if let Ok(case) = std::env::var(CASE) {
            let before = std::fs::read_dir("/proc/self/fd").unwrap().count();
            let refusal = match case.as_str() {
                "descriptor" => Some((libc::SYS_memfd_create, None, libc::EMFILE)),
                "memory" => Some((libc::SYS_memfd_create, None, libc::ENOMEM)),
                "write" => {
                    // Real file-size exhaustion, without filling a guest disk.
                    let limit = libc::rlimit {
                        rlim_cur: 0,
                        rlim_max: 0,
                    };
                    assert_ne!(
                        unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) },
                        libc::SIG_ERR
                    );
                    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limit) }, 0);
                    None
                }
                "add" => Some((libc::SYS_fcntl, Some(libc::F_ADD_SEALS), libc::EPERM)),
                "get" => Some((libc::SYS_fcntl, Some(libc::F_GET_SEALS), libc::EINVAL)),
                "read" => Some((libc::SYS_pread64, None, libc::EIO)),
                _ => panic!("unknown test denial"),
            };
            if let Some((syscall, operation, errno)) = refusal {
                deny(syscall, operation, errno);
            }
            let called = Cell::new(false);
            let error = admit_write(|| called.set(true)).unwrap_err();
            assert!(!called.get());
            assert!(
                error
                    .to_string()
                    .contains("executable script seals unavailable")
            );
            assert_eq!(std::fs::read_dir("/proc/self/fd").unwrap().count(), before);
            println!("SCRIPT_SEALS_DENIAL_PASS {case}");
            return;
        }
        for case in ["descriptor", "memory", "write", "add", "get", "read"] {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "package_candidate_script_seals::tests::kernel_refusals_prevent_native_write_and_close_the_probe",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CASE, case)
                .output()
                .unwrap();
            assert!(output.status.success(), "{case}: {output:?}");
            assert!(
                String::from_utf8_lossy(&output.stdout)
                    .contains(&format!("SCRIPT_SEALS_DENIAL_PASS {case}"))
            );
        }
    }

    fn deny(syscall: libc::c_long, operation: Option<i32>, errno: i32) {
        fn instruction(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
            libc::sock_filter { code, jt, jf, k }
        }
        // x86-64 seccomp_data: nr at 0, arch at 4, args[1] at 24.
        let mut filter = vec![
            instruction(0x20, 0, 0, 4),
            instruction(0x15, 1, 0, 0xc000003e),
            instruction(0x06, 0, 0, 0x80000000),
            instruction(0x20, 0, 0, 0),
            instruction(
                0x15,
                0,
                if operation.is_some() { 3 } else { 1 },
                syscall as u32,
            ),
        ];
        if let Some(operation) = operation {
            filter.push(instruction(0x20, 0, 0, 24));
            filter.push(instruction(0x15, 0, 1, operation as u32));
        }
        filter.push(instruction(0x06, 0, 0, 0x00050000 | errno as u32));
        filter.push(instruction(0x06, 0, 0, 0x7fff0000));
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        assert_eq!(
            unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) },
            0
        );
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_SECCOMP, 2, &program) }, 0);
    }
}
