//! Destructive primitives are exercised only inside a disposable OpenWrt guest.
//! This is a platform capability probe, not a package execution authorization.
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_app_health.rs"]
mod app_health;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_budget.rs"]
mod budget;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_candidate.rs"]
mod candidate;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_candidate_execution.rs"]
mod candidate_execution;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_commit_guard.rs"]
mod commit_guard;
#[cfg(target_os = "linux")]
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_coordinator_crash.rs"]
mod coordinator_crash;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_durable.rs"]
mod durable;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_execution_image.rs"]
mod execution_image;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_guardian.rs"]
mod guardian;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_native.rs"]
mod native;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_owned_execution.rs"]
mod owned_execution;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_owned_guardian.rs"]
mod owned_guardian;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_owned_handoff.rs"]
mod owned_handoff;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_owned_workload.rs"]
mod owned_workload;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_parent.rs"]
mod parent;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_persistence.rs"]
mod persistence;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_prepared_plan.rs"]
mod prepared_plan;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_private_candidate.rs"]
mod private_candidate;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_private_mount.rs"]
mod private_mount;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_private_recovery.rs"]
mod private_recovery;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_procd_health.rs"]
mod procd_health;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_product_entry.rs"]
mod product_entry;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_removal.rs"]
mod removal;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_reserved.rs"]
mod reserved;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_resources.rs"]
mod resources;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_services.rs"]
mod services;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_startup.rs"]
mod startup;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_storage.rs"]
mod storage;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_supervision.rs"]
mod supervision;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_supervisor_crash.rs"]
mod supervisor_crash;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_upgrade.rs"]
mod upgrade;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_worker.rs"]
mod worker;
#[cfg(target_os = "linux")]
#[path = "support/package_isolation_workload_reboot.rs"]
mod workload_reboot;
#[cfg(target_os = "linux")]
mod linux {
    use serde_json::{Value, json};
    use std::ffi::CString;
    use std::fs;
    use std::io;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::os::unix::fs::symlink;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::os::unix::process::ExitStatusExt;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    const ROOT: &str = "/tmp/elysium-package-isolation";
    const SENTINEL: &str = "/tmp/elysium-package-isolation/host-only";
    const SOCKET: &str = "/tmp/elysium-package-isolation/host.sock";
    const LIMIT: Duration = Duration::from_secs(15);

    fn check(ok: bool, message: &str) -> Result<(), String> {
        if ok { Ok(()) } else { Err(message.to_owned()) }
    }

    fn syscall(result: i32, operation: &str) -> Result<(), String> {
        if result == -1 {
            Err(format!("{operation}: {}", io::Error::last_os_error()))
        } else {
            Ok(())
        }
    }

    fn mount(
        source: &str,
        target: &str,
        kind: &str,
        flags: libc::c_ulong,
        data: &str,
    ) -> Result<(), String> {
        let strings = [source, target, kind, data].map(|s| CString::new(s).unwrap());
        // SAFETY: all strings are NUL terminated and valid for this call only.
        syscall(
            unsafe {
                libc::mount(
                    strings[0].as_ptr(),
                    strings[1].as_ptr(),
                    strings[2].as_ptr(),
                    flags,
                    strings[3].as_ptr().cast(),
                )
            },
            "mount",
        )
    }

    fn ns(name: &str) -> Result<String, String> {
        fs::read_link(format!("/proc/self/ns/{name}"))
            .map(|p| p.to_string_lossy().into_owned())
            .map_err(|e| e.to_string())
    }

    fn namespaces() -> Result<Value, String> {
        let mut result = serde_json::Map::new();
        for name in ["mnt", "pid", "net", "ipc", "uts", "cgroup", "user"] {
            result.insert(name.to_owned(), json!(ns(name)?));
        }
        Ok(Value::Object(result))
    }

    fn capture(args: &[&str]) -> Result<Value, String> {
        let executable = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut child = Command::new(executable)
            .args(args)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| e.to_string())?;
        let deadline = Instant::now() + LIMIT;
        loop {
            match child.try_wait().map_err(|e| e.to_string())? {
                Some(status) => {
                    check(status.success(), &format!("child {args:?}: {status}"))?;
                    let output = child.wait_with_output().map_err(|e| e.to_string())?;
                    return serde_json::from_slice(&output.stdout).map_err(|e| e.to_string());
                }
                None if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
                None => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("child {args:?}: timeout"));
                }
            }
        }
    }

    fn parent_death_guard() -> Result<(), String> {
        // SAFETY: affects only this fresh, single-threaded probe process.
        syscall(
            unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) },
            "parent death guard",
        )?;
        // The wrapper and namespace-init are started synchronously by a live parent.
        // The initial setup process has a host-visible parent; PID 1 has getppid=0.
        Ok(())
    }

    fn unshare() -> Result<(), String> {
        parent_death_guard()?;
        let flags = libc::CLONE_NEWNS
            | libc::CLONE_NEWPID
            | libc::CLONE_NEWNET
            | libc::CLONE_NEWIPC
            | libc::CLONE_NEWUTS
            | libc::CLONE_NEWCGROUP;
        // SAFETY: isolated probe process only; no library caller is re-namespaced.
        syscall(unsafe { libc::unshare(flags) }, "unshare six namespaces")?;
        mount("", "/", "", libc::MS_REC | libc::MS_PRIVATE, "")
    }

    fn drop_privileges_and_filter() -> Result<(), String> {
        let last_capability: i32 = fs::read_to_string("/proc/sys/kernel/cap_last_cap")
            .map_err(|e| e.to_string())?
            .trim()
            .parse()
            .map_err(|_| "invalid capability maximum")?;
        check(
            (0..=63).contains(&last_capability),
            "unsupported capability maximum",
        )?;
        // SAFETY: one-way restrictions applied only to the isolated test process.
        unsafe {
            syscall(
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0),
                "no_new_privs",
            )?;
            syscall(
                libc::prctl(
                    libc::PR_CAP_AMBIENT,
                    libc::PR_CAP_AMBIENT_CLEAR_ALL,
                    0,
                    0,
                    0,
                ),
                "clear ambient capabilities",
            )?;
            for capability in 0..=last_capability {
                syscall(
                    libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0),
                    "drop bounding capability",
                )?;
            }
            #[repr(C)]
            struct Header {
                version: u32,
                pid: i32,
            }
            #[repr(C)]
            #[derive(Clone, Copy)]
            struct Data {
                effective: u32,
                permitted: u32,
                inheritable: u32,
            }
            let header = Header {
                version: 0x20080522,
                pid: 0,
            };
            let data = [Data {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            }; 2];
            syscall(
                libc::syscall(libc::SYS_capset, &header, data.as_ptr()) as i32,
                "clear capability sets",
            )?;
            // Deliberately minimal test filter: proves filtering survives exec.
            // NOT a production syscall allowlist or a complete security boundary.
            let mut filter = [
                libc::sock_filter {
                    code: 0x20,
                    jt: 0,
                    jf: 0,
                    k: 4,
                },
                libc::sock_filter {
                    code: 0x15,
                    jt: 1,
                    jf: 0,
                    k: 0xc000003e,
                },
                libc::sock_filter {
                    code: 0x06,
                    jt: 0,
                    jf: 0,
                    k: libc::SECCOMP_RET_KILL_PROCESS,
                },
                libc::sock_filter {
                    code: 0x20,
                    jt: 0,
                    jf: 0,
                    k: 0,
                },
                libc::sock_filter {
                    code: 0x15,
                    jt: 0,
                    jf: 1,
                    k: libc::SYS_getppid as u32,
                },
                libc::sock_filter {
                    code: 0x06,
                    jt: 0,
                    jf: 0,
                    k: libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
                },
                libc::sock_filter {
                    code: 0x06,
                    jt: 0,
                    jf: 0,
                    k: libc::SECCOMP_RET_ALLOW,
                },
            ];
            let program = libc::sock_fprog {
                len: filter.len() as u16,
                filter: filter.as_mut_ptr(),
            };
            syscall(
                libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    &program,
                    0,
                    0,
                ),
                "seccomp filter",
            )?;
        }
        Ok(())
    }

    fn inside(port: &str) -> Result<Value, String> {
        parent_death_guard()?;
        check(
            std::process::id() == 1,
            "private PID namespace init must be PID 1",
        )?;
        let private_namespaces = namespaces()?;
        let executable = std::env::current_exe().map_err(|e| e.to_string())?;
        let new_root = format!("{ROOT}/root");
        mount(
            "tmpfs",
            &new_root,
            "tmpfs",
            libc::MS_NOSUID | libc::MS_NODEV,
            "size=32m,nr_inodes=128,mode=0700",
        )?;
        for name in ["old", "proc", "dev", "tmp", "etc", "var", "test-mount"] {
            fs::create_dir(format!("{new_root}/{name}")).map_err(|e| e.to_string())?;
        }
        fs::copy(executable, format!("{new_root}/probe")).map_err(|e| e.to_string())?;
        std::env::set_current_dir(&new_root).map_err(|e| e.to_string())?;
        // SAFETY: both paths are controlled, new root is a private tmpfs mount.
        syscall(
            unsafe { libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c"old".as_ptr()) as i32 },
            "pivot_root",
        )?;
        std::env::set_current_dir("/").map_err(|e| e.to_string())?;
        // SAFETY: detach the old host tree from this private mount namespace.
        syscall(
            unsafe { libc::umount2(c"/old".as_ptr(), libc::MNT_DETACH) },
            "detach old root",
        )?;
        fs::remove_dir("/old").map_err(|e| e.to_string())?;
        mount(
            "proc",
            "/proc",
            "proc",
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC | libc::MS_RDONLY,
            "",
        )?;
        // SAFETY: changing only the newly-created UTS namespace.
        syscall(
            unsafe { libc::sethostname(c"elysium-isolation".as_ptr(), 17) },
            "private hostname",
        )?;
        drop_privileges_and_filter()?;
        let output = Command::new("/probe")
            .args(["--payload", port])
            .env_clear()
            .stdin(Stdio::inherit())
            .output()
            .map_err(|e| e.to_string())?;
        check(
            output.status.success(),
            &format!("payload: {}", String::from_utf8_lossy(&output.stderr)),
        )?;
        let payload: Value = serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())?;
        Ok(json!({"namespaces":private_namespaces,"payload":payload}))
    }

    fn payload(port: &str, native: bool) -> Result<Value, String> {
        let mut checks = Vec::new();
        let mut verify = |name: &str, ok| -> Result<(), String> {
            check(ok, name)?;
            if native {
                eprintln!("native check passed: {name}");
            }
            checks.push(name.to_owned());
            Ok(())
        };
        verify("host-file-hidden", !Path::new(SENTINEL).exists())?;
        verify(
            "host-unix-socket-hidden",
            UnixStream::connect(SOCKET).is_err(),
        )?;
        verify("detached-old-root-hidden", !Path::new("/old").exists())?;
        verify(
            "host-devices-hidden",
            if native {
                fs::read_dir("/dev")
                    .map_err(|e| e.to_string())?
                    .filter_map(Result::ok)
                    .all(|e| {
                        [
                            "null",
                            "zero",
                            "full",
                            "random",
                            "urandom",
                            "tty",
                            "pts",
                            "ptmx",
                            "shm",
                            "fd",
                            "stdin",
                            "stdout",
                            "stderr",
                            "resolv.conf.d",
                        ]
                        .contains(&e.file_name().to_string_lossy().as_ref())
                    })
            } else {
                fs::read_dir("/dev")
                    .map_err(|e| e.to_string())?
                    .next()
                    .is_none()
            },
        )?;
        symlink(SENTINEL, "/escape").map_err(|e| e.to_string())?;
        verify(
            "absolute-symlink-cannot-escape",
            fs::read("/escape").is_err(),
        )?;
        fs::write("/etc/script-created", b"private hook write\n").map_err(|e| e.to_string())?;
        verify(
            "private-write-succeeds",
            fs::read("/etc/script-created").unwrap() == b"private hook write\n",
        )?;
        verify(
            "parent-root-via-proc-hidden",
            !Path::new(&format!("/proc/1/root{SENTINEL}")).exists(),
        )?;
        let address = format!("127.0.0.1:{port}")
            .parse()
            .map_err(|_| "invalid port")?;
        verify(
            "host-tcp-listener-unreachable",
            TcpStream::connect_timeout(&address, Duration::from_millis(200)).is_err(),
        )?;
        let interfaces = fs::read_to_string("/proc/net/dev").map_err(|e| e.to_string())?;
        verify(
            "private-network-only-loopback",
            interfaces
                .lines()
                .skip(2)
                .all(|l| l.split(':').next().is_some_and(|name| name.trim() == "lo")),
        )?;
        let status = fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
        for name in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
            verify(
                &format!("{name}-empty-after-exec"),
                status
                    .lines()
                    .any(|l| l == format!("{name}:\t0000000000000000")),
            )?;
        }
        verify(
            "no-new-privileges-after-exec",
            status.lines().any(|l| l == "NoNewPrivs:\t1"),
        )?;
        verify(
            "seccomp-filter-after-exec",
            status.lines().any(|l| l == "Seccomp:\t2"),
        )?;
        // SAFETY: intentionally denied harmless syscall proves the installed filter.
        let denied = unsafe {
            if native {
                libc::syscall(libc::SYS_keyctl, 0, 0, 0, 0, 0)
            } else {
                libc::syscall(libc::SYS_getppid)
            }
        };
        verify(
            "seccomp-denies-selected-syscall",
            denied == -1
                && io::Error::last_os_error().raw_os_error()
                    == Some(if native { libc::EACCES } else { libc::EPERM }),
        )?;
        verify(
            "mount-denied-after-capability-drop",
            mount("tmpfs", "/test-mount", "tmpfs", 0, "size=4096").is_err(),
        )?;
        // SAFETY: requested namespace change is expected to be denied after drop.
        let denied = unsafe { libc::unshare(libc::CLONE_NEWNS) };
        verify(
            "privileged-namespace-creation-denied",
            denied == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EPERM),
        )?;
        let pids: Vec<_> = fs::read_dir("/proc")
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
            .collect();
        verify(
            "private-proc-only-init-and-payload",
            pids.len() == (if native { 1 } else { 2 })
                && pids.contains(&1)
                && pids.contains(&std::process::id()),
        )?;
        if native {
            let descriptors: Vec<i32> = fs::read_dir("/proc/self/fd")
                .map_err(|e| e.to_string())?
                .filter_map(Result::ok)
                .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
                .collect();
            // The directory iterator is closed before checking, so only genuinely
            // inherited descriptors remain. Include descriptors above RLIMIT_NOFILE.
            let leaked = descriptors
                .into_iter()
                .any(|fd| fd > 2 && unsafe { libc::fcntl(fd, libc::F_GETFD) } != -1);
            verify("native-no-extra-inherited-descriptors", !leaked)?;
            verify(
                "native-sysfs-masked",
                match fs::read_dir("/sys") {
                    Ok(mut entries) => entries.next().is_none(),
                    Err(error) => error.kind() == io::ErrorKind::PermissionDenied,
                },
            )?;
            verify(
                "native-proc-sys-readonly",
                fs::OpenOptions::new()
                    .write(true)
                    .open("/proc/sys/kernel/hostname")
                    .is_err(),
            )?;
            let denied = Command::new("/probe")
                .arg("--native-denied")
                .status()
                .map_err(|e| e.to_string())?;
            verify(
                "native-default-deny-kills-unlisted-syscall",
                denied.signal() == Some(libc::SIGSYS)
                    && Path::new("/tmp/denied-started").exists()
                    && !Path::new("/tmp/denied-survived").exists(),
            )?;
            let shell = Command::new("/bin/sh")
                .arg("/fixture.sh")
                .status()
                .map_err(|e| e.to_string())?;
            verify("native-shell-runs-with-filter", shell.success())?;
            verify(
                "native-shell-write-visible-only-in-candidate",
                fs::read("/etc/hook-output").map_err(|e| e.to_string())?
                    == b"isolated-shell-write\n",
            )?;
        }
        let report = json!({"checks":checks,"pid":std::process::id(),"namespaces":namespaces()?});
        if native {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open("/tmp/native-report.json")
                .and_then(|mut file| file.write_all(&serde_json::to_vec(&report).unwrap()))
                .map_err(|e| e.to_string())?;
        }
        Ok(report)
    }

    pub fn run() -> Result<Value, String> {
        let args: Vec<_> = std::env::args().skip(1).collect();
        match args.first().map(String::as_str) {
            Some("--candidate") if args.len() == 1 => super::candidate::run(),
            Some("--coordinator-crash") if args.len() == 1 => super::coordinator_crash::run(),
            Some("--owned-workload-seed-reboot") if args.len() == 1 => super::workload_reboot::seed(),
            Some("--owned-workload-after-reboot") if args.len() == 1 => super::workload_reboot::recover(),
            Some("--owned-workload-self-recovery") if args.len() == 2 => super::owned_workload::self_recovery(&args[1]),
            Some("--owned-execution-owner") if args.len() == 14 => super::private_candidate::owned_owner(&args[1], &args[2..]),
            Some("--owned-guardian") if args.len() == 8 => super::owned_guardian::worker(&args[1], &args[2], &args[3], &args[4..]),
            Some("--owned-candidate-worker") if args.len() == 15 => super::private_candidate::owned_worker(&args[1], &args[2], &args[3..]),
            Some("--owned-guardian-client-probe") if args.len() == 7 => super::owned_guardian::lifecycle_probe(&args[1], &args[2], &args[3..]),
            Some("--owned-forward-probe") if args.len() == 6 => super::owned_handoff::forward_probe(&args[1], &args[2..]),
            Some("--owned-handoff-probe") if args.len() == 6 => super::owned_handoff::probe(&args[1], &args[2..]),
            Some("--owned-workload-owner") if args.len() == 2 => super::owned_workload::owner(&args[1]),
            Some("--parent-supervisor-probe") if args.len() == 7 => super::parent::supervisor(&args[1], &args[2], &args[3..]),
            Some("--candidate-crash-owner") if args.len() == 3 => super::supervisor_crash::owner(&args[1], &args[2]),
            Some("--supervisor-guardian") if args.len() == 5 => super::guardian::worker(&args[1], &args[2], &args[3], &args[4]),
            Some("--supervision-owner") if args.len() == 2 => super::supervision::owner(&args[1]),
            Some("--supervision-worker") if args.len() == 2 => super::supervision::worker(&args[1]),
            Some("--supervision-holder") if args.len() == 3 => super::supervision::holder(&args[1], &args[2]),
            Some("--prepared-candidate-worker") if args.len() == 4 => super::private_candidate::prepared_worker(&args[1], &args[2], &args[3]),
            Some("--private-candidate-worker") if args.len() == 3 => super::private_candidate::worker(&args[1], &args[2]),
            Some("--private-recovery-worker") if args.len() == 4 => super::private_recovery::worker(&args[1], &args[2], &args[3]),
            Some("--private-mount-worker") if args.len() == 4 => super::private_mount::worker(&args[1], &args[2], &args[3]),
            Some("--reserved-recovery") if args.len() == 2 => super::reserved::run(&args[1]),
            Some("--candidate-diagnostics") if args.len() == 2 => super::candidate_execution::diagnostics(&args[1]),
            Some("--candidate-reopen") if args.len() == 4 => super::persistence::reopen(&args[1], &args[2], &args[3]),
            Some("--candidate-payload") if args.len() <= 4 && args[1..].iter().all(|arg|matches!(arg.as_str(),"--test-storage-full"|"--test-persist"|"--product-apk")) => super::candidate::payload(),
            Some("--durable-candidate") if args.len() == 3 => super::durable::observe(&args[1], &args[2]),
            Some("--candidate-storage-fill") if args.len() == 2 => super::storage::fill(&args[1]),
            Some("--candidate-services") if args.len() == 4 => super::services::run(&args[1], &args[2], &args[3]),
            Some("--candidate-services-payload") if args.len() == 1 => super::services::payload(),
            Some("--candidate-removal") if args.len() == 1 => super::removal::run(),
            Some("--candidate-removal-checks") if args.len() == 1 => super::removal::checks(),
            Some("--candidate-install-checks") if args.len()==1 => super::candidate::checks(),
            Some("--candidate-removal-payload") if args.len() == 1 || (args.len() == 2 && matches!(args[1].as_str(), "--sealed-inputs" | "--product-apk")) => super::removal::payload(),
            Some("--candidate-upgrade") if args.len() == 1 => super::upgrade::run(),
            Some("--candidate-upgrade-payload") if args.len() == 2 => super::upgrade::payload(&args[1]),
            Some("--candidate-commit-guard") if args.len() == 2 => super::commit_guard::hook(&args[1]),
            Some("--resource-worker") if args.len() == 3 => {
                super::resources::admit(&args[1])?;
                if args[1] == "isolation" { unshare()?; capture(&["--inside", &args[2]]) }
                else { drop_privileges_and_filter()?; super::resources::workload(&args[1]) }
            }
            Some("--resource-holder") if args.len() == 1 => super::resources::holder(),
            Some("--child") if args.len() == 2 => { unshare()?; capture(&["--inside", &args[1]]) }
            Some("--inside") if args.len() == 2 => inside(&args[1]),
            Some("--payload") if args.len() == 2 => payload(&args[1], false),
            Some("--native-payload") if args.len() == 2 => payload(&args[1], true),
            Some("--native-denied") if args.len() == 1 => {
                fs::write("/tmp/denied-started", b"started").map_err(|e| e.to_string())?;
                // SAFETY: harmless getcpu with no output pointers; the native
                // profile intentionally excludes it and must kill this child.
                unsafe { libc::syscall(libc::SYS_getcpu, std::ptr::null_mut::<u32>(), std::ptr::null_mut::<u32>(), std::ptr::null_mut::<u8>()) };
                fs::write("/tmp/denied-survived", b"unexpected").map_err(|e| e.to_string())?;
                Err("unlisted syscall survived".to_owned())
            }
            Some("--ephemeral-openwrt-only") if args.len() == 1 => {
                check(std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() == Ok("disposable-qemu"), "explicit disposable guest marker required")?;
                check(fs::read_to_string("/etc/openwrt_release").map_err(|e| e.to_string())?.contains("25.12.5"), "frozen OpenWrt baseline required")?;
                fs::create_dir(ROOT).map_err(|e| e.to_string())?;
                fs::create_dir(format!("{ROOT}/root")).map_err(|e| e.to_string())?;
                fs::write(SENTINEL, b"host must survive\n").map_err(|e| e.to_string())?;
                let _socket = UnixListener::bind(SOCKET).map_err(|e| e.to_string())?;
                let tcp = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
                let port = tcp.local_addr().map_err(|e| e.to_string())?.port().to_string();
                let host_ns = namespaces()?;
                let hostname = fs::read_to_string("/proc/sys/kernel/hostname").map_err(|e| e.to_string())?;
                let mounts = fs::read_to_string("/proc/self/mountinfo").map_err(|e| e.to_string())?;
                let controller_guard = super::resources::Controllers::enable_for_disposable_guest()?;
                let child = super::resources::run_isolation(&port)?;
                let resources = super::resources::run()?;
                let native = super::native::run(&port)?;
                let mut supervision = super::supervision::run()?;
                let owned_workload = super::owned_workload::run()?;
                let startup = super::startup::run()?;
                for name in ["mnt", "pid", "net", "ipc", "uts", "cgroup", "user"] {
                    check(host_ns[name] != native["payload"]["namespaces"][name], &format!("native namespace {name} did not change"))?;
                }
                let controller_settings = controller_guard.finish()?;
                supervision["ownerFailures"] = super::supervision::owner_failures()?;
                for name in ["mnt", "pid", "net", "ipc", "uts", "cgroup"] {
                    check(host_ns[name] != child["namespaces"][name], &format!("namespace {name} did not change"))?;
                }
                check(namespaces()? == host_ns, "host namespaces changed")?;
                check(fs::read_to_string("/proc/sys/kernel/hostname").unwrap() == hostname, "host hostname changed")?;
                check(fs::read_to_string("/proc/self/mountinfo").unwrap() == mounts, "host mounts changed")?;
                check(fs::read(SENTINEL).unwrap() == b"host must survive\n", "host sentinel changed")?;
                check(fs::read_dir(format!("{ROOT}/root")).unwrap().next().is_none(), "private tmpfs escaped")?;
                Ok(json!({"schemaVersion":1,"testOnly":true,"canExecute":false,
                    "hostNamespaces":host_ns,"isolation":child,"resources":resources,"native":native,"supervision":supervision,"ownedWorkload":owned_workload,"workloadStartup":startup,"controllerSettings":controller_settings,
                    "hostStateUnchanged":true,
                    "cgroupControllers":fs::read_to_string("/sys/fs/cgroup/cgroup.controllers").ok(),
                    "cgroupMounts":mounts.lines().filter(|l| l.contains(" - cgroup")).collect::<Vec<_>>(),
                    "filesystems":fs::read_to_string("/proc/filesystems").map_err(|e| e.to_string())?,
                    "limitations":["candidateFilterNotReviewedForArbitraryPackages","noPackageExecution","noPersistentRecovery"]}))
            }
            _ => Err("usage: ELYSIUM_ISOLATION_GUEST=disposable-qemu package-isolation-probe --ephemeral-openwrt-only".to_owned()),
        }
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    match linux::run() {
        Ok(report) => println!("{}", serde_json::to_string(&report).unwrap()),
        Err(error) => {
            eprintln!("package isolation probe: {error}");
            std::process::exit(1);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("package isolation probe requires Linux");
        std::process::exit(1);
    }
}
