//! Native ujail OCI integration, exclusively inside the disposable test guest.
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const BUNDLE: &str = "/tmp/elysium-package-isolation/native";

pub(super) fn profile(root: &str, port: &str) -> Value {
    // Test candidate allowlist, not a reviewed general APK script policy.
    let calls = "read write readv writev close fstat newfstatat stat lstat lseek mmap mprotect munmap brk rt_sigaction rt_sigprocmask rt_sigreturn ioctl pread64 access pipe pipe2 select pselect6 ppoll poll sched_yield mremap msync mincore madvise dup dup2 dup3 nanosleep clock_nanosleep getpid getppid socket connect sendto recvfrom sendmsg recvmsg shutdown bind listen getsockname getpeername setsockopt getsockopt fork vfork execve exit exit_group wait4 waitid kill tkill tgkill uname fcntl flock fsync fdatasync truncate ftruncate getdents getdents64 getcwd chdir fchdir rename renameat renameat2 mkdir mkdirat rmdir creat link linkat unlink unlinkat symlink symlinkat readlink readlinkat chmod fchmod fchmodat chown fchown lchown fchownat umask gettimeofday getuid getgid geteuid getegid getresuid getresgid getgroups getpgid getpgrp setpgid setsid capget sigaltstack statfs fstatfs prctl arch_prctl set_tid_address set_robust_list futex clock_gettime clock_getres sysinfo getrlimit setrlimit prlimit64 utime utimes utimensat getrandom rseq faccessat faccessat2 open openat";
    let namespace_flags: u64 =
        0x00020000 | 0x02000000 | 0x04000000 | 0x08000000 | 0x10000000 | 0x20000000 | 0x40000000;
    json!({
        "ociVersion":"1.0.2", "hostname":"elysium-native-test",
        "root":{"path":root,"readonly":false},
        "process":{"terminal":false,"user":{"uid":0,"gid":0,"additionalGids":[]},
            "args":["/probe","--native-payload",port],"cwd":"/",
            "env":["PATH=/bin:/usr/bin","LC_ALL=C"],"noNewPrivileges":true,
            "capabilities":{"bounding":[],"effective":[],"permitted":[],"inheritable":[],"ambient":[]},
            "rlimits":[{"type":"RLIMIT_NOFILE","soft":64,"hard":64},{"type":"RLIMIT_CORE","soft":0,"hard":0}]},
        "mounts":[{"destination":"/proc","type":"proc","source":"proc","options":["ro","nosuid","nodev","noexec"]}],
        "linux":{"namespaces":[{"type":"mount"},{"type":"pid"},{"type":"network"},{"type":"ipc"},{"type":"uts"},{"type":"cgroup"},{"type":"user"}],
            "uidMappings":[{"containerID":0,"hostID":0,"size":1}],
            "gidMappings":[{"containerID":0,"hostID":0,"size":1}],
            "cgroupsPath":"/elysium-package-probe-native",
            "resources":{"unified":{"memory.max":"67108864","memory.swap.max":"0","memory.oom.group":"1","pids.max":"16","cpu.max":"50000 100000"}},
            "readonlyPaths":["/proc/sys"],
            "maskedPaths":["/proc/kcore","/proc/keys","/proc/timer_list","/proc/sysrq-trigger","/sys"],
            "seccomp":{"defaultAction":"SCMP_ACT_KILL_PROCESS","architectures":["SCMP_ARCH_X86_64"],
                "syscalls":[{"names":calls.split_whitespace().collect::<Vec<_>>(),"action":"SCMP_ACT_ALLOW"},
                    {"names":["clone"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":namespace_flags,"valueTwo":0,"op":"SCMP_CMP_MASKED_EQ"}]},
                    {"names":["clone3"],"action":"SCMP_ACT_ERRNO","errnoRet":38},
                    {"names":["keyctl"],"action":"SCMP_ACT_ERRNO","errnoRet":13},
                    {"names":["mount","unshare"],"action":"SCMP_ACT_ERRNO","errnoRet":1}]}}
    })
}

pub fn run(port: &str) -> Result<Value, String> {
    let root = format!("{BUNDLE}/rootfs");
    fs::create_dir(BUNDLE).map_err(|e| e.to_string())?;
    fs::create_dir(&root).map_err(|e| e.to_string())?;
    for name in [
        "etc",
        "tmp",
        "proc",
        "sys",
        "dev",
        "test-mount",
        "bin",
        "lib",
        "var",
    ] {
        fs::create_dir(format!("{root}/{name}")).map_err(|e| e.to_string())?;
    }
    fs::copy(
        std::env::current_exe().map_err(|e| e.to_string())?,
        format!("{root}/probe"),
    )
    .map_err(|e| e.to_string())?;
    fs::copy("/bin/busybox", format!("{root}/bin/busybox")).map_err(|e| e.to_string())?;
    fs::copy(
        "/lib/ld-musl-x86_64.so.1",
        format!("{root}/lib/ld-musl-x86_64.so.1"),
    )
    .map_err(|e| e.to_string())?;
    fs::copy("/lib/libgcc_s.so.1", format!("{root}/lib/libgcc_s.so.1"))
        .map_err(|e| e.to_string())?;
    symlink("busybox", format!("{root}/bin/sh")).map_err(|e| e.to_string())?;
    fs::write(format!("{root}/fixture.sh"), b"#!/bin/sh\nset -eu\nprintf 'isolated-shell-write\\n' > /etc/hook-output\nread value < /etc/hook-output\n[ \"$value\" = isolated-shell-write ]\n").map_err(|e| e.to_string())?;
    let config = profile(&root, port);
    fs::write(
        format!("{BUNDLE}/config.json"),
        serde_json::to_vec_pretty(&config).unwrap(),
    )
    .map_err(|e| e.to_string())?;
    let group = super::resources::NativeGroup::new()?;
    let mut child = Command::new("/sbin/ujail")
        .args(["-E", "-i", "-n", "elysium-package-native", "-J", BUNDLE])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| e.to_string())?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if child.try_wait().map_err(|e| e.to_string())?.is_some() {
            break;
        }
        if Instant::now() >= deadline {
            group.kill()?;
            let _ = child.kill();
            let _ = child.wait();
            return Err("native ujail timed out".to_owned());
        }
        thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!("native ujail exited {}", output.status));
    }
    fs::write(format!("{BUNDLE}/stdout.log"), &output.stdout).map_err(|e| e.to_string())?;
    // ujail writes its own informational log to stdout. The controlled payload
    // publishes a separate, newly-created report; no log fragments are parsed.
    let payload: Value = serde_json::from_slice(
        &fs::read(format!("{root}/tmp/native-report.json"))
            .map_err(|e| format!("native report missing: {e}"))?,
    )
    .map_err(|e| format!("native payload report: {e}"))?;
    let limits = group.verify_and_remove()?;
    if fs::read(format!("{root}/etc/hook-output")).map_err(|e| e.to_string())?
        != b"isolated-shell-write\n"
    {
        return Err("native shell did not write candidate root".to_owned());
    }
    if Path::new("/etc/hook-output").exists() || Path::new("/etc/script-created").exists() {
        return Err("candidate write reached the outer system".to_owned());
    }
    Ok(
        json!({"payload":payload,"limits":limits,"config":config,"shellWriteConfined":true,"testOnly":true}),
    )
}
