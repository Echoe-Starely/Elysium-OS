// Disposable external pidfd fault injection. No product hook or fault environment.
use super::*;
use std::{
    fs::File,
    io::Read,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{fs::MetadataExt, process::ExitStatusExt},
    },
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

struct FrozenPayload {
    path: PathBuf,
    frozen: bool,
}
fn launcher_libraries(pid: u32, apk: u32) -> io::Result<Value> {
    let maps=fs::read_to_string(proc_path(pid,"maps"))?;
    let mut libraries=Vec::new();
    for (name,source) in [
        ("libc.so","/lib/libc.so"),("libgcc_s.so.1","/lib/libgcc_s.so.1"),
        ("libubox.so.20260213","/lib/libubox.so.20260213"),
        ("libubus.so.20251202","/lib/libubus.so.20251202"),
        ("libuci.so.20250120","/lib/libuci.so.20250120"),
        ("libblobmsg_json.so.20260213","/lib/libblobmsg_json.so.20260213"),
        ("libjson-c.so.5","/usr/lib/libjson-c.so.5.4.0")
    ] {
        let path=proc_path(pid,&format!("root/lib/{name}"));
        let file=File::open(&path)?;let metadata=file.metadata()?;
        let host=fs::metadata(source)?;
        let sha256=digest_file(&path)?;
        let mut stat:libc::statvfs=unsafe {std::mem::zeroed()};
        let mapped=maps.lines().any(|line| {
            let parts=line.split_whitespace().take(5).collect::<Vec<_>>();
            parts.len()==5 && parts[1].contains('x')
                && parts[3]==format!("{:02x}:{:02x}",libc::major(metadata.dev()),libc::minor(metadata.dev()))
                && parts[4]==metadata.ino().to_string()
        });
        if !metadata.is_file() || metadata.nlink()!=1 || metadata.mode() & 0o7777 !=0o500
            || (metadata.dev(),metadata.ino())==(host.dev(),host.ino())
            || metadata.len()!=host.len() || sha256!=digest_file(Path::new(source))? || !mapped
            || unsafe {libc::fstatvfs(file.as_raw_fd(),&mut stat)}!=0 || stat.f_flag&libc::ST_RDONLY==0 {
            return Err(io::Error::other("outer launcher library mapping differs"));
        }
        let alternate=path.with_extension("tamper-probe");
        if fs::write(&path,b"tamper").unwrap_err().raw_os_error()!=Some(libc::EROFS)
            || fs::rename(&path,&alternate).is_ok() || fs::remove_file(&path).is_ok()
            || fs::hard_link(&path,&alternate).is_ok() || digest_file(&path)?!=sha256 {
            return Err(io::Error::other("outer launcher library mutation was not refused"));
        }
        libraries.push(json!({"name":name,"source":source,"bytes":metadata.len(),"sha256":sha256,
            "device":metadata.dev(),"inode":metadata.ino(),"mappedExecutable":true}));
    }
    let selector=proc_path(pid,"root/lib/ld-musl-x86_64.so.1");
    if fs::read_link(&selector)?!=Path::new("libc.so") || fs::remove_file(&selector).is_ok()
        || fs::read(proc_path(apk,"environ"))?.split(|b|*b==0).filter(|e|e.starts_with(b"LD_")).collect::<Vec<_>>() != [b"LD_LIBRARY_PATH=/candidate-apk-tools".as_slice()] {
        return Err(io::Error::other("outer loader selector or child environment differs"));
    }
    Ok(json!({"files":libraries,"maps":maps,"readonly":true,"mutationRefusals":29,
        "loaderEnvironmentNotInherited":true,"helperLibraryPath":"/candidate-apk-tools","canExecute":false}))
}
impl FrozenPayload {
    fn freeze(run: &str) -> io::Result<Self> {
        let mut value = Self {
            path: PathBuf::from(format!("/sys/fs/cgroup/elysium-packages/run-{run}/payload")),
            frozen: false,
        };
        fs::write(value.path.join("cgroup.freeze"), b"1")?;
        value.frozen = true;
        let until = Instant::now() + Duration::from_secs(2);
        while !fs::read_to_string(value.path.join("cgroup.events"))?
            .lines()
            .any(|l| l == "frozen 1")
        {
            if Instant::now() >= until {
                return Err(io::Error::other("owned payload freeze not observed"));
            }
            thread::sleep(Duration::from_millis(1));
        }
        Ok(value)
    }
    fn thaw(mut self) -> io::Result<()> {
        fs::write(self.path.join("cgroup.freeze"), b"0")?;
        self.frozen = false;
        Ok(())
    }
}
impl Drop for FrozenPayload {
    fn drop(&mut self) {
        if self.frozen {
            let _ = fs::write(self.path.join("cgroup.freeze"), b"0");
        }
    }
}

pub fn mode(value: &str) -> io::Result<()> {
    if matches!(value, "worker" | "supervisor" | "coordinator")
        || super::hook_faults::valid_mode(value)
        || value == "upgrade-observe"
    {
        Ok(())
    } else {
        Err(io::Error::other("unknown disposable configured fault"))
    }
}
pub(super) fn child(arguments: &[&str]) -> io::Result<Child> {
    Command::new(std::env::current_exe()?)
        .env_clear()
        .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(
            File::options().write(true).create_new(true).open(path(
                if arguments[0] == "monitor-fault" {
                    "fault-monitor.stderr"
                } else {
                    "fault-child.stderr"
                },
            ))?,
        ))
        .spawn()
}
pub fn execute(
    session: elysiumd::package_candidate_service::Session<'_>,
    source: &File,
    expected: &str,
    fault: &str,
    plan: &str,
) -> io::Result<()> {
    let mut monitor = child(&[
        "monitor-fault",
        fault,
        &std::process::id().to_string(),
        plan,
        expected,
    ])?;
    let result = session.run_product(source, expected);
    let status = monitor.wait()?;
    assert!(status.success(), "fault monitor failed");
    let completed = result?;
    assert!(completed.report.kernel_quiescent);
    let output = completed.output.map_err(io::Error::other)?;
    let supervisor = if fault == "worker" {
        // main deliberately exits 2 after emitting a stopped-but-failed worker
        // report. Kernel cleanup must never turn that failure into exit zero.
        assert_eq!(
            output.status.code(),
            Some(2),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stderr).trim(),
            "elysiumd candidate entry refused: worker failed after cleanup"
        );
        let report: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(report["workerSuccess"], false);
        assert_eq!(report["workerExitCode"], Value::Null);
        assert_eq!(report["kernelQuiescent"], true);
        Some(report)
    } else {
        assert_eq!(fault, "supervisor");
        assert_eq!(output.status.signal(), Some(libc::SIGKILL));
        None
    };
    detached()?;
    save(
        "fault-completed.json",
        &json!({"parent":completed.report,"supervisor":supervisor,"supervisorSignal":output.status.signal(),"supervisorExitCode":output.status.code(),"stdout":String::from_utf8_lossy(&output.stdout),"stderr":String::from_utf8_lossy(&output.stderr),"coveredRootsRestored":fs::read_dir(path("rr"))?.next().is_none() && fs::read_dir(path("cr"))?.next().is_none()}),
    )
}

struct Pin {
    pid: u32,
    handle: File,
}
impl Pin {
    fn open(pid: u32) -> io::Result<Self> {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            pid,
            handle: unsafe { File::from_raw_fd(fd as i32) },
        })
    }
    fn signal(&self, signal: i32) -> io::Result<()> {
        if unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.handle.as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        } < 0
        {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
    fn exited(&self) -> io::Result<bool> {
        let mut p = libc::pollfd {
            fd: self.handle.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut p, 1, 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(p.revents & libc::POLLIN != 0)
    }
}
fn proc_path(pid: u32, name: &str) -> PathBuf {
    PathBuf::from(format!("/proc/{pid}/{name}"))
}
pub(super) fn digest_file(path: &Path) -> io::Result<String> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(8 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 8 * 1024 * 1024 {
        return Err(io::Error::other("oversized observed executable"));
    }
    Ok(format!("{:x}", Sha256::digest(bytes)))
}
fn parent(pid: u32) -> io::Result<u32> {
    fs::read_to_string(proc_path(pid, "status"))?
        .lines()
        .find_map(|l| l.strip_prefix("PPid:"))
        .ok_or_else(|| io::Error::other("missing process parent"))?
        .trim()
        .parse()
        .map_err(io::Error::other)
}
fn arguments(pid: u32) -> io::Result<Vec<Vec<u8>>> {
    Ok(fs::read(proc_path(pid, "cmdline"))?
        .split(|b| *b == 0)
        .filter(|b| !b.is_empty())
        .map(<[u8]>::to_vec)
        .collect())
}
fn entry(pid: u32, role: &str, plan: &str, expected: &str) -> io::Result<Pin> {
    let pin = Pin::open(pid)?;
    let args = arguments(pid)?;
    let flag = format!("--package-candidate-{role}");
    if args.get(1).map(Vec::as_slice) != Some(flag.as_bytes())
        || args.get(2).map(Vec::as_slice) != Some(plan.as_bytes())
        || digest_file(&proc_path(pid, "exe"))? != expected
    {
        return Err(io::Error::other("observed fixed entry differs"));
    }
    let exe = File::open(proc_path(pid, "exe"))?;
    if exe.metadata()?.nlink() != 0
        || unsafe { libc::fcntl(exe.as_raw_fd(), libc::F_GET_SEALS) } != 15
    {
        return Err(io::Error::other(
            "observed entry is not original sealed ELF",
        ));
    }
    Ok(pin)
}
pub fn monitor(args: &[String]) -> io::Result<()> {
    guard()?;
    let fault = &args[0];
    mode(fault)?;
    let owner = args[1].parse::<u32>().map_err(io::Error::other)?;
    assert_eq!(unsafe { libc::getppid() } as u32, owner);
    let owner_pin = Pin::open(owner)?;
    let plan = &args[2];
    let expected = &args[3];
    assert!(elysiumd::package_transaction::fingerprint(plan));
    assert!(elysiumd::package_transaction::fingerprint(expected));
    let upgrading = if matches!(fault.as_str(), "worker" | "supervisor" | "coordinator") {
        let prepared: Value = serde_json::from_slice(&fs::read(path("fault-prepared.json"))?)?;
        let original: Plan = serde_json::from_value(prepared["plan"].clone())?;
        original.validate().map_err(io::Error::other)?;
        assert_eq!(original.digest(), *plan);
        original.action == elysiumd::package_preflight::Action::Upgrade
    } else {
        fault == "upgrade-observe"
    };
    let apk_hash = digest_file(Path::new("/usr/bin/apk"))?;
    let native = [
        ("apk", "/usr/bin/apk"),
        ("libc.so", "/lib/libc.so"),
        ("libmbedcrypto.so.16", "/usr/lib/libmbedcrypto.so.3.6.6"),
        ("libz.so.1", "/usr/lib/libz.so.1.3.1"),
        ("libgcc_s.so.1", "/lib/libgcc_s.so.1"),
        ("busybox", "/bin/busybox"),
    ]
    .map(|(name, source)| Ok((name, digest_file(Path::new(source))?)))
    .into_iter()
    .collect::<io::Result<Vec<_>>>()?;
    let deadline = Instant::now() + Duration::from_secs(110);
    let mut observed = std::collections::BTreeSet::new();
    loop {
        if owner_pin.exited()? {
            return Err(io::Error::other("configured owner exited before injection"));
        }
        for item in fs::read_dir("/proc")? {
            let item = item?;
            let Some(pid) = item
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            let mut armed = false;
            let attempt = (|| -> io::Result<()> {
                let argv = arguments(pid)?;
                // Observe the actual write command, never --version or simulation.
                if !argv.iter().any(|a| a == b"add")
                    || argv.iter().any(|a| a == b"--simulate")
                    || argv.get(..4).is_none_or(|prefix| {
                        !prefix.iter().map(Vec::as_slice).eq([
                            b"/candidate-apk-tools/libc.so".as_slice(),
                            b"--library-path",
                            b"/candidate-apk-tools",
                            b"/candidate-apk-tools/apk",
                        ])
                    })
                {
                    return Err(io::ErrorKind::NotFound.into());
                }
                if upgrading != argv.iter().any(|a| a == b"--upgrade") {
                    return Err(io::ErrorKind::NotFound.into());
                }
                let group = fs::read_to_string(proc_path(pid, "cgroup"))?;
                let run = group
                    .trim()
                    .strip_prefix("0::/elysium-packages/run-")
                    .and_then(|s| s.strip_suffix("/payload"))
                    .ok_or_else(|| io::Error::other("APK not in original payload"))?;
                if !elysiumd::package_transaction::fingerprint(run) {
                    return Err(io::Error::other("invalid observed run"));
                }
                let apk = Pin::open(pid)?;
                if observed.insert(pid) {
                    save(
                        "native-apk-attempt.json",
                        &json!({"pid":pid,"arguments":argv,"maps":fs::read_to_string(proc_path(pid,"maps"))?,"exeSha256":digest_file(&proc_path(pid,"exe"))?,"expectedFiles":native}),
                    )?;
                }
                if digest_file(&proc_path(pid, "exe"))? != native[1].1 {
                    return Err(io::Error::other("sealed APK loader differs"));
                }
                let maps = fs::read_to_string(proc_path(pid, "maps"))?;
                for (name, hash) in &native {
                    let destination = format!("/candidate-apk-tools/{name}");
                    let path = proc_path(pid, &format!("root{destination}"));
                    let encoded = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
                        .map_err(io::Error::other)?;
                    let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
                    let flags = libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV;
                    if digest_file(&path)? != *hash
                        || unsafe { libc::statvfs(encoded.as_ptr(), &mut stats) } != 0
                        || stats.f_flag & flags != flags
                        || (*name != "busybox"
                            && !maps.lines().any(|line| line.ends_with(&destination)))
                    {
                        return Err(io::Error::other(
                            "APK startup mapping is not the original readonly closure",
                        ));
                    }
                }
                let payload = parent(pid)?;
                let payload_args = arguments(payload)?;
                if payload_args.first().map(Vec::as_slice) != Some(b"/candidate-apk-runner")
                    || payload_args.get(1).map(Vec::as_slice) != Some(b"--package-candidate-apk")
                    || digest_file(&proc_path(payload, "exe"))? != *expected
                {
                    return Err(io::Error::other("APK parent is not fixed payload"));
                }
                let nspid = fs::read_to_string(proc_path(payload, "status"))?;
                if !nspid
                    .lines()
                    .find(|l| l.starts_with("NSpid:"))
                    .is_some_and(|l| l.split_whitespace().last() == Some("1"))
                {
                    return Err(io::Error::other("fixed payload is not PID1"));
                }
                // The payload's direct parent is the trusted ujail launcher;
                // find the worker through that parent's chain without adoption.
                let mut ancestor = parent(payload)?;
                let mut worker = None;
                for _ in 0..5 {
                    if let Ok(pin) = entry(ancestor, "worker", plan, expected) {
                        worker = Some(pin);
                        break;
                    }
                    ancestor = parent(ancestor)?;
                }
                let worker = worker.ok_or_else(|| io::Error::other("original worker not found"))?;
                let supervisor = entry(parent(worker.pid)?, "supervisor", plan, expected)?;
                if parent(supervisor.pid)? != owner {
                    return Err(io::Error::other("supervisor belongs to another owner"));
                }
                let worker_group = fs::read_to_string(proc_path(worker.pid, "cgroup"))?;
                if worker_group.trim() != format!("0::/elysium-packages/run-{run}/worker") {
                    return Err(io::Error::other("worker branch differs"));
                }
                assert_eq!(
                    NativeApkLock::acquire().err().unwrap().kind(),
                    io::ErrorKind::WouldBlock
                );
                assert_eq!(
                    Service::open(&path("config")).err().unwrap().kind(),
                    io::ErrorKind::WouldBlock
                );
                assert_eq!(
                    Coordinator::open(&path("journal")).err().unwrap().kind(),
                    io::ErrorKind::WouldBlock
                );
                armed = true;
                let frozen = FrozenPayload::freeze(run)?;
                let launcher_pid = parent(payload)?;
                let launcher_image = File::open(proc_path(launcher_pid, "exe"))?;
                let launcher_meta = launcher_image.metadata()?;
                let launcher_seals =
                    unsafe { libc::fcntl(launcher_image.as_raw_fd(), libc::F_GET_SEALS) };
                let launcher_hash = digest_file(&proc_path(launcher_pid, "exe"))?;
                let mut inherited = false;
                for fd in fs::read_dir(proc_path(launcher_pid, "fd"))? {
                    if let Ok(m) = fs::metadata(fd?.path()) {
                        inherited |=
                            (m.dev(), m.ino()) == (launcher_meta.dev(), launcher_meta.ino());
                    }
                }
                if launcher_meta.nlink() != 0
                    || launcher_meta.mode() & 0o7777 != 0o500
                    || launcher_seals != 15
                    || inherited
                    || launcher_hash != digest_file(Path::new("/sbin/ujail"))?
                {
                    return Err(io::Error::other(
                        "actual outer launcher is not the sealed image",
                    ));
                }
                let outer_launcher = json!({"pid":launcher_pid,"sha256":launcher_hash,"bytes":launcher_meta.len(),"seals":launcher_seals,"links":launcher_meta.nlink(),"mode":launcher_meta.mode() & 0o7777,"imageFdNotInherited":!inherited,"arguments":arguments(launcher_pid)?,"startupLibraries":launcher_libraries(launcher_pid,pid)?});
                // Probe the immutable mount, never the writable candidate tree.
                for (name, hash) in &native {
                    let path = proc_path(pid, &format!("root/candidate-apk-tools/{name}"));
                    let alternate = path.with_extension("tamper-probe");
                    let write = fs::write(&path, b"tamper").unwrap_err();
                    if write.raw_os_error() != Some(libc::EROFS)
                        || fs::rename(&path, &alternate).is_ok()
                        || fs::remove_file(&path).is_ok()
                        || fs::hard_link(&path, &alternate).is_ok()
                        || digest_file(&path)? != *hash
                    {
                        return Err(io::Error::other(
                            "sealed native tools mutation was not refused",
                        ));
                    }
                }
                save(
                    "native-apk-observed.json",
                    &json!({"status":"PASS","pid":pid,"planSha256":plan,"arguments":argv,"maps":fs::read_to_string(proc_path(pid,"maps"))?,"exeSha256":digest_file(&proc_path(pid,"exe"))?,"expectedFiles":native,"readonly":true,"mutationRefusals":24,"writeErrno":libc::EROFS,"outerLauncher":outer_launcher,"canExecute":false}),
                )?;
                if super::hook_faults::valid_mode(fault) || fault == "upgrade-observe" {
                    // Observe the unmodified product/actual APK before allowing
                    // its real, baseline-bound commit hook to run. No SIGKILL
                    // and no mutation of an already-admitted candidate tree.
                    save(
                        if fault == "upgrade-observe" {
                            "upgrade-observed.json"
                        } else {
                            "hook-observed.json"
                        },
                        &json!({"status":"PASS","mode":fault,"planSha256":plan,
                            "runtimeSha256":expected,"apkSha256":apk_hash,"runId":run,
                            "actualApkWriteCommand":true,"fixedPayloadPid1":true,
                            "originalSealedEntries":true,"originalLocksHeld":true,"sealedApkStartupClosure":true,"nativeMutationRefusals":24,
                            "canExecute":false}),
                    )?;
                    if fault == "upgrade-observe" {
                        super::script_memfd::prepare(plan)?;
                    }
                    frozen.thaw()?;
                    if super::hook_faults::valid_mode(fault) {
                        observe_busybox(&apk, plan, run, &native)?;
                    }
                    return Ok(());
                }
                let victim = match fault.as_str() {
                    "worker" => &worker,
                    "supervisor" => &supervisor,
                    _ => &owner_pin,
                };
                victim.signal(libc::SIGKILL)?;
                let until = Instant::now() + Duration::from_secs(8);
                while !victim.exited()? {
                    if Instant::now() > until {
                        return Err(io::Error::other("victim death not observed"));
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                save(
                    "fault-injected-pending.json",
                    &json!({"status":"PASS","mode":fault,"planSha256":plan,"runtimeSha256":expected,"apkSha256":apk_hash,"ownerPid":owner,"workerPid":worker.pid,"supervisorPid":supervisor.pid,"apkPid":pid,"runId":run,"signal":9,"actualApkWriteCommand":true,"actualUpgradeCommand":upgrading,"payloadFrozenBeforeInjection":true,"fixedPayloadPid1":true,"originalSealedEntries":true,"originalLocksHeld":true,"sealedApkStartupClosure":true,"nativeMutationRefusals":24,"victimDeathByPidfd":true,"canExecute":false}),
                )?;
                fs::rename(
                    path("fault-injected-pending.json"),
                    path("fault-injected.json"),
                )?;
                File::open(ROOT)?.sync_all()
            })();
            if attempt.is_ok() {
                return Ok(());
            }
            if armed {
                return attempt;
            }
        }
        if Instant::now() > deadline {
            return Err(io::Error::other(
                "actual configured APK write command not observed",
            ));
        }
        thread::sleep(Duration::from_millis(1));
    }
}

// Only the disposable pre-baseline hook waits at its ready barrier. No
// product switch/callback or post-admission writable-tree mutation is used.
fn observe_busybox(apk: &Pin, plan: &str, run: &str, native: &[(&str, String)]) -> io::Result<()> {
    // The unchanged product gives the native write command 30 seconds. A
    // 10-second observer budget could expire during legitimate installation,
    // before the baseline post-commit hook reaches its fixed ready barrier.
    // This does not extend the product deadline or accept an absent hook.
    let started = Instant::now();
    let deadline = started + Duration::from_secs(30);
    loop {
        if apk.exited()? {
            return Err(io::Error::other("APK exited before BusyBox observation"));
        }
        for item in fs::read_dir("/proc")? {
            let item = item?;
            let Some(pid) = item
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            let stopped = (|| -> io::Result<bool> {
                Ok(parent(pid)? == apk.pid
                    && proc_path(pid, "root/tmp/elysium-hook-ready").exists())
            })()
            .unwrap_or(false);
            if !stopped {
                continue;
            }
            let observed_after = started.elapsed();
            let child = Pin::open(pid)?;
            let frozen = FrozenPayload::freeze(run)?;
            let argv = arguments(pid)?;
            if argv.first().map(Vec::as_slice) != Some(b"/bin/sh")
                || !argv
                    .iter()
                    .any(|arg| arg.ends_with(b"commit_hooks.d/elysium-disposable-service-fault"))
                || !argv.iter().any(|arg| arg == b"post-commit")
                || fs::read_to_string(proc_path(pid, "cgroup"))?.trim()
                    != format!("0::/elysium-packages/run-{run}/payload")
            {
                return Err(io::Error::other("stopped hook is not original APK child"));
            }
            let busybox = native.iter().find(|(name, _)| *name == "busybox").unwrap();
            if digest_file(&proc_path(pid, "exe"))? != busybox.1 {
                return Err(io::Error::other("hook interpreter differs from BusyBox"));
            }
            if fs::read(proc_path(pid,"environ"))?.split(|b|*b==0).filter(|e|e.starts_with(b"LD_")).collect::<Vec<_>>() != [b"LD_LIBRARY_PATH=/candidate-apk-tools".as_slice()] {
                return Err(io::Error::other("BusyBox loader environment differs"));
            }
            let maps = fs::read_to_string(proc_path(pid, "maps"))?;
            save(
                "busybox-attempt.json",
                &json!({"pid":pid,"apkPid":apk.pid,"planSha256":plan,"runId":run,"arguments":argv,"maps":maps,"exeSha256":busybox.1}),
            )?;
            let probes = probe_busybox_namespace(pid)?;
            save(
                "busybox-mutation-probes.json",
                &json!({"pid":pid,"planSha256":plan,"namespaceEntered":probes[0]==0,"errno":probes.as_slice(),"canExecute":false}),
            )?;
            if probes[0] != 0
                || probes[1..13]
                    .chunks_exact(4)
                    .any(|codes| codes[0] != libc::EROFS || codes.contains(&0))
            {
                return Err(io::Error::other(
                    "hook namespace native image mutation not refused",
                ));
            }
            let mut bindings = Vec::new();
            for (destination, name) in [
                ("/bin/busybox", "busybox"),
                ("/lib/libc.so", "libc.so"),
                ("/lib/libgcc_s.so.1", "libgcc_s.so.1"),
            ] {
                let expected = &native.iter().find(|(n, _)| *n == name).unwrap().1;
                let path = proc_path(pid, &format!("root{destination}"));
                let encoded = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
                    .map_err(io::Error::other)?;
                let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
                let flags = libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV;
                let metadata = fs::metadata(&path)?;
                let snapshot_path = format!("root/candidate-apk-tools/{name}");
                let snapshot = fs::metadata(proc_path(pid,&snapshot_path))?;
                let mapped = maps.lines().any(|line| {
                    let fields=line.split_whitespace().take(5).collect::<Vec<_>>();
                    fields.len()==5 && fields[1].contains('x')
                        && fields[3]==format!("{:02x}:{:02x}",libc::major(metadata.dev()),libc::minor(metadata.dev()))
                        && fields[4]==metadata.ino().to_string()
                });
                if digest_file(&path)? != *expected
                    || unsafe { libc::statvfs(encoded.as_ptr(), &mut stats) } != 0
                    || stats.f_flag & flags != flags
                    || (metadata.dev(),metadata.ino()) != (snapshot.dev(),snapshot.ino())
                    || !mapped
                {
                    return Err(io::Error::other(
                        "hook BusyBox image/dependency mapping not sealed",
                    ));
                }
                bindings.push(json!({"destination":destination,"sha256":expected,"readonly":true,"device":metadata.dev(),"inode":metadata.ino(),"snapshotDevice":snapshot.dev(),"snapshotInode":snapshot.ino(),"snapshot":format!("/candidate-apk-tools/{name}")}));
            }
            save(
                "busybox-observed.json",
                &json!({"status":"PASS","pid":pid,"apkPid":apk.pid,"planSha256":plan,"runId":run,"arguments":argv,"maps":maps,"exeSha256":busybox.1,"bindings":bindings,"helperLibraryPath":"/candidate-apk-tools","loaderEnvironmentFixed":true,"mutationRefusals":12,"writeErrno":libc::EROFS,"originalApkChild":true,"frozenByOwnedCgroup":true,"readyByBaselineHook":true,"observationElapsedMillis":observed_after.as_millis(),"observerBudgetMillis":30000,"canExecute":false}),
            )?;
            observe_hook_snapshot(pid, plan, run, &probes)?;
            observe_path_anchors(pid, plan, run, &probes)?;
            observe_selectors(pid, plan, run, &probes)?;
            observe_shell_entries(pid, plan, run, &probes)?;
            observe_script_fallback(pid, plan, run, &probes)?;
            observe_extended_shell(pid, plan, run, &probes)?;
            observe_function_directory(pid, plan, run, &probes)?;
            observe_init_aliases(pid, plan, run, &probes)?;
            fs::write(
                proc_path(child.pid, "root/tmp/elysium-hook-release"),
                b"release",
            )?;
            frozen.thaw()?;
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err(io::Error::other("baseline hook BusyBox not observed"));
        }
        thread::sleep(Duration::from_millis(1));
    }
}

// A mountpoint unlink/rename must be tested in its owning mount namespace.
// Following /proc/PID/root from the outer namespace is not equivalent to a
// payload operation: mountpoint checks are local to the caller's namespace.
// This fixed fork helper executes no program and creates no product entry.
fn probe_busybox_namespace(pid: u32) -> io::Result<[i32; 149]> {
    let namespace = File::open(proc_path(pid, "ns/mnt"))?;
    let root = File::open(proc_path(pid, "root"))?;
    let targets = [
        c"/bin/busybox",
        c"/lib/libc.so",
        c"/lib/libgcc_s.so.1",
        c"/etc/apk/commit_hooks.d/elysium-disposable-service-fault",
    ];
    let alternates = [
        c"/tmp/elysium-native-probe-busybox",
        c"/tmp/elysium-native-probe-libc",
        c"/tmp/elysium-native-probe-libgcc",
        c"/tmp/elysium-native-probe-hook",
    ];
    let mut descriptors = [-1; 2];
    if unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut reader = unsafe { File::from_raw_fd(descriptors[0]) };
    let writer = unsafe { File::from_raw_fd(descriptors[1]) };
    let child = unsafe { libc::fork() };
    if child < 0 {
        return Err(io::Error::last_os_error());
    }
    if child == 0 {
        // Only fixed libc calls and prebuilt pointers after fork.
        unsafe {
            libc::close(reader.as_raw_fd());
            let mut codes = [0i32; 149];
            if libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNS) != 0
                || libc::fchdir(root.as_raw_fd()) != 0
                || libc::chroot(c".".as_ptr()) != 0
                || libc::chdir(c"/".as_ptr()) != 0
            {
                codes[0] = *libc::__errno_location();
            } else {
                for (index, (target, alternate)) in targets.iter().zip(alternates).enumerate() {
                    let fd = libc::open(
                        target.as_ptr(),
                        libc::O_WRONLY | libc::O_TRUNC | libc::O_CLOEXEC,
                    );
                    codes[1 + index * 4] = if fd < 0 {
                        *libc::__errno_location()
                    } else {
                        libc::close(fd);
                        0
                    };
                    codes[2 + index * 4] = if libc::rename(target.as_ptr(), alternate.as_ptr()) != 0
                    {
                        *libc::__errno_location()
                    } else {
                        0
                    };
                    codes[3 + index * 4] = if libc::unlink(target.as_ptr()) != 0 {
                        *libc::__errno_location()
                    } else {
                        0
                    };
                    codes[4 + index * 4] = if libc::link(target.as_ptr(), alternate.as_ptr()) != 0 {
                        *libc::__errno_location()
                    } else {
                        0
                    };
                }
                // Both directory views, including an originally absent one,
                // must reject new names, directories and mountpoint renames.
                for (index, (file, directory, replacement, alternate)) in [
                    (
                        c"/etc/apk/commit_hooks.d/elysium-probe-new",
                        c"/etc/apk/commit_hooks.d/elysium-probe-dir",
                        c"/etc/apk/commit_hooks.d",
                        c"/etc/apk/elysium-probe-hook-directory",
                    ),
                    (
                        c"/lib/apk/commit_hooks.d/elysium-probe-new",
                        c"/lib/apk/commit_hooks.d/elysium-probe-dir",
                        c"/lib/apk/commit_hooks.d",
                        c"/lib/apk/elysium-probe-hook-directory",
                    ),
                ]
                .into_iter()
                .enumerate()
                {
                    let fd = libc::open(
                        file.as_ptr(),
                        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
                        0o600,
                    );
                    codes[17 + index * 3] = if fd < 0 {
                        *libc::__errno_location()
                    } else {
                        libc::close(fd);
                        0
                    };
                    codes[18 + index * 3] = if libc::mkdir(directory.as_ptr(), 0o700) != 0 {
                        *libc::__errno_location()
                    } else {
                        0
                    };
                    codes[19 + index * 3] =
                        if libc::rename(replacement.as_ptr(), alternate.as_ptr()) != 0 {
                            *libc::__errno_location()
                        } else {
                            0
                        };
                }
                // Same-parent rename avoids mistaking a cross-mount EXDEV
                // for evidence that these exact directory entries are pinned.
                for (index, (target, alternate)) in [
                    (c"/bin", c"/elysium-probe-bin"),
                    (c"/lib", c"/elysium-probe-lib"),
                    (c"/etc", c"/elysium-probe-etc"),
                    (c"/etc/apk", c"/etc/elysium-probe-apk"),
                    (c"/lib/apk", c"/lib/elysium-probe-apk"),
                ]
                .into_iter()
                .enumerate()
                {
                    codes[23 + index * 2] =
                        if libc::rename(target.as_ptr(), alternate.as_ptr()) != 0 {
                            *libc::__errno_location()
                        } else {
                            0
                        };
                    codes[24 + index * 2] = if libc::rmdir(target.as_ptr()) != 0 {
                        *libc::__errno_location()
                    } else {
                        0
                    };
                }
                for (index, (target, alternate)) in [
                    (c"/bin/sh", c"/bin/elysium-probe-sh"),
                    (c"/lib/ld-musl-x86_64.so.1", c"/lib/elysium-probe-loader"),
                ]
                .into_iter()
                .enumerate()
                {
                    codes[33 + index * 2] =
                        if libc::rename(target.as_ptr(), alternate.as_ptr()) != 0 {
                            *libc::__errno_location()
                        } else {
                            0
                        };
                    codes[34 + index * 2] = if libc::unlink(target.as_ptr()) != 0 {
                        *libc::__errno_location()
                    } else {
                        0
                    };
                }
                for (index, (target, alternate)) in [
                    (c"/lib/functions.sh", c"/lib/elysium-probe-functions"),
                    (c"/etc/rc.common", c"/etc/elysium-probe-rc-common"),
                    (
                        c"/lib/functions/service.sh",
                        c"/lib/functions/elysium-probe-shell-service",
                    ),
                    (
                        c"/lib/functions/procd.sh",
                        c"/lib/functions/elysium-probe-shell-procd",
                    ),
                    (
                        c"/lib/config/uci.sh",
                        c"/lib/config/elysium-probe-shell-uci",
                    ),
                    (
                        c"/usr/share/libubox/jshn.sh",
                        c"/usr/share/libubox/elysium-probe-shell-jshn",
                    ),
                ]
                .into_iter()
                .enumerate()
                {
                    let fd = libc::open(
                        target.as_ptr(),
                        libc::O_WRONLY | libc::O_TRUNC | libc::O_CLOEXEC,
                    );
                    codes[37 + index * 4] = if fd < 0 {
                        *libc::__errno_location()
                    } else {
                        libc::close(fd);
                        0
                    };
                    codes[38 + index * 4] =
                        if libc::rename(target.as_ptr(), alternate.as_ptr()) != 0 {
                            *libc::__errno_location()
                        } else {
                            0
                        };
                    codes[39 + index * 4] = if libc::unlink(target.as_ptr()) != 0 {
                        *libc::__errno_location()
                    } else {
                        0
                    };
                    codes[40 + index * 4] = if libc::link(target.as_ptr(), alternate.as_ptr()) != 0
                    {
                        *libc::__errno_location()
                    } else {
                        0
                    };
                }
                for (index, (target, alternate)) in [
                    (c"/lib/functions", c"/lib/elysium-probe-functions-dir"),
                    (c"/lib/config", c"/lib/elysium-probe-config-dir"),
                    (c"/usr", c"/elysium-probe-usr"),
                    (c"/usr/share", c"/usr/elysium-probe-share"),
                    (c"/usr/share/libubox", c"/usr/share/elysium-probe-libubox"),
                ]
                .into_iter()
                .enumerate()
                {
                    codes[61 + index * 2] =
                        if libc::rename(target.as_ptr(), alternate.as_ptr()) != 0 {
                            *libc::__errno_location()
                        } else {
                            0
                        };
                    codes[62 + index * 2] = if libc::rmdir(target.as_ptr()) != 0 {
                        *libc::__errno_location()
                    } else {
                        0
                    };
                }
                let fd = libc::openat(
                    root.as_raw_fd(),
                    c"lib/apk/exec/elysium-fallback-probe.post-install".as_ptr(),
                    libc::O_CREAT | libc::O_RDWR | libc::O_TRUNC,
                    0o755,
                );
                codes[71] = if fd < 0 {
                    *libc::__errno_location()
                } else {
                    libc::close(fd);
                    0
                };
                codes[72] =
                    if libc::mkdir(c"/lib/apk/exec/elysium-probe-directory".as_ptr(), 0o700) != 0 {
                        *libc::__errno_location()
                    } else {
                        0
                    };
                codes[73] = if libc::rename(
                    c"/lib/apk/exec".as_ptr(),
                    c"/lib/apk/elysium-probe-exec".as_ptr(),
                ) != 0
                {
                    *libc::__errno_location()
                } else {
                    0
                };
                codes[74] = if libc::rmdir(c"/lib/apk/exec".as_ptr()) != 0 {
                    *libc::__errno_location()
                } else {
                    0
                };
                codes[75] = if libc::rename(c"/usr/lib".as_ptr(), c"/usr/elysium-probe-lib".as_ptr()) != 0 { *libc::__errno_location() } else { 0 };
                codes[76] = if libc::rmdir(c"/usr/lib".as_ptr()) != 0 { *libc::__errno_location() } else { 0 };
                let fd = libc::open(c"/usr/lib/opkg/elysium-legacy-probe".as_ptr(), libc::O_CREAT | libc::O_RDWR | libc::O_TRUNC | libc::O_CLOEXEC, 0o600);
                codes[77] = if fd < 0 { *libc::__errno_location() } else { libc::close(fd); 0 };
                codes[78] = if libc::mkdir(c"/usr/lib/opkg/info".as_ptr(), 0o700) != 0 { *libc::__errno_location() } else { 0 };
                codes[79] = if libc::rename(c"/usr/lib/opkg".as_ptr(), c"/usr/lib/elysium-probe-opkg".as_ptr()) != 0 { *libc::__errno_location() } else { 0 };
                codes[80] = if libc::rmdir(c"/usr/lib/opkg".as_ptr()) != 0 { *libc::__errno_location() } else { 0 };
                let target = c"/lib/functions/fsck/e2fsck.sh";
                let alternate = c"/lib/functions/fsck/elysium-probe-e2fsck";
                let fd = libc::open(target.as_ptr(), libc::O_WRONLY | libc::O_TRUNC | libc::O_CLOEXEC);
                codes[113] = if fd < 0 { *libc::__errno_location() } else { libc::close(fd); 0 };
                codes[114] = if libc::rename(target.as_ptr(), alternate.as_ptr()) != 0 { *libc::__errno_location() } else { 0 };
                codes[115] = if libc::unlink(target.as_ptr()) != 0 { *libc::__errno_location() } else { 0 };
                codes[116] = if libc::link(target.as_ptr(), alternate.as_ptr()) != 0 { *libc::__errno_location() } else { 0 };
                for (index, (file, directory, target, alternate)) in [
                    (c"/lib/functions/elysium-injected.sh", c"/lib/functions/elysium-new-directory", c"/lib/functions", c"/lib/elysium-probe-functions-again"),
                    (c"/lib/functions/fsck/elysium-injected.sh", c"/lib/functions/fsck/elysium-new-directory", c"/lib/functions/fsck", c"/lib/functions/elysium-probe-fsck"),
                ].into_iter().enumerate() {
                    let fd = libc::open(file.as_ptr(), libc::O_CREAT | libc::O_WRONLY | libc::O_EXCL | libc::O_CLOEXEC, 0o600);
                    codes[117 + index * 4] = if fd < 0 { *libc::__errno_location() } else { libc::close(fd); 0 };
                    codes[118 + index * 4] = if libc::mkdir(directory.as_ptr(), 0o700) != 0 { *libc::__errno_location() } else { 0 };
                    codes[119 + index * 4] = if libc::rename(target.as_ptr(), alternate.as_ptr()) != 0 { *libc::__errno_location() } else { 0 };
                    codes[120 + index * 4] = if libc::rmdir(target.as_ptr()) != 0 { *libc::__errno_location() } else { 0 };
                }
                // Preserve the first 81 probe integers; extend only the new files.
                for (index, (target, alternate)) in [
                    (c"/lib/functions/caldata.sh", c"/lib/functions/elysium-probe-caldata"),
                    (c"/lib/functions/ipv4.sh", c"/lib/functions/elysium-probe-ipv4"),
                    (c"/lib/functions/leds.sh", c"/lib/functions/elysium-probe-leds"),
                    (c"/lib/functions/migrations.sh", c"/lib/functions/elysium-probe-migrations"),
                    (c"/lib/functions/network.sh", c"/lib/functions/elysium-probe-network"),
                    (c"/lib/functions/preinit.sh", c"/lib/functions/elysium-probe-preinit"),
                    (c"/lib/functions/system.sh", c"/lib/functions/elysium-probe-system"),
                    (c"/lib/functions/uci-defaults.sh", c"/lib/functions/elysium-probe-uci-defaults"),
                ].into_iter().enumerate() {
                    let fd = libc::open(target.as_ptr(), libc::O_WRONLY | libc::O_TRUNC | libc::O_CLOEXEC);
                    codes[81 + index * 4] = if fd < 0 { *libc::__errno_location() } else { libc::close(fd); 0 };
                    codes[82 + index * 4] = if libc::rename(target.as_ptr(), alternate.as_ptr()) != 0 { *libc::__errno_location() } else { 0 };
                    codes[83 + index * 4] = if libc::unlink(target.as_ptr()) != 0 { *libc::__errno_location() } else { 0 };
                    codes[84 + index * 4] = if libc::link(target.as_ptr(), alternate.as_ptr()) != 0 { *libc::__errno_location() } else { 0 };
                }
                let target=c"/i/t/mwan3";let alternate=c"/i/t/elysium-probe-init";
                let fd=libc::open(target.as_ptr(),libc::O_WRONLY|libc::O_TRUNC|libc::O_CLOEXEC);
                codes[125]=if fd<0{*libc::__errno_location()}else{libc::close(fd);0};
                codes[126]=if libc::rename(target.as_ptr(),alternate.as_ptr())!=0{*libc::__errno_location()}else{0};
                codes[127]=if libc::unlink(target.as_ptr())!=0{*libc::__errno_location()}else{0};
                codes[128]=if libc::link(target.as_ptr(),alternate.as_ptr())!=0{*libc::__errno_location()}else{0};
                for (index,(target,alternate)) in [(c"/i",c"/elysium-probe-init-root"),(c"/i/o",c"/i/probe-o"),(c"/i/t",c"/i/probe-t")].into_iter().enumerate(){
                 codes[129+index*2]=if libc::rename(target.as_ptr(),alternate.as_ptr())!=0{*libc::__errno_location()}else{0};
                 codes[130+index*2]=if libc::rmdir(target.as_ptr())!=0{*libc::__errno_location()}else{0};
                }
                let fd=libc::open(c"/i/probe-new".as_ptr(),libc::O_WRONLY|libc::O_CREAT|libc::O_EXCL|libc::O_CLOEXEC,0o600);
                codes[135]=if fd<0{*libc::__errno_location()}else{libc::close(fd);0};
                codes[136]=if libc::mkdir(c"/i/probe-dir".as_ptr(),0o700)!=0{*libc::__errno_location()}else{0};
                for (index,(target,alternate)) in [(c"/i/t/l/common.sh",c"/i/t/l/probe-common"),(c"/i/t/l/mwan3.sh",c"/i/t/l/probe-mwan3")].into_iter().enumerate(){
                 let fd=libc::open(target.as_ptr(),libc::O_WRONLY|libc::O_TRUNC|libc::O_CLOEXEC);
                 codes[137+index*4]=if fd<0{*libc::__errno_location()}else{libc::close(fd);0};
                 codes[138+index*4]=if libc::rename(target.as_ptr(),alternate.as_ptr())!=0{*libc::__errno_location()}else{0};
                 codes[139+index*4]=if libc::unlink(target.as_ptr())!=0{*libc::__errno_location()}else{0};
                 codes[140+index*4]=if libc::link(target.as_ptr(),alternate.as_ptr())!=0{*libc::__errno_location()}else{0};
                }
                codes[145]=if libc::rename(c"/i/t/l".as_ptr(),c"/i/t/probe-l".as_ptr())!=0{*libc::__errno_location()}else{0};
                codes[146]=if libc::rmdir(c"/i/t/l".as_ptr())!=0{*libc::__errno_location()}else{0};
                let fd=libc::open(c"/i/t/l/probe-new".as_ptr(),libc::O_WRONLY|libc::O_CREAT|libc::O_EXCL|libc::O_CLOEXEC,0o600);
                codes[147]=if fd<0{*libc::__errno_location()}else{libc::close(fd);0};
                codes[148]=if libc::mkdir(c"/i/t/l/probe-dir".as_ptr(),0o700)!=0{*libc::__errno_location()}else{0};
            }
            let count = libc::write(
                writer.as_raw_fd(),
                codes.as_ptr().cast(),
                std::mem::size_of_val(&codes),
            );
            libc::_exit(if count == std::mem::size_of_val(&codes) as isize {
                0
            } else {
                1
            });
        }
    }
    drop(writer);
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut status = 0;
    loop {
        let waited = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
        if waited == child {
            break;
        }
        if waited < 0 {
            return Err(io::Error::last_os_error());
        }
        if Instant::now() > deadline {
            unsafe {
                libc::kill(child, libc::SIGKILL);
                libc::waitpid(child, &mut status, 0);
            }
            return Err(io::Error::other("fixed native mount probe deadline"));
        }
        thread::sleep(Duration::from_millis(1));
    }
    if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
        return Err(io::Error::other("fixed native mount probe failed"));
    }
    let mut bytes = [0; 149 * 4];
    reader.read_exact(&mut bytes)?;
    Ok(std::array::from_fn(|index| {
        i32::from_ne_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap())
    }))
}

fn observe_hook_snapshot(pid: u32, plan: &str, run: &str, probes: &[i32; 149]) -> io::Result<()> {
    let hook = "/etc/apk/commit_hooks.d/elysium-disposable-service-fault";
    let original = digest_file(Path::new(hook))?;
    let target = proc_path(pid, &format!("root{hook}"));
    let held = proc_path(pid, "fd/9");
    let a = fs::metadata(&target)?;
    let b = fs::metadata(&held)?;
    if (a.dev(), a.ino()) != (b.dev(), b.ino())
        || digest_file(&target)? != original
        || digest_file(&held)? != original
        || probes[13..17] != [libc::EROFS, libc::EXDEV, libc::EROFS, libc::EXDEV]
        || probes[17..23]
            .chunks_exact(3)
            .any(|codes| codes != [libc::EROFS, libc::EROFS, libc::EBUSY])
    {
        return Err(io::Error::other(
            "actual hook content or directory protection differs",
        ));
    }
    let mut directories = Vec::new();
    for directory in ["/etc/apk/commit_hooks.d", "/lib/apk/commit_hooks.d"] {
        let path = proc_path(pid, &format!("root{directory}"));
        let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(io::Error::other)?;
        let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
        let flags = libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV;
        if unsafe { libc::statvfs(name.as_ptr(), &mut stats) } != 0 || stats.f_flag & flags != flags
        {
            return Err(io::Error::other("hook directory not readonly"));
        }
        let mut names = fs::read_dir(&path)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<io::Result<Vec<_>>>()?;
        names.sort();
        directories.push(json!({"destination":directory,"readonly":true,"names":names}));
    }
    save(
        "commit-hooks-observed.json",
        &json!({"status":"PASS","pid":pid,"planSha256":plan,"runId":run,"sourceSha256":original,"heldScriptDescriptor":9,"heldScriptMatchesSnapshot":true,"mutationRefusals":10,"errno":&probes[13..23],"directories":directories,"canExecute":false}),
    )
}

fn observe_path_anchors(pid: u32, plan: &str, run: &str, probes: &[i32; 149]) -> io::Result<()> {
    if probes[23..33] != [libc::EBUSY; 10] || probes[61..71] != [libc::EBUSY; 10] || probes[75..77] != [libc::EBUSY; 2] {
        return Err(io::Error::other("candidate ancestor mutation not refused"));
    }
    let mountinfo = fs::read_to_string(proc_path(pid, "mountinfo"))?;
    let mut directories = Vec::new();
    for destination in [
        "/bin",
        "/lib",
        "/etc",
        "/etc/apk",
        "/lib/apk",
        "/lib/functions",
        "/lib/config",
        "/usr",
        "/usr/lib",
        "/usr/share",
        "/usr/share/libubox",
    ] {
        let target = proc_path(pid, &format!("root{destination}"));
        let metadata = fs::metadata(&target)?;
        let encoded = std::ffi::CString::new(target.as_os_str().as_encoded_bytes())
            .map_err(io::Error::other)?;
        let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
        let flags = libc::ST_NOSUID | libc::ST_NODEV;
        let mounts = mountinfo
            .lines()
            .filter(|line| line.split_whitespace().nth(4) == Some(destination))
            .collect::<Vec<_>>();
        let readonly = destination == "/lib/functions";
        if !metadata.is_dir()
            || unsafe { libc::statvfs(encoded.as_ptr(), &mut stats) } != 0
            || stats.f_flag & flags != flags
            || (stats.f_flag & libc::ST_RDONLY != 0) != readonly
            || mounts.len() != 1
        {
            return Err(io::Error::other(
                "candidate anchor mount or writable flags differ",
            ));
        }
        directories.push(json!({"destination":destination,"writable":!readonly,"device":metadata.dev(),"inode":metadata.ino(),"mountinfo":mounts[0]}));
    }
    save(
        "path-anchors-observed.json",
        &json!({"status":"PASS","pid":pid,"planSha256":plan,"runId":run,"mutationRefusals":22,"errno":([&probes[23..33], &probes[61..71], &probes[75..77]].concat()),"directories":directories,"canExecute":false}),
    )
}

fn observe_selectors(pid: u32, plan: &str, run: &str, probes: &[i32; 149]) -> io::Result<()> {
    if probes[33..37] != [libc::EBUSY; 4] {
        return Err(io::Error::other(
            "interpreter selector mutation not refused",
        ));
    }
    let mountinfo = fs::read_to_string(proc_path(pid, "mountinfo"))?;
    let mut links = Vec::new();
    for (destination, target, snapshot) in [
        ("/bin/sh", "busybox", "/candidate-apk-tools/sh-selector"),
        (
            "/lib/ld-musl-x86_64.so.1",
            "libc.so",
            "/candidate-apk-tools/loader-selector",
        ),
    ] {
        let node = proc_path(pid, &format!("root{destination}"));
        let source = proc_path(pid, &format!("root{snapshot}"));
        let a = fs::symlink_metadata(&node)?;
        let b = fs::symlink_metadata(&source)?;
        let mounts = mountinfo
            .lines()
            .filter(|line| line.split_whitespace().nth(4) == Some(destination))
            .collect::<Vec<_>>();
        if !a.is_symlink()
            || !b.is_symlink()
            || (a.dev(), a.ino()) != (b.dev(), b.ino())
            || fs::read_link(&node)? != Path::new(target)
            || fs::read_link(&source)? != Path::new(target)
            || mounts.len() != 1
            || !["ro", "nosuid", "nodev"].iter().all(|flag| {
                mounts[0]
                    .split_whitespace()
                    .nth(5)
                    .unwrap_or("")
                    .split(',')
                    .any(|v| v == *flag)
            })
        {
            return Err(io::Error::other(
                "interpreter selector snapshot mount differs",
            ));
        }
        links.push(json!({"destination":destination,"target":target,"snapshot":snapshot,"readonly":true,"device":a.dev(),"inode":a.ino(),"snapshotDevice":b.dev(),"snapshotInode":b.ino(),"mountinfo":mounts[0]}));
    }
    save(
        "selectors-observed.json",
        &json!({"status":"PASS","pid":pid,"planSha256":plan,"runId":run,"mutationRefusals":4,"errno":&probes[33..37],"links":links,"canExecute":false}),
    )
}

fn readonly_file_refusals(codes: &[i32]) -> bool {
    codes.len() == 4 && codes[0] == libc::EROFS
        && [libc::EROFS, libc::EBUSY].contains(&codes[1])
        && [libc::EROFS, libc::EBUSY].contains(&codes[2])
        && [libc::EROFS, libc::EXDEV].contains(&codes[3])
}

fn observe_shell_entries(pid: u32, plan: &str, run: &str, probes: &[i32; 149]) -> io::Result<()> {
    if probes[37..61].chunks_exact(4).enumerate().any(|(i, codes)| {
        if [2,3].contains(&i) { !readonly_file_refusals(codes) }
        else { codes != [libc::EROFS, libc::EBUSY, libc::EBUSY, libc::EXDEV] }
    })
        || fs::read(proc_path(pid, "root/tmp/elysium-shell-entry-read"))? != b"sealed-functions-ok"
        || fs::read(proc_path(pid, "root/tmp/elysium-shell-includes-read"))?
            != b"sealed-includes-ok"
    {
        return Err(io::Error::other(
            "shell entry mutation or actual include invocation differs",
        ));
    }
    let mountinfo = fs::read_to_string(proc_path(pid, "mountinfo"))?;
    let mut entries = Vec::new();
    for (destination, snapshot, fd) in [
        (
            "/lib/functions.sh",
            "/candidate-apk-tools/shell-functions",
            7,
        ),
        ("/etc/rc.common", "/candidate-apk-tools/shell-rc-common", 8),
        (
            "/lib/functions/service.sh",
            "/candidate-apk-tools/shell-service",
            3,
        ),
        (
            "/lib/functions/procd.sh",
            "/candidate-apk-tools/shell-procd",
            4,
        ),
        ("/lib/config/uci.sh", "/candidate-apk-tools/shell-uci", 5),
        (
            "/usr/share/libubox/jshn.sh",
            "/candidate-apk-tools/shell-jshn",
            6,
        ),
    ] {
        let target = proc_path(pid, &format!("root{destination}"));
        let source = proc_path(pid, &format!("root{snapshot}"));
        let held = proc_path(pid, &format!("fd/{fd}"));
        let a = fs::metadata(&target)?;
        let b = fs::metadata(&source)?;
        let h = fs::metadata(&held)?;
        let original = digest_file(Path::new(destination))?;
        let mounts = mountinfo
            .lines()
            .filter(|l| l.split_whitespace().nth(4) == Some(destination))
            .collect::<Vec<_>>();
        if !a.is_file()
            || (a.dev(), a.ino()) != (b.dev(), b.ino())
            || (a.dev(), a.ino()) != (h.dev(), h.ino())
            || digest_file(&target)? != original
            || digest_file(&source)? != original
            || digest_file(&held)? != original
            || mounts.len() != 1
            || !["ro", "nosuid", "nodev"].iter().all(|flag| {
                mounts[0]
                    .split_whitespace()
                    .nth(5)
                    .unwrap_or("")
                    .split(',')
                    .any(|v| v == *flag)
            })
        {
            return Err(io::Error::other(
                "shell entry held descriptor or snapshot mount differs",
            ));
        }
        entries.push(json!({"destination":destination,"snapshot":snapshot,"heldDescriptor":fd,"bytes":a.len(),"sha256":original,"device":a.dev(),"inode":a.ino(),"snapshotDevice":b.dev(),"snapshotInode":b.ino(),"heldDevice":h.dev(),"heldInode":h.ino(),"readonly":true,"mountinfo":mounts[0]}));
    }
    save(
        "shell-entries-observed.json",
        &json!({"status":"PASS","pid":pid,"planSha256":plan,"runId":run,"functionsInvoked":true,"serviceUciJshnInvoked":true,"procdOpenedOnly":true,"mutationRefusals":24,"errno":&probes[37..61],"entries":entries,"canExecute":false}),
    )
}

fn observe_script_fallback(pid: u32, plan: &str, run: &str, probes: &[i32; 149]) -> io::Result<()> {
    observe_empty_view(pid, plan, run, &probes[71..75], "/lib/apk/exec", "/candidate-apk-tools/script-exec", "script-fallback-observed.json")?;
    observe_empty_view(pid, plan, run, &probes[77..81], "/usr/lib/opkg", "/candidate-apk-tools/legacy-opkg", "legacy-opkg-observed.json")
}

fn observe_empty_view(pid: u32, plan: &str, run: &str, probes: &[i32], destination: &str, snapshot: &str, evidence: &str) -> io::Result<()> {
    if *probes != [libc::EROFS, libc::EROFS, libc::EBUSY, libc::EBUSY] {
        return Err(io::Error::other("empty disk fallback operations not refused"));
    }
    let target = proc_path(pid, &format!("root{destination}"));
    let source = proc_path(pid, &format!("root{snapshot}"));
    let a = fs::symlink_metadata(&target)?;
    let b = fs::symlink_metadata(&source)?;
    let mountinfo = fs::read_to_string(proc_path(pid, "mountinfo"))?;
    let mounts = mountinfo
        .lines()
        .filter(|l| l.split_whitespace().nth(4) == Some(destination))
        .collect::<Vec<_>>();
    if !a.is_dir()
        || !b.is_dir()
        || (a.dev(), a.ino()) != (b.dev(), b.ino())
        || fs::read_dir(&target)?.next().transpose()?.is_some()
        || fs::read_dir(&source)?.next().transpose()?.is_some()
        || mounts.len() != 1
        || !["ro", "nosuid", "nodev", "noexec"].iter().all(|flag| {
            mounts[0]
                .split_whitespace()
                .nth(5)
                .unwrap_or("")
                .split(',')
                .any(|v| v == *flag)
        })
    {
        return Err(io::Error::other(
            "empty disk fallback readonly/noexec view differs",
        ));
    }
    save(
        evidence,
        &json!({"status":"PASS","pid":pid,"planSha256":plan,"runId":run,"destination":destination,"snapshot":snapshot,"empty":true,"readonly":true,"noexec":true,"device":a.dev(),"inode":a.ino(),"snapshotDevice":b.dev(),"snapshotInode":b.ino(),"mountinfo":mounts[0],"mutationRefusals":4,"errno":probes,"apkCreationFlags":libc::O_CREAT | libc::O_RDWR | libc::O_TRUNC,"canExecute":false}),
    )
}

fn observe_extended_shell(pid: u32, plan: &str, run: &str, probes: &[i32; 149]) -> io::Result<()> {
    if probes[81..113].chunks_exact(4).any(|v| !readonly_file_refusals(v))
        || fs::read(proc_path(pid, "root/tmp/elysium-expanded-shell-read"))? != b"sealed-expanded-includes-ok"
    { return Err(io::Error::other("expanded shell invocation or mutation refusal differs")); }
    let mountinfo = fs::read_to_string(proc_path(pid, "mountinfo"))?;
    let mut entries = Vec::new();
    for name in ["caldata","ipv4","leds","migrations","network","preinit","system","uci-defaults"] {
        let destination = format!("/lib/functions/{name}.sh");
        let snapshot = format!("/candidate-apk-tools/shell-{name}");
        let target = proc_path(pid, &format!("root{destination}"));
        let source = proc_path(pid, &format!("root{snapshot}"));
        let a = fs::symlink_metadata(&target)?;
        let b = fs::symlink_metadata(&source)?;
        let original = digest_file(Path::new(&destination))?;
        let mounts = mountinfo.lines().filter(|l| l.split_whitespace().nth(4) == Some(destination.as_str())).collect::<Vec<_>>();
        if !a.is_file() || !b.is_file() || a.nlink() != 1 || a.mode() & 0o7777 != 0o400
            || (a.dev(), a.ino()) != (b.dev(), b.ino())
            || digest_file(&target)? != original || digest_file(&source)? != original
            || mounts.len() != 1 || !["ro", "nosuid", "nodev"].iter().all(|flag| mounts[0].split_whitespace().nth(5).unwrap_or("").split(',').any(|v| v == *flag))
        { return Err(io::Error::other("expanded shell original snapshot mount differs")); }
        entries.push(json!({"destination":destination,"snapshot":snapshot,"bytes":a.len(),"sha256":original,"device":a.dev(),"inode":a.ino(),"snapshotDevice":b.dev(),"snapshotInode":b.ino(),"readonly":true,"mountinfo":mounts[0]}));
    }
    save("extended-shell-entries-observed.json", &json!({"status":"PASS","pid":pid,"planSha256":plan,"runId":run,"sourcedFiles":8,"functionDefinitionsChecked":8,"ipv4PreinitJsonInvoked":true,"retainedScriptDescriptors":false,"mutationRefusals":32,"errno":&probes[81..113],"entries":entries,"canExecute":false}))
}

fn observe_function_directory(pid: u32, plan: &str, run: &str, probes: &[i32; 149]) -> io::Result<()> {
    if !readonly_file_refusals(&probes[113..117]) || probes[117..125] != [libc::EROFS,libc::EROFS,libc::EBUSY,libc::EBUSY,libc::EROFS,libc::EROFS,libc::EROFS,libc::EROFS]
        || fs::read(proc_path(pid, "root/tmp/elysium-function-directory-read"))? != b"sealed-function-directory-ok"
    { return Err(io::Error::other("function directory include or mutation differs")); }
    let mountinfo = fs::read_to_string(proc_path(pid, "mountinfo"))?;
    let mut directories = Vec::new();
    for suffix in ["", "/fsck"] {
        let destination = format!("/lib/functions{suffix}");
        let snapshot = format!("/candidate-apk-tools/shell-function-directory{suffix}");
        let target = proc_path(pid, &format!("root{destination}"));
        let source = proc_path(pid, &format!("root{snapshot}"));
        let a = fs::symlink_metadata(&target)?; let b = fs::symlink_metadata(&source)?;
        let mut names = fs::read_dir(&target)?.map(|e| e.map(|e| e.file_name())).collect::<io::Result<Vec<_>>>()?; names.sort();
        let mut copied_names = fs::read_dir(&source)?.map(|e| e.map(|e| e.file_name())).collect::<io::Result<Vec<_>>>()?; copied_names.sort();
        let wanted:Vec<std::ffi::OsString> = if suffix.is_empty() { ["caldata.sh","fsck","ipv4.sh","leds.sh","migrations.sh","network.sh","preinit.sh","procd.sh","service.sh","system.sh","uci-defaults.sh"].into_iter().map(Into::into).collect() } else { vec!["e2fsck.sh".into()] };
        if !a.is_dir() || !b.is_dir() || (a.dev(),a.ino()) != (b.dev(),b.ino()) || names != wanted || copied_names != wanted { return Err(io::Error::other("function directory exact snapshot identity differs")); }
        directories.push(json!({"destination":destination,"snapshot":snapshot,"names":names,"readonly":true,"device":a.dev(),"inode":a.ino(),"snapshotDevice":b.dev(),"snapshotInode":b.ino()}));
    }
    let mounted=mountinfo.lines().filter(|l| l.split_whitespace().nth(4)==Some("/lib/functions")).collect::<Vec<_>>();
    if mounted.len()!=1 || !["ro","nosuid","nodev"].iter().all(|f| mounted[0].split_whitespace().nth(5).unwrap_or("").split(',').any(|v| v==*f)) { return Err(io::Error::other("function directory readonly mount missing")); }
    let mut files = Vec::new();
    for relative in ["caldata.sh","ipv4.sh","leds.sh","migrations.sh","network.sh","preinit.sh","procd.sh","service.sh","system.sh","uci-defaults.sh","fsck/e2fsck.sh"] {
        let destination=format!("/lib/functions/{relative}"); let target=proc_path(pid,&format!("root{destination}")); let source=proc_path(pid,&format!("root/candidate-apk-tools/shell-function-directory/{relative}"));
        let a=fs::symlink_metadata(&target)?; let b=fs::symlink_metadata(&source)?; let original=digest_file(Path::new(&destination))?;
        let dedicated = format!("/candidate-apk-tools/shell-{}", relative.trim_end_matches(".sh").replace('/', "-"));
        let dedicated_path = proc_path(pid, &format!("root{dedicated}")); let d = fs::symlink_metadata(&dedicated_path)?;
        if !a.is_file() || !b.is_file() || !d.is_file() || a.mode() & 0o7777 != 0o400 || b.mode() & 0o7777 != 0o400 || a.nlink()!=1 || b.nlink()!=1
            || (a.dev(),a.ino()) != (d.dev(),d.ino()) || (a.dev(),a.ino()) == (b.dev(),b.ino())
            || digest_file(&target)?!=original || digest_file(&source)?!=original || digest_file(&dedicated_path)?!=original { return Err(io::Error::other("function directory sealed file copy differs")); }
        files.push(json!({"relativePath":relative,"bytes":a.len(),"sha256":original,"targetDevice":a.dev(),"targetInode":a.ino(),"directoryCopyDevice":b.dev(),"directoryCopyInode":b.ino(),"dedicatedSnapshot":dedicated,"dedicatedDevice":d.dev(),"dedicatedInode":d.ino()}));
    }
    save("function-directory-observed.json",&json!({"status":"PASS","pid":pid,"planSha256":plan,"runId":run,"directories":directories,"files":files,"mountinfo":mounted[0],"rootGlobFiles":10,"fsckIncludeInvoked":true,"fsckFunctionInvoked":false,"rootProcdSourced":false,"mutationRefusals":12,"errno":&probes[113..125],"canExecute":false}))
}

pub fn run(fault: &str, plan_path: &Path) -> io::Result<()> {
    guard()?;
    mode(fault)?;
    let mut owner = child(&["seed-fault-child", fault, plan_path.to_str().unwrap()])?;
    let deadline = Instant::now() + Duration::from_secs(180);
    let status = loop {
        if let Some(s) = owner.try_wait()? {
            break s;
        }
        if Instant::now() > deadline {
            owner.kill()?;
            owner.wait()?;
            return Err(io::Error::other("configured fault owner deadline"));
        }
        thread::sleep(Duration::from_millis(10));
    };
    if fault == "coordinator" {
        assert_eq!(status.signal(), Some(libc::SIGKILL));
    } else {
        assert!(status.success(), "fault child failed; retained stderr");
    }
    let until = Instant::now() + Duration::from_secs(8);
    while !path("fault-injected.json").exists() {
        if Instant::now() > until {
            return Err(io::Error::other("fault injection evidence absent"));
        }
        thread::sleep(Duration::from_millis(10));
    }
    let injection: Value = serde_json::from_slice(&fs::read(path("fault-injected.json"))?)?;
    let seed: Value = serde_json::from_slice(&fs::read(path("fault-prepared.json"))?)?;
    assert_eq!(injection["mode"], fault);
    let plan = seed["planSha256"].as_str().unwrap();
    assert_eq!(injection["planSha256"], plan);
    let id = format!("tx-{plan}");
    let mut service = elysiumd::package_candidate_service::RecoveryService::open(&path("config"))?;
    assert_eq!(service.inspect()?, vec![(id.clone(), State::Applying)]);
    assert!(service.reconstruct(plan).is_err());
    // Original history provides ownership; the diagnostic injection JSON does
    // not grant a PID, mount or recovery capability to the product.
    assert_eq!(
        service.reconcile_workloads()?,
        vec![(id.clone(), State::RecoveryRequired)]
    );
    let p = paths();
    let store = elysiumd::package_transaction_store::Store::open(&p[0].join(&id))?;
    let record = store.latest().clone();
    let proof = elysiumd::package_workload::Quiescent::observe(&record)?;
    proof.verify(&record)?;
    assert_eq!(
        record.workload.as_ref().unwrap().run_id,
        injection["runId"].as_str().unwrap()
    );
    let deadline = Instant::now() + Duration::from_secs(16);
    loop {
        let attached = fs::read_dir("/sys/block")?.filter_map(Result::ok).any(|e| {
            fs::read_to_string(e.path().join("loop/backing_file"))
                .is_ok_and(|s| s.contains("package-service-tests"))
        });
        if !attached {
            break;
        }
        if Instant::now() > deadline {
            return Err(io::Error::other(
                "configured orphan namespace still pins image",
            ));
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(fs::read_dir(&p[3])?.next().is_none());
    assert!(fs::read_dir(&p[6])?.next().is_none());
    // Keep the kernel's frozen empty tombstone for subsequent recovery.
    let run = format!(
        "/sys/fs/cgroup/elysium-packages/run-{}",
        record.workload.as_ref().unwrap().run_id
    );
    fs::write(
        format!("{run}/cgroup.subtree_control"),
        b"-cpu -memory -pids",
    )?;
    fs::write(
        "/sys/fs/cgroup/elysium-packages/cgroup.subtree_control",
        b"-cpu -memory -pids",
    )?;
    for controller in seed["controllersAdded"].as_array().unwrap().iter().rev() {
        fs::write(
            "/sys/fs/cgroup/cgroup.subtree_control",
            format!("-{}", controller.as_str().unwrap()),
        )?;
    }
    proof.verify(&record)?;
    drop(store);
    drop(service);
    assert_eq!(seed["nativeSha256"].as_str().unwrap(), native()?);
    drop(NativeApkLock::acquire()?);
    detached()?;
    let completed = if fault == "coordinator" {
        None
    } else {
        Some(serde_json::from_slice::<Value>(&fs::read(path(
            "fault-completed.json",
        ))?)?)
    };
    let result = json!({"status":"PASS","scope":"configuredOwnedInterruptionOnly","mode":fault,"planSha256":plan,"nativeSha256":seed["nativeSha256"],"bootId":seed["bootId"],"prepared":seed["prepared"],"injection":injection,"completed":completed,"record":record,"checks":{"actualApkInterrupted":true,"originalSealedEntries":true,"originalLocksHeldBeforeDeath":true,"pidfdDeathConfirmed":true,"openDoesNotReconcile":true,"sameKernelOwnedReconciliation":true,"originalKernelQuiescence":true,"originalWorkloadRetained":true,"recoveryRequiredRetained":true,"bothCoveredRootsRestored":true,"loopsDetached":true,"nativeLockReleasedAfterCleanup":true,"packageStateUnchanged":true},"canExecute":false,"transactionFinalized":false});
    save("seed-proof.json", &result)?;
    if seed["plan"]["action"] != "upgrade" {
        println!("{result}");
    }
    Ok(())
}

// Independent observer: actual copied body, mount flags and mutation syscalls.
fn observe_init_aliases(pid:u32,plan:&str,run:&str,probes:&[i32;149])->io::Result<()> {
 let mut expected=vec![libc::EROFS;24];expected[4]=libc::EBUSY;expected[5]=libc::EBUSY;
 if probes[125..149]!=expected{return Err(io::Error::other("readonly init/library aliases mutation not refused"))}
 let catalog:Value=serde_json::from_str(include_str!("../../../../platform/openwrt/profiles/multi-uplink-init-catalog.json"))?;
 let package=catalog["packages"].as_array().unwrap().iter().find(|p|p["name"]=="mwan3").unwrap();
 let mut directories=Vec::new();let mut device=None;
 for destination in ["/i","/i/o","/i/t","/i/t/l"] {
  let path=proc_path(pid,&format!("root{destination}"));let meta=fs::symlink_metadata(&path)?;
  let mut names=fs::read_dir(&path)?.map(|e|e.map(|e|e.file_name())).collect::<io::Result<Vec<_>>>()?;names.sort();
  let expected:Vec<std::ffi::OsString>=match destination {"/i"=>vec!["o".into(),"t".into()],"/i/t"=>vec!["l".into(),"mwan3".into()],"/i/t/l"=>vec!["common.sh".into(),"mwan3.sh".into()],_=>vec![]};
  let path_c=std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).map_err(io::Error::other)?;let mut stat:libc::statvfs=unsafe{std::mem::zeroed()};let flags=libc::ST_RDONLY|libc::ST_NOSUID|libc::ST_NODEV|libc::ST_NOEXEC;
  if !meta.is_dir() || meta.mode()&0o7777!=0o500 || meta.uid()!=0 || meta.gid()!=0 || names!=expected || unsafe{libc::statvfs(path_c.as_ptr(),&mut stat)}!=0 || stat.f_flag&flags!=flags || device.is_some_and(|d|d!=meta.dev()) {return Err(io::Error::other("readonly init/library directory differs"))}
  device=Some(meta.dev());directories.push(json!({"destination":destination,"names":names,"device":meta.dev(),"inode":meta.ino(),"mode":meta.mode()&0o7777,"readonly":true,"noexec":true}));
 }
 let mut files=Vec::new();
 for body in package["files"].as_array().unwrap() {
  let original=body["path"].as_str().unwrap();
  let basename=original.rsplit('/').next().unwrap();let alias=if original.starts_with("/etc/init.d/"){format!("/i/t/{basename}")}else{format!("/i/t/l/{basename}")};
  let raw=body["body"].as_str().unwrap();
  let dependency=match original {"/etc/init.d/mwan3"=>Some("mwan3.sh"),"/lib/mwan3/mwan3.sh"=>Some("common.sh"),"/lib/mwan3/common.sh"=>None,_=>return Err(io::Error::other("unreviewed observer library"))};
  let (derived,recipe)=if let Some(name)=dependency {
   let old=format!(". \"${{IPKG_INSTROOT}}/lib/mwan3/{name}\"\n");let new=format!(". \"/i/t/l/{name}\"\n");
   if raw.lines().filter(|l|*l==old.trim_end_matches('\n')).count()!=1{return Err(io::Error::other("observer relocation source differs"))}
   (raw.replace(&old,&new),"reviewedMwan3IncludeRelocationV1")
  }else{(raw.to_owned(),"identity")};
  let path=proc_path(pid,&format!("root{alias}"));let m=fs::symlink_metadata(&path)?;let digest=digest_file(&path)?;
  use sha2::{Digest,Sha256};let expected=format!("{:x}",Sha256::digest(derived.as_bytes()));
  if !m.is_file() || m.nlink()!=1 || m.mode()&0o7777!=0o400 || m.uid()!=0 || m.gid()!=0 || Some(m.dev())!=device || m.len()!=derived.len() as u64 || digest!=expected || fs::read(&path)?!=derived.as_bytes() {return Err(io::Error::other("readonly init/library body copy differs"))}
  files.push(json!({"path":original,"alias":alias,"package":package["name"],"version":package["version"],"artifactSha256":package["artifactSha256"],"sourceBytes":body["bytes"],"sourceSha256":body["sha256"],"sourceMode":body["mode"],"recipe":recipe,"bytes":m.len(),"sha256":digest,"device":m.dev(),"inode":m.ino(),"mode":m.mode()&0o7777,"links":m.nlink()}));
 }
 let mounts=fs::read_to_string(proc_path(pid,"mountinfo"))?;let mount=mounts.lines().filter(|l|l.split_whitespace().nth(4)==Some("/i")).collect::<Vec<_>>();
 if mount.len()!=1 || !["ro","nosuid","nodev","noexec"].iter().all(|f|mount[0].split_whitespace().nth(5).unwrap_or("").split(',').any(|v|v==*f)) || !mount[0].contains(" - tmpfs "){return Err(io::Error::other("readonly init mount differs"))}
 // /i is a bind of the runtime tmpfs; statvfs counts its entire filesystem,
 // including the root and the selector view directories covered by mounts.
 let path=proc_path(pid,"root/i");let path=std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).map_err(io::Error::other)?;
 let mut stat:libc::statvfs=unsafe{std::mem::zeroed()};
 if unsafe{libc::statvfs(path.as_ptr(),&mut stat)}!=0{return Err(io::Error::last_os_error())}
 let used=stat.f_files.checked_sub(stat.f_ffree).ok_or_else(||io::Error::other("runtime inode observation underflow"))?;
 if stat.f_files!=64 || used!=53{return Err(io::Error::other("observed runtime inode budget differs"))}
 save("runtime-inodes-observed.json",&json!({"status":"PASS","scope":"independentRuntimeTmpfsInodesOnly","pid":pid,"planSha256":plan,"runId":run,"capacity":stat.f_files,"free":stat.f_ffree,"used":used,"source":"statvfs:/i","canExecute":false}))?;
 super::runtime_data::observe(pid,plan,run)?;
 super::input_budget::observe(pid,plan,run)?;
 save("init-aliases-observed.json",&json!({"status":"PASS","scope":"independentReadonlyInitAndReviewedLibraryAliasCopyOnly","pid":pid,"planSha256":plan,"runId":run,"directories":directories,"files":files,"mountinfo":mount[0],"mutationRefusals":24,"errno":&probes[125..149],"canExecute":false}))
}
