//! Controlled resource workloads for the disposable-QEMU isolation probe only.
use serde_json::{Value, json};
use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::{
    fs::{MetadataExt, OpenOptionsExt},
    process::{CommandExt, ExitStatusExt},
};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const TIMEOUT: Duration = Duration::from_secs(8);

pub struct Controllers {
    before: String,
    added: Vec<&'static str>,
}

impl Controllers {
    pub fn enable_for_disposable_guest() -> Result<Self, String> {
        let before = fs::read_to_string(format!("{CGROUP_ROOT}/cgroup.subtree_control"))
            .map_err(|e| e.to_string())?;
        let available = fs::read_to_string(format!("{CGROUP_ROOT}/cgroup.controllers"))
            .map_err(|e| e.to_string())?;
        let mut guard = Self {
            before,
            added: Vec::new(),
        };
        for controller in ["cpu", "memory", "pids"] {
            if !available.split_whitespace().any(|c| c == controller) {
                return Err(format!("missing {controller} controller"));
            }
            if !guard.before.split_whitespace().any(|c| c == controller) {
                fs::write(
                    format!("{CGROUP_ROOT}/cgroup.subtree_control"),
                    format!("+{controller}"),
                )
                .map_err(|e| e.to_string())?;
                guard.added.push(controller);
            }
        }
        Ok(guard)
    }

    fn restore(&mut self) -> Result<(), String> {
        while let Some(controller) = self.added.last() {
            fs::write(
                format!("{CGROUP_ROOT}/cgroup.subtree_control"),
                format!("-{controller}"),
            )
            .map_err(|e| e.to_string())?;
            self.added.pop();
        }
        Ok(())
    }

    pub fn original(&self) -> &str {
        &self.before
    }

    pub fn finish(mut self) -> Result<Value, String> {
        let enabled = self.added.clone();
        self.restore()?;
        let after = fs::read_to_string(format!("{CGROUP_ROOT}/cgroup.subtree_control"))
            .map_err(|e| e.to_string())?;
        if after != self.before {
            return Err("root controller settings did not recover".to_owned());
        }
        Ok(json!({"before":self.before,"temporarilyEnabled":enabled,"after":after,"restored":true}))
    }
}

impl Drop for Controllers {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

struct Group {
    path: PathBuf,
    identity: (u64, u64),
}

pub struct NativeGroup(Group);

pub fn candidate_cgroup_path() -> &'static str {
    if std::env::var("ELYSIUM_SUPERVISED_CANDIDATE").as_deref() == Ok("1") {
        "/elysium-package-probe-supervised/payload"
    } else {
        "/elysium-package-probe-candidate"
    }
}
pub struct CandidateGroup(Group);
impl CandidateGroup {
    pub fn new() -> Result<Self, String> {
        Ok(Self(Group::new_path(
            PathBuf::from(format!("{CGROUP_ROOT}{}", candidate_cgroup_path())),
            64,
            256 * 1024 * 1024,
        )?))
    }
    pub fn kill(&self) -> Result<(), String> {
        self.0.kill_and_empty()
    }
    pub fn remove(self) -> Result<(), String> {
        self.0.remove()
    }
}

/// The owned variant retains its original branch for persistent recovery.
pub enum CandidatePayload<'a> {
    Legacy(CandidateGroup),
    Owned(&'a super::owned_handoff::Context),
}
impl<'a> CandidatePayload<'a> {
    pub fn new(context: Option<&'a super::owned_handoff::Context>) -> Result<Self, String> {
        match context {
            Some(context) => {
                context.verify().map_err(|e| e.to_string())?;
                Ok(Self::Owned(context))
            }
            None => Ok(Self::Legacy(CandidateGroup::new()?)),
        }
    }
    pub fn kill(&self) -> Result<(), String> {
        match self {
            Self::Legacy(group) => group.kill(),
            Self::Owned(context) => context.stop_payload().map_err(|e| e.to_string()),
        }
    }
    pub fn remove(self) -> Result<(), String> {
        match self {
            Self::Legacy(group) => group.remove(),
            Self::Owned(context) => context.stop_payload().map_err(|e| e.to_string()),
        }
    }
}

/// Parent-owned envelope. Both worker/ujail and payload remain descendants,
/// so an abrupt worker death cannot orphan work outside the cleanup boundary.
pub struct SupervisorGroup {
    group: Group,
    member: fs::File,
    identity: (u64, u64),
}
impl SupervisorGroup {
    pub fn new() -> Result<Self, String> {
        let group = Group::new("supervised", 128, 512 * 1024 * 1024)?;
        group.write("cgroup.subtree_control", "+cpu +memory +pids")?;
        let worker = group.path.join("worker");
        fs::create_dir(&worker).map_err(|e| e.to_string())?;
        let member = fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(worker.join("cgroup.procs"))
            .map_err(|e| e.to_string())?;
        let meta = fs::symlink_metadata(&group.path).map_err(|e| e.to_string())?;
        Ok(Self {
            group,
            member,
            identity: (meta.dev(), meta.ino()),
        })
    }
    pub fn pin(&self) -> Result<fs::File, String> {
        self.group.validate()?;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(&self.group.path)
            .map_err(|e| e.to_string())?;
        let meta = file.metadata().map_err(|e| e.to_string())?;
        if (meta.dev(), meta.ino()) != self.identity {
            return Err("supervisor pin changed".into());
        }
        Ok(file)
    }
    pub fn configure(&self, command: &mut Command) -> Result<(), String> {
        let member = self.member.try_clone().map_err(|e| e.to_string())?;
        command.env("ELYSIUM_SUPERVISED_CANDIDATE", "1");
        // Only async-signal-safe write in the forked child. No workload may run
        // until the kernel accepts admission into the parent-owned envelope.
        unsafe {
            command.pre_exec(move || {
                loop {
                    let n = libc::write(member.as_raw_fd(), b"0".as_ptr().cast(), 1);
                    if n == 1 {
                        return Ok(());
                    }
                    let error = std::io::Error::last_os_error();
                    if n < 0 && error.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(if n < 0 {
                        error
                    } else {
                        std::io::Error::from_raw_os_error(libc::EIO)
                    });
                }
            });
        }
        Ok(())
    }
    fn cleanup(&self) -> Result<(), String> {
        let meta = fs::symlink_metadata(&self.group.path).map_err(|e| e.to_string())?;
        if !meta.is_dir() || (meta.dev(), meta.ino()) != self.identity {
            return Err("supervisor cgroup identity changed".into());
        }
        self.group.kill_and_empty()?;
        for name in ["payload", "worker"] {
            let path = self.group.path.join(name);
            match fs::symlink_metadata(&path) {
                Ok(meta) if meta.is_dir() => {
                    fs::remove_dir(path).map_err(|e| format!("remove stopped {name}: {e}"))?
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                _ => return Err("unexpected supervisor child".into()),
            }
        }
        fs::remove_dir(&self.group.path).map_err(|e| e.to_string())
    }
    pub fn finish(self) -> Result<Value, String> {
        self.cleanup()?;
        Ok(
            json!({"scope":"disposableSupervisorDescendantsOnly","allGroupsRemoved":true,"canExecute":false}),
        )
    }
}
// A surviving trusted guardian owns a pinned directory from before workload
// admission. Never locate orphaned work by a bare PID or reusable path alone.
pub fn recover_supervisor(pin: &fs::File, before: &str) -> Result<Value, String> {
    let metadata = pin.metadata().map_err(|e| e.to_string())?;
    if !metadata.is_dir() {
        return Err("orphan pin is not a directory".into());
    }
    let path = PathBuf::from(format!("{CGROUP_ROOT}/elysium-package-probe-supervised"));
    let tokens: Vec<_> = before.split_whitespace().collect();
    if tokens
        .iter()
        .any(|c| !["cpu", "memory", "pids"].contains(c))
    {
        return Err("unsupported original controllers".into());
    }
    let already_removed = match fs::symlink_metadata(&path) {
        Ok(actual)
            if actual.is_dir()
                && (actual.dev(), actual.ino()) == (metadata.dev(), metadata.ino()) =>
        {
            false
        }
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                && fs::read_link(format!("/proc/self/fd/{}", pin.as_raw_fd()))
                    .map_err(|e| e.to_string())?
                    .as_os_str()
                    == format!("{} (deleted)", path.display()).as_str() =>
        {
            true
        }
        _ => return Err("orphaned supervisor identity mismatch".into()),
    };
    if !already_removed {
        let group = Group {
            path,
            identity: (metadata.dev(), metadata.ino()),
        };
        group.kill_and_empty()?;
        for name in ["payload", "worker"] {
            group.validate()?;
            let child = group.path.join(name);
            match fs::symlink_metadata(&child) {
                Ok(meta) if meta.is_dir() => fs::remove_dir(child).map_err(|e| e.to_string())?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                _ => return Err("unexpected orphan group descendant".into()),
            }
        }
        group.validate()?;
        fs::remove_dir(&group.path).map_err(|e| e.to_string())?;
    }
    // The owner can die after group removal but before disarming the watcher.
    // Only the kernel-rendered deleted pinned original plus an absent path proves this case;
    // a replacement group is never adopted or killed by the old guardian.
    let controls = Controllers {
        before: before.into(),
        added: ["cpu", "memory", "pids"]
            .into_iter()
            .filter(|name| !tokens.contains(name))
            .collect(),
    }
    .finish()?;
    Ok(
        json!({"scope":"disposableDeadSupervisorCleanupOnly","allGroupsRemoved":true,"alreadyRemovedByOwner":already_removed,"pinnedIdentityVerified":true,"controllerSettings":controls,"canExecute":false}),
    )
}

impl Drop for SupervisorGroup {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

impl NativeGroup {
    pub fn new() -> Result<Self, String> {
        Ok(Self(Group::new("native", 16, 64 * 1024 * 1024)?))
    }
    pub fn kill(&self) -> Result<(), String> {
        self.0.kill_and_empty()
    }
    pub fn verify_and_remove(self) -> Result<Value, String> {
        let mut limits = serde_json::Map::new();
        for (key, value) in [
            ("pids.max", "16"),
            ("memory.max", "67108864"),
            ("memory.swap.max", "0"),
            ("memory.oom.group", "1"),
            ("cpu.max", "50000 100000"),
        ] {
            let observed = self.0.read(key)?;
            if observed.trim() != value {
                return Err(format!("native {key} limit mismatch"));
            }
            limits.insert(key.to_owned(), json!(observed.trim()));
        }
        self.0.remove()?;
        Ok(Value::Object(limits))
    }
}

impl Group {
    fn new(name: &str, pids: u32, memory: u64) -> Result<Self, String> {
        Self::new_path(
            PathBuf::from(format!("{CGROUP_ROOT}/elysium-package-probe-{name}")),
            pids,
            memory,
        )
    }
    fn new_path(path: PathBuf, pids: u32, memory: u64) -> Result<Self, String> {
        fs::create_dir(&path).map_err(|e| format!("new cgroup: {e}"))?;
        let metadata = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        let group = Self {
            path,
            identity: (metadata.dev(), metadata.ino()),
        };
        for (key, value) in [
            ("pids.max", pids.to_string()),
            ("memory.max", memory.to_string()),
            ("memory.swap.max", "0".to_owned()),
            ("memory.oom.group", "1".to_owned()),
            ("cpu.max", "20000 100000".to_owned()),
        ] {
            group.write(key, &value)?;
            if group.read(key)?.trim() != value {
                return Err(format!("{key} did not retain the limit"));
            }
        }
        Ok(group)
    }

    fn validate(&self) -> Result<(), String> {
        let metadata = fs::symlink_metadata(&self.path).map_err(|e| e.to_string())?;
        if !metadata.is_dir() || (metadata.dev(), metadata.ino()) != self.identity {
            return Err("owned cgroup replaced".into());
        }
        Ok(())
    }
    fn read(&self, key: &str) -> Result<String, String> {
        self.validate()?;
        fs::read_to_string(self.path.join(key)).map_err(|e| format!("{key}: {e}"))
    }

    fn write(&self, key: &str, value: &str) -> Result<(), String> {
        self.validate()?;
        // Do not create ordinary files if an expected controller is unavailable.
        fs::OpenOptions::new()
            .write(true)
            .open(self.path.join(key))
            .and_then(|mut f| f.write_all(value.as_bytes()))
            .map_err(|e| format!("{key}: {e}"))
    }

    fn spawn(&self, mode: &str, extra: &str) -> Result<Child, String> {
        let mut child = Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
            .args(["--resource-worker", mode, extra])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| e.to_string())?;
        let result = (|| {
            self.write("cgroup.procs", &child.id().to_string())?;
            // The controlled worker performs no workload until it receives this byte.
            child
                .stdin
                .take()
                .ok_or("missing admission pipe")?
                .write_all(b"G")
                .map_err(|e| e.to_string())
        })();
        if let Err(e) = result {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        Ok(child)
    }

    fn kill_and_empty(&self) -> Result<(), String> {
        self.write("cgroup.kill", "1")?;
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if self
                .read("cgroup.events")?
                .lines()
                .any(|l| l == "populated 0")
            {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err("cgroup still populated after kill".to_owned());
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn remove(self) -> Result<(), String> {
        self.kill_and_empty()?;
        fs::remove_dir(&self.path).map_err(|e| format!("remove empty cgroup: {e}"))
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        // This is exclusively a directory created by this invocation. Failure is
        // also contained by disposal of the whole guest in the outer harness.
        if self.validate().is_ok() {
            let _ = self.kill_and_empty();
            if self.validate().is_ok() {
                let _ = fs::remove_dir(&self.path);
            }
        }
    }
}

fn wait(child: &mut Child, group: &Group) -> Result<std::process::ExitStatus, String> {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            group.kill_and_empty()?;
            let _ = child.wait();
            return Err(format!(
                "resource worker timed out in {}",
                group.path.display()
            ));
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn event(value: &str, key: &str) -> Result<u64, String> {
    value
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{key} ")))
        .ok_or_else(|| format!("missing event {key}"))?
        .parse()
        .map_err(|_| "invalid counter".to_owned())
}

fn output(child: Child) -> Result<Value, String> {
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!("worker exited {}", output.status));
    }
    serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())
}

pub fn run_isolation(port: &str) -> Result<Value, String> {
    let group = Group::new("isolation", 16, 64 * 1024 * 1024)?;
    let mut child = group.spawn("isolation", port)?;
    wait(&mut child, &group)?;
    let report = output(child)?;
    group.remove()?;
    Ok(report)
}

pub fn run() -> Result<Value, String> {
    let mut checks = Vec::new();
    let group = Group::new("pids", 4, 32 * 1024 * 1024)?;
    let mut child = group.spawn("pids", "")?;
    wait(&mut child, &group)?;
    let pids = output(child)?;
    let pids_events = group.read("pids.events")?;
    if pids["started"] != 3 || pids["errno"] != libc::EAGAIN || event(&pids_events, "max")? < 1 {
        return Err(format!(
            "pids limit was not enforced: {pids}, {pids_events}"
        ));
    }
    group.remove()?;
    checks.push("process-count-enforced");

    let group = Group::new("memory", 4, 32 * 1024 * 1024)?;
    let mut child = group.spawn("memory", "")?;
    let status = wait(&mut child, &group)?;
    let memory_events = group.read("memory.events")?;
    if status.signal() != Some(libc::SIGKILL) || event(&memory_events, "oom_kill")? < 1 {
        return Err(format!(
            "memory limit was not enforced: {status}, {memory_events}"
        ));
    }
    group.remove()?;
    checks.push("memory-limit-killed-only-workload");

    let group = Group::new("cpu", 4, 32 * 1024 * 1024)?;
    let mut child = group.spawn("cpu", "")?;
    thread::sleep(Duration::from_millis(1200));
    if child.try_wait().map_err(|e| e.to_string())?.is_some() {
        return Err("CPU worker exited prematurely".to_owned());
    }
    let cpu_stat = group.read("cpu.stat")?;
    if event(&cpu_stat, "nr_throttled")? < 1 {
        return Err("CPU quota did not throttle workload".to_owned());
    }
    group.kill_and_empty()?;
    let killed = child.wait().map_err(|e| e.to_string())?;
    if killed.signal() != Some(libc::SIGKILL) {
        return Err("deadline kill did not stop CPU worker".to_owned());
    }
    group.remove()?;
    checks.push("cpu-quota-throttled");
    checks.push("deadline-kills-workload");

    let group = Group::new("descendants", 8, 32 * 1024 * 1024)?;
    let mut child = group.spawn("descendants", "")?;
    wait(&mut child, &group)?;
    let descendants = output(child)?;
    if group.read("pids.current")?.trim() != "1" {
        return Err("detached descendant did not remain in group".to_owned());
    }
    group.kill_and_empty()?;
    group.remove()?;
    checks.push("detached-descendant-tracked-after-parent-exit");
    checks.push("whole-group-kill-clears-detached-descendant");

    Ok(json!({"checks":checks,"pids":pids,"pidsEvents":pids_events,
        "memoryEvents":memory_events,"cpuStat":cpu_stat,"descendants":descendants,
        "limits":{"pids":4,"memoryBytes":33554432,"swapBytes":0,"cpuQuotaUs":20000,"cpuPeriodUs":100000},
        "allGroupsRemoved":true}))
}

pub fn admit(mode: &str) -> Result<(), String> {
    if !["isolation", "pids", "memory", "cpu", "descendants"].contains(&mode) {
        return Err("unknown resource workload".to_owned());
    }
    let mut byte = [0];
    std::io::stdin()
        .read_exact(&mut byte)
        .map_err(|e| e.to_string())?;
    if byte != *b"G" {
        return Err("resource admission denied".to_owned());
    }
    let expected = format!("0::/elysium-package-probe-{mode}");
    if fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| e.to_string())?
        .trim()
        != expected
    {
        return Err("resource worker is not in the expected cgroup".to_owned());
    }
    Ok(())
}

pub fn workload(mode: &str) -> Result<Value, String> {
    match mode {
        "pids" => {
            let mut children = Vec::new();
            let mut errno = None;
            for _ in 0..8 {
                match Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
                    .arg("--resource-holder")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    Ok(child) => children.push(child),
                    Err(e) => {
                        errno = e.raw_os_error();
                        break;
                    }
                }
            }
            let started = children.len();
            for mut child in children {
                let _ = child.kill();
                let _ = child.wait();
            }
            Ok(json!({"started":started,"errno":errno}))
        }
        "memory" => {
            let mut allocations = Vec::new();
            for _ in 0..256 {
                allocations.push(vec![0xa5_u8; 1024 * 1024]);
                std::hint::black_box(&allocations);
            }
            Err("memory workload survived 256MiB allocation".to_owned())
        }
        "cpu" => {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut value = 1_u64;
            while Instant::now() < deadline {
                value = std::hint::black_box(value.wrapping_mul(3));
            }
            Err("CPU workload outlived supervisor deadline".to_owned())
        }
        "descendants" => {
            let mut child = Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
                .arg("--resource-holder")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| e.to_string())?;
            let mut ready = [0];
            child
                .stdout
                .take()
                .ok_or("missing detached worker pipe")?
                .read_exact(&mut ready)
                .map_err(|e| e.to_string())?;
            if ready != *b"R" {
                return Err("detached worker readiness failed".to_owned());
            }
            // Intentionally orphan this known, bounded sleeper to exercise cgroup.kill.
            Ok(json!({"detachedPid":child.id()}))
        }
        _ => Err("unknown resource workload".to_owned()),
    }
}

pub fn holder() -> Result<Value, String> {
    // SAFETY: only detaches the controlled sleeper's session, no host mutation.
    if unsafe { libc::setsid() } == -1 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    std::io::stdout()
        .write_all(b"R")
        .map_err(|e| e.to_string())?;
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    thread::sleep(Duration::from_secs(10));
    Ok(json!({"holderExpired":true}))
}
