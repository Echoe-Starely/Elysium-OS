//! Opt-in OpenWrt procd ownership of the fixed, byte-identical rpcd upgrade.
use crate::{
    package_activation::{Activation, Observer, Service},
    package_candidate_state::with_state_file,
    package_command,
    package_coordinator::Coordinator,
    package_dispatch_transport::{ActiveReceipt, ActiveTask},
    package_transaction::fingerprint,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{DirBuilderExt, MetadataExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Command, Output},
    thread,
    time::{Duration, Instant},
};

pub const START: &str = "--package-managed-rpcd-start";
pub const STOP: &str = "--package-managed-rpcd-stop";
pub const PROCESS: &str = "--package-managed-rpcd-process";
const PRODUCT: &str = "/usr/sbin/elysiumd";
const CGROUP: &str = "/sys/fs/cgroup/elysium-rpcd";
const RELEASE_ROOT: &str = "/etc/elysium/service-release";
const JOURNAL_ROOT: &str = "/etc/elysium/package-transactions";
const INSTANCE: &str = "elysium-rpcd";
const ORIGINAL: &str = "original";
const EXECUTABLE: &str = "/sbin/rpcd";
const MODULE: &str = "/usr/lib/rpcd/ucode.so";
const SOCKET: &str = "/var/run/ubus/ubus.sock";

#[path = "package_managed_rpcd_module.rs"]
mod module_files;
pub use module_files::{MODULE_FILE_PACKAGE, MODULE_FILE_ROOT, with_module_files};

fn invalid(reason: &str) -> io::Error {
    io::Error::other(reason)
}

fn capture(program: &str, args: &[&str], limit: usize) -> io::Result<Output> {
    package_command::capture(
        Command::new(program)
            .env_clear()
            .env("LC_ALL", "C")
            .args(args),
        limit,
        Duration::from_secs(3),
        false,
    )
    .map_err(io::Error::other)
}

fn uci(key: &str) -> io::Result<String> {
    let out = capture("/sbin/uci", &["-q", "get", key], 1024)?;
    if !out.status.success() || !out.stderr.is_empty() {
        return Err(invalid(
            "required managed rpcd configuration is unavailable",
        ));
    }
    let text = String::from_utf8(out.stdout).map_err(io::Error::other)?;
    Ok(text.trim_end_matches('\n').to_owned())
}

fn ubus(object: &str, method: &str, request: &Value) -> io::Result<Value> {
    let args = ["-t", "2", "call", object, method, &request.to_string()];
    let out = capture("/bin/ubus", &args, 64 * 1024)?;
    if !out.status.success() || !out.stderr.is_empty() {
        return Err(io::Error::other(format!(
            "managed rpcd ubus {object}.{method} failed"
        )));
    }
    if out.stdout.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&out.stdout).map_err(io::Error::other)
}

fn registration(name: &str) -> io::Result<Option<Value>> {
    let list = ubus("service", "list", &json!({"name":name,"verbose":true}))?;
    let list = list
        .as_object()
        .ok_or_else(|| invalid("invalid managed procd service list"))?;
    if list.keys().any(|key| key != name) {
        return Err(invalid("unexpected managed procd service name"));
    }
    Ok(list.get(name).cloned())
}

fn ensure_no_stock_owner() -> io::Result<()> {
    let enabled = capture("/etc/init.d/rpcd", &["enabled"], 4096)?;
    if enabled.status.code() != Some(1)
        || !enabled.stderr.is_empty()
        || registration("rpcd")?.is_some()
    {
        return Err(invalid(
            "stop and disable the stock rpcd service before opting into managed rpcd",
        ));
    }
    Ok(())
}

fn command(executable: &Path) -> io::Result<Vec<String>> {
    if uci("rpcd.@rpcd[0].socket")? != SOCKET {
        return Err(invalid(
            "managed rpcd requires the already migrated local ubus socket",
        ));
    }
    let timeout = uci("rpcd.@rpcd[0].timeout")?;
    let parsed = timeout
        .parse::<u32>()
        .map_err(|_| invalid("invalid managed rpcd timeout"))?;
    if !(1..=86_400).contains(&parsed) || timeout != parsed.to_string() {
        return Err(invalid("invalid managed rpcd timeout"));
    }
    Ok(vec![
        executable
            .to_str()
            .ok_or_else(|| invalid("invalid managed rpcd executable"))?
            .to_owned(),
        "-s".into(),
        SOCKET.into(),
        "-t".into(),
        timeout,
    ])
}

fn executable(release: &str) -> io::Result<PathBuf> {
    if release == ORIGINAL {
        return Ok(EXECUTABLE.into());
    }
    if !fingerprint(release) {
        return Err(invalid("invalid managed rpcd release"));
    }
    Ok(Path::new(RELEASE_ROOT).join(format!("rpcd-{release}")))
}

fn group(provision: bool) -> io::Result<File> {
    use crate::package_candidate_resources::open_directory;
    if provision {
        let result = fs::DirBuilder::new().mode(0o700).create(CGROUP);
        if let Err(error) = result
            && error.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(error);
        }
    }
    let directory = open_directory(Path::new(CGROUP))?;
    let metadata = directory.metadata()?;
    let mut stats = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(directory.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if metadata.uid() != 0
        || metadata.mode() & 0o7777 != 0o700
        || i128::from(unsafe { stats.assume_init() }.f_type)
            != i128::from(libc::CGROUP2_SUPER_MAGIC)
    {
        return Err(invalid("invalid managed rpcd cgroup"));
    }
    Ok(directory)
}

fn group_file(group: &File, name: &std::ffi::CStr, flags: i32) -> io::Result<File> {
    let fd = unsafe {
        libc::openat(
            group.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn group_empty(group: &File) -> io::Result<bool> {
    let mut text = String::new();
    group_file(group, c"cgroup.events", libc::O_RDONLY)?
        .take(256)
        .read_to_string(&mut text)?;
    match text
        .lines()
        .find_map(|line| line.strip_prefix("populated "))
    {
        Some("0") => Ok(true),
        Some("1") => Ok(false),
        _ => Err(invalid("managed cgroup population unknown")),
    }
}

fn drain(group: &File) -> io::Result<()> {
    group_file(group, c"cgroup.kill", libc::O_WRONLY)?.write_all(b"1")?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if group_empty(group)? {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(20));
    }
    Err(invalid("managed rpcd writers did not stop"))
}

fn file_hash(path: &Path) -> io::Result<[u8; 32]> {
    let root = File::open("/")?;
    let relative = path
        .strip_prefix("/")
        .map_err(io::Error::other)?
        .to_str()
        .ok_or_else(|| invalid("invalid managed artifact path"))?;
    with_state_file(&root, relative, 1024 * 1024, |file, size| {
        let metadata = file.metadata()?;
        if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(invalid("unsafe managed rpcd file"));
        }
        let mut bytes = Vec::new();
        file.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != size {
            return Err(invalid("managed rpcd file changed"));
        }
        Ok(Sha256::digest(bytes).into())
    })
}

fn check_payload(release: &str, path: &Path) -> io::Result<()> {
    if release != ORIGINAL
        && (file_hash(path)? != file_hash(Path::new(EXECUTABLE))?
            || file_hash(&Path::new(RELEASE_ROOT).join(format!("ucode-{release}.so")))?
                != file_hash(Path::new(MODULE))?)
    {
        return Err(invalid(
            "managed rpcd requires byte-identical installed payload",
        ));
    }
    Ok(())
}

fn main_instance(registration: &Value) -> io::Result<&Value> {
    let instances = registration
        .get("instances")
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("missing managed rpcd procd instances"))?;
    if instances.len() != 1 {
        return Err(invalid("unexpected managed rpcd instance count"));
    }
    instances
        .get("main")
        .ok_or_else(|| invalid("managed rpcd instance missing"))
}

fn pid(instance: &Value) -> io::Result<Option<u32>> {
    match instance.get("running").and_then(Value::as_bool) {
        Some(false) => Ok(None),
        Some(true) => instance
            .get("pid")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| (2..=i32::MAX as u32).contains(n))
            .map(Some)
            .ok_or_else(|| invalid("managed rpcd pid missing")),
        None => Err(invalid("managed rpcd running state missing")),
    }
}

fn pinned_process(pid: u32) -> io::Result<Option<File>> {
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) } as i32;
    if fd >= 0 {
        return Ok(Some(unsafe { File::from_raw_fd(fd) }));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        Ok(None)
    } else {
        Err(error)
    }
}

fn wait_stopped(process: File) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut poll = libc::pollfd {
        fd: process.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as i32;
        let result = unsafe { libc::poll(&mut poll, 1, remaining) };
        if result > 0 && poll.revents & (libc::POLLIN | libc::POLLHUP) != 0 {
            return Ok(());
        }
        if result < 0
            && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
            && remaining > 0
        {
            continue;
        }
        return Err(invalid("managed rpcd did not stop within its deadline"));
    }
}

fn serving(pid: u32, path: &Path) -> io::Result<bool> {
    if fs::read_to_string(format!("/proc/{pid}/cgroup"))?.trim() != "0::/elysium-rpcd" {
        return Ok(false);
    }
    let expected = fs::metadata(path)?;
    let running = fs::metadata(format!("/proc/{pid}/exe"))?;
    if (expected.dev(), expected.ino()) != (running.dev(), running.ino()) {
        return Ok(false);
    }
    let module = fs::metadata(MODULE)?;
    let maps = fs::read_to_string(format!("/proc/{pid}/maps"))?;
    let module_mapped = maps.lines().any(|line| {
        let mut fields = line.split_ascii_whitespace().skip(3);
        let device = fields.next().and_then(|field| field.split_once(':'));
        let device = device.and_then(|(major, minor)| {
            Some((
                u32::from_str_radix(major, 16).ok()?,
                u32::from_str_radix(minor, 16).ok()?,
            ))
        });
        device == Some((libc::major(module.dev()), libc::minor(module.dev())))
            && fields.next().and_then(|field| field.parse::<u64>().ok()) == Some(module.ino())
    });
    Ok(module_mapped && ubus("session", "list", &json!({}))?.is_object())
}

struct NativeRpcd {
    group: File,
}

impl NativeRpcd {
    fn open(provision: bool) -> io::Result<Self> {
        if unsafe { libc::getuid() } != 0
            || unsafe { libc::geteuid() } != 0
            || uci("elysiumd.main.package_managed_rpcd_enabled")? != "1"
        {
            return Err(invalid("managed rpcd is disabled"));
        }
        crate::package_preflight::verify_openwrt_release().map_err(invalid)?;
        crate::package_script_policy::supported_layout(&File::open("/")?).map_err(invalid)?;
        ensure_no_stock_owner()?;
        command(Path::new(EXECUTABLE))?;
        file_hash(Path::new(MODULE))?;
        Ok(Self {
            group: group(provision)?,
        })
    }
}

impl Service for NativeRpcd {
    fn stop(&mut self) -> io::Result<()> {
        let process = if let Some(service) = registration(INSTANCE)? {
            let process = pid(main_instance(&service)?)?
                .map(pinned_process)
                .transpose()?
                .flatten();
            ubus("service", "delete", &json!({"name":INSTANCE}))?;
            process
        } else {
            None
        };
        drain(&self.group)?;
        if let Some(process) = process {
            wait_stopped(process)?;
        }
        if registration(INSTANCE)?.is_some() || !group_empty(&self.group)? {
            return Err(invalid("managed rpcd is still registered"));
        }
        Ok(())
    }

    fn start(&mut self, release: &str) -> io::Result<()> {
        ensure_no_stock_owner()?;
        if registration(INSTANCE)?.is_some() || !group_empty(&self.group)? {
            return Err(invalid("managed rpcd was not stopped"));
        }
        let path = executable(release)?;
        check_payload(release, &path)?;
        command(&path)?;
        let args = [PRODUCT, PROCESS, release];
        ubus(
            "service",
            "set",
            &json!({"name":INSTANCE,"instances":{"main":{"command":args,"respawn":["3600","5","5"],"term_timeout":2}}}),
        )?;
        Ok(())
    }

    fn check_health(&mut self, release: &str) -> io::Result<()> {
        ensure_no_stock_owner()?;
        let path = executable(release)?;
        let expected = json!([PRODUCT, PROCESS, release]);
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Some(service) = registration(INSTANCE)? {
                let instance = main_instance(&service)?;
                if instance["command"] != expected {
                    return Err(invalid(
                        "managed procd command differs from the selected release",
                    ));
                }
                if let Some(pid) = pid(instance)?
                    && serving(pid, &path).unwrap_or(false)
                {
                    return Ok(());
                }
            }
            thread::sleep(Duration::from_millis(50));
        }
        Err(invalid(
            "selected managed rpcd did not serve its native session RPC",
        ))
    }
}

/// The early init entry reconciles the owned task before reopening the selected
/// service. Unrelated recovery stays visible in the original journal.
pub fn start() -> io::Result<()> {
    let mut rpcd = NativeRpcd::open(true)?;
    let root = Path::new(RELEASE_ROOT);
    let mut coordinator = Coordinator::open(Path::new(JOURNAL_ROOT))?;
    crate::package_workload::provision_root()?;
    coordinator.reconcile_kernel_workloads()?;
    let activation = Activation::open(root)?;
    if let Err(error) = activation.active_release() {
        if error.kind() != io::ErrorKind::NotFound
            || fs::read_dir(root)?.next().is_some()
            || !coordinator.inspect()?.is_empty()
        {
            return Err(error);
        }
        activation.initialize(ORIGINAL)?;
    }
    activation.validate_managed_rpcd_selection()?;
    if coordinator
        .resume_active_files_at_boot(
            Path::new(MODULE_FILE_ROOT),
            MODULE_FILE_PACKAGE,
            &mut module_files::ModuleFiles::new(&mut rpcd, &activation),
        )?
        .is_some()
    {
        return Ok(());
    }
    if let Some(id) = activation.unfinished_transaction_id()? {
        coordinator.with_reconciled_activation(&id, |journal| {
            activation.start_committed(&mut rpcd)?;
            activation.finalize_transaction(journal, &mut rpcd)?;
            Ok(())
        })?;
    } else {
        activation.start_committed(&mut rpcd)?;
    }
    Ok(())
}

pub fn stop() -> io::Result<()> {
    let mut rpcd = NativeRpcd::open(false)?;
    let _activation = Activation::open(Path::new(RELEASE_ROOT))?;
    rpcd.stop()
}

pub(crate) fn verify_running() -> io::Result<()> {
    let mut rpcd = NativeRpcd::open(false)?;
    let activation = Activation::open(Path::new(RELEASE_ROOT))?;
    activation.validate_managed_rpcd_selection()?;
    rpcd.check_health(&activation.active_release()?)
}

/// Invoked only by the sealed, authorized dispatch receiver after candidate
/// execution. The installed system socket has already passed the native gate.
pub fn complete(mut task: ActiveTask<'_>) -> io::Result<ActiveReceipt> {
    let mut rpcd = NativeRpcd::open(false)?;
    let activation = Activation::open(Path::new(RELEASE_ROOT))?;
    activation.validate_managed_rpcd_selection()?;
    rpcd.check_health(&activation.active_release()?)?;
    task.retain_migrated_rpcd_socket()?;
    task.complete(&activation, &mut rpcd)
}

/// Fixed child entry used by procd. Join the service cgroup before executing
/// rpcd so every descendant is covered by the adapter's stop verification.
pub fn run_process(release: &str) -> io::Result<()> {
    if unsafe { libc::getppid() } != 1 {
        return Err(invalid("managed rpcd must start under procd"));
    }
    let rpcd = NativeRpcd::open(false)?;
    let state = Observer::open(Path::new(RELEASE_ROOT))?.status()?;
    if state.active_release != release && state.pending_release.as_deref() != Some(release) {
        return Err(invalid(
            "managed rpcd process differs from the durable selection",
        ));
    }
    let path = executable(release)?;
    check_payload(release, &path)?;
    let args = command(&path)?;
    group_file(&rpcd.group, c"cgroup.procs", libc::O_WRONLY)?.write_all(b"0")?;
    Err(Command::new(path).env_clear().args(&args[1..]).exec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_registration_requires_one_named_instance_and_a_valid_kernel_pid() {
        for registration in [
            json!({}),
            json!({"instances":{}}),
            json!({"instances":{"other":{}}}),
            json!({"instances":{"main":{},"other":{}}}),
        ] {
            assert!(main_instance(&registration).is_err());
        }
        for value in [
            json!({}),
            json!({"running":true,"pid":0}),
            json!({"running":true,"pid":1}),
            json!({"running":true,"pid":-2}),
            json!({"running":true,"pid":2.5}),
            json!({"running":true,"pid":u64::MAX}),
            json!({"running":"true","pid":2}),
        ] {
            assert!(pid(&value).is_err());
        }
        assert_eq!(pid(&json!({"running":false})).unwrap(), None);
        assert_eq!(
            pid(main_instance(&json!({"instances":{"main":{"running":true,"pid":200}}})).unwrap())
                .unwrap(),
            Some(200)
        );
        assert_eq!(executable(ORIGINAL).unwrap(), Path::new(EXECUTABLE));
        for release in ["../rpcd", "original/", "RPCD", ""] {
            assert!(executable(release).is_err());
        }
        let candidate = "a".repeat(64);
        assert_eq!(
            executable(&candidate).unwrap(),
            Path::new(RELEASE_ROOT).join(format!("rpcd-{candidate}"))
        );
    }
}
