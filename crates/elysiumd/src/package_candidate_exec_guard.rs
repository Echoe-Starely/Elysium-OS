//! Original-runtime policy at kernel exec stops, never reconstructed from reports.
use super::Runtime;
use crate::package_command::{CaptureError, ExecStop, Failure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, MetadataExt},
    },
    path::{Path, PathBuf},
    process::Output,
};

#[path = "package_candidate_helper_applets.rs"]
mod helper_applets;
#[path = "package_candidate_init_redirect.rs"]
mod init_redirect;
pub use init_redirect::Record as InitRecord;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScriptRecord {
    pub pid: u32,
    pub apk_pid: u32,
    pub descriptor: u32,
    pub package: String,
    pub version: String,
    pub hook: String,
    pub origin: String,
    pub bytes: usize,
    pub sha256: String,
    pub seals: i32,
    pub device: u64,
    pub inode: u64,
    pub parent_device: u64,
    pub parent_inode: u64,
    pub interpreter_sha256: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SupervisionReport {
    pub scope: String,
    pub plan_sha256: String,
    pub policy_sha256: String,
    pub exec_checks: u32,
    #[serde(default, skip_serializing_if = "zero_image_cache_hits")]
    pub image_hash_cache_hits: u32,
    pub runner_pid: Option<u32>,
    pub apk_starts: u32,
    pub script_checks: u32,
    pub commit_checks: u32,
    #[serde(default)]
    pub helper_checks: u32,
    #[serde(default)]
    pub helper_policy_sha256: String,
    #[serde(default)]
    pub helper_applets: Vec<String>,
    #[serde(default)]
    pub init_checks: u32,
    #[serde(default)]
    pub init_policy_sha256: String,
    #[serde(default)]
    pub init_records: Vec<InitRecord>,
    #[serde(default)]
    pub init_records_truncated: bool,
    pub records: Vec<ScriptRecord>,
    pub records_truncated: bool,
    pub refused: bool,
    pub capture_complete: bool,
    pub can_execute: bool,
    pub last_pid: u32,
    pub last_check: String,
    pub last_error: Option<String>,
}
fn invalid() -> io::Error {
    io::Error::other("candidate synchronous script supervision refused")
}
fn zero_image_cache_hits(value: &u32) -> bool {
    *value == 0
}
fn hash(file: &File) -> io::Result<String> {
    let a = file.metadata()?;
    if !a.is_file() || a.len() > 8 * 1024 * 1024 {
        return Err(invalid());
    }
    let mut data = vec![0; a.len() as usize];
    file.read_exact_at(&mut data, 0)?;
    let b = file.metadata()?;
    if (
        a.dev(),
        a.ino(),
        a.len(),
        a.mtime(),
        a.mtime_nsec(),
        a.ctime(),
        a.ctime_nsec(),
    ) != (
        b.dev(),
        b.ino(),
        b.len(),
        b.mtime(),
        b.mtime_nsec(),
        b.ctime(),
        b.ctime_nsec(),
    ) {
        return Err(invalid());
    }
    Ok(format!("{:x}", Sha256::digest(&data)))
}
fn fields(pid: u32, name: &str) -> io::Result<Vec<Vec<u8>>> {
    let mut data = Vec::new();
    File::open(format!("/proc/{pid}/{name}"))?
        .take(65537)
        .read_to_end(&mut data)?;
    if data.len() > 65536 || (!data.is_empty() && data.last() != Some(&0)) {
        return Err(invalid());
    }
    split_fields(&data, name == "cmdline")
}
fn split_fields(data: &[u8], arguments: bool) -> io::Result<Vec<Vec<u8>>> {
    if data.is_empty() && !arguments {
        return Ok(vec![]);
    }
    let body = data.strip_suffix(&[0]).ok_or_else(invalid)?;
    Ok(body
        .split(|b| *b == 0)
        .filter(|v| arguments || !v.is_empty())
        .map(<[u8]>::to_vec)
        .collect())
}
fn shell_arguments(args: &[Vec<u8>]) -> io::Result<Option<usize>> {
    let basename = |value: &[u8]| {
        value
            .rsplit(|b| *b == b'/')
            .next()
            .unwrap_or_default()
            .to_vec()
    };
    let original = args.first().ok_or_else(invalid)?;
    if original.starts_with(b"-") {
        return Err(invalid());
    }
    let mut name = basename(original);
    if name.is_empty() || name.starts_with(b"-") {
        return Err(invalid());
    }
    let mut index = 1;
    // Conservatively handle multicall spellings as well; the frozen binary
    // currently exposes sh/ash via argv[0], not the busybox management applet.
    if name.starts_with(b"busybox") {
        if args.get(index).map(Vec::as_slice) == Some(b"--") {
            index += 1;
        }
        let Some(applet) = args.get(index) else {
            return Ok(None);
        };
        name = basename(applet);
        index += 1;
        if applet.starts_with(b"-") || name.starts_with(b"-") {
            return Err(invalid());
        }
    }
    if ![
        b"sh".as_slice(),
        b"ash".as_slice(),
        b"bash".as_slice(),
        b"hush".as_slice(),
    ]
    .contains(&name.as_slice())
    {
        return Ok(None);
    }
    Ok(Some(index))
}

// true selects only the fixed rc.common entry. Its actual RO snapshot identity
// must still be checked by the owning Runtime at the original kernel exec stop.
// This does NOT authorize mutable init-script contents or same-shell evaluation.
fn helper_shell_entry(args: &[Vec<u8>]) -> io::Result<bool> {
    if shell_arguments(args)?.is_none() {
        return Ok(false);
    }
    if args.len() != 4
        || args[0] != b"/bin/sh"
        || ![b"/etc/rc.common".as_slice(), b"//etc/rc.common".as_slice()]
            .contains(&args[1].as_slice())
        || ![b"enable".as_slice(), b"disable".as_slice()].contains(&args[3].as_slice())
    {
        return Err(invalid());
    }
    let name = args[2]
        .strip_prefix(b"/etc/init.d/")
        .or_else(|| args[2].strip_prefix(b"//etc/init.d/"))
        .ok_or_else(invalid)?;
    if name.is_empty()
        || name.len() > 64
        || !name[0].is_ascii_alphanumeric()
        || !name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(b))
    {
        return Err(invalid());
    }
    Ok(true)
}

fn shell_startup(args: &[Vec<u8>], env: &[Vec<u8>]) -> io::Result<()> {
    for expected in [
        b"PATH=/usr/sbin:/usr/bin:/sbin:/bin".as_slice(),
        b"IPKG_INSTROOT=/".as_slice(),
    ] {
        let end = expected
            .iter()
            .position(|b| *b == b'=')
            .ok_or_else(invalid)?
            + 1;
        let values = env
            .iter()
            .filter(|v| v.starts_with(&expected[..end]))
            .collect::<Vec<_>>();
        if values.len() != 1 || values[0].as_slice() != expected {
            return Err(invalid());
        }
    }
    if env.iter().any(|v| {
        [
            b"ENV=".as_slice(),
            b"BASH_ENV=".as_slice(),
            b"PS4=".as_slice(),
        ]
        .iter()
        .any(|key| v.starts_with(key))
    }) {
        return Err(invalid());
    }
    let Some(mut index) = shell_arguments(args)? else {
        return Ok(());
    };
    while let Some(arg) = args.get(index) {
        if arg == b"--" {
            return if args.get(index + 1).is_some_and(|v| !v.is_empty()) {
                Ok(())
            } else {
                Err(invalid())
            };
        }
        if arg.starts_with(b"-") || arg.starts_with(b"+") {
            if arg.len() < 2 || arg[1..].iter().any(|b| !b"ceufn".contains(b)) {
                return Err(invalid());
            }
            if arg[1..].contains(&b'c') {
                return if arg[0] == b'-' && args.get(index + 1).is_some() {
                    Ok(())
                } else {
                    Err(invalid())
                };
            }
        } else {
            return if arg.is_empty() {
                Err(invalid())
            } else {
                Ok(())
            };
        }
        index += 1;
    }
    Err(invalid())
}
fn verify_payload(pid: u32, root_id: (u64, u64), payload: &str) -> io::Result<()> {
    if fs::read_to_string(format!("/proc/{pid}/cgroup"))?.trim() != format!("0::{payload}") {
        return Err(invalid());
    }
    let m = fs::metadata(format!("/proc/{pid}/root"))?;
    if (m.dev(), m.ino()) != root_id {
        return Err(invalid());
    }
    Ok(())
}
fn descriptor(args: &[Vec<u8>]) -> io::Result<Option<u32>> {
    let candidates = args
        .iter()
        .enumerate()
        .filter_map(|(i, a)| a.strip_prefix(b"/proc/self/fd/").map(|v| (i, v)))
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        return Ok(None);
    }
    if candidates.len() != 1 || ![1, 2].contains(&candidates[0].0) {
        return Err(invalid());
    }
    let text = std::str::from_utf8(candidates[0].1).map_err(io::Error::other)?;
    let fd = text.parse::<u32>().map_err(io::Error::other)?;
    if !(3..1024).contains(&fd) || fd.to_string() != text {
        return Err(invalid());
    }
    Ok(Some(fd))
}
fn helper_image(image: &str, busybox: &str, script: Option<u32>, links: u64) -> io::Result<()> {
    if image != busybox || script.is_some() || links == 0 {
        return Err(io::Error::other(format!(
            "candidate helper image refused: {image}"
        )));
    }
    Ok(())
}
fn loader_environment(env: &[Vec<u8>]) -> io::Result<()> {
    let selectors = env
        .iter()
        .filter(|v| v.starts_with(b"LD_"))
        .collect::<Vec<_>>();
    if selectors.len() != 1 || selectors[0].as_slice() != b"LD_LIBRARY_PATH=/candidate-apk-tools" {
        return Err(invalid());
    }
    Ok(())
}
fn bounded(path: impl AsRef<Path>, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(invalid());
    }
    Ok(bytes)
}
fn nonsecure_auxv(bytes: &[u8]) -> io::Result<()> {
    if !bytes.len().is_multiple_of(16) {
        return Err(invalid());
    }
    let mut secure = None;
    for pair in bytes.chunks_exact(16) {
        let tag = u64::from_ne_bytes(pair[..8].try_into().unwrap());
        let value = u64::from_ne_bytes(pair[8..].try_into().unwrap());
        if tag == 0 {
            return if secure == Some(0) {
                Ok(())
            } else {
                Err(invalid())
            };
        }
        if tag == 23 && secure.replace(value).is_some() {
            return Err(invalid());
        }
    }
    Err(invalid())
}
type Identity = (u32, u32, u64);
fn identity(file: &File) -> io::Result<Identity> {
    let m = file.metadata()?;
    Ok((libc::major(m.dev()), libc::minor(m.dev()), m.ino()))
}
#[derive(PartialEq, Eq)]
struct ImageStamp {
    device: u64,
    inode: u64,
    bytes: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    modified: (i64, i64),
    changed: (i64, i64),
}
fn readonly_metadata(file: &File) -> io::Result<ImageStamp> {
    let m = file.metadata()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if !m.is_file()
        || m.nlink() != 1
        || m.mode() & 0o7777 != 0o500
        || m.uid() != unsafe { libc::geteuid() }
        || unsafe { libc::fstatvfs(file.as_raw_fd(), &mut stat) } != 0
        || stat.f_flag & libc::ST_RDONLY == 0
    {
        return Err(invalid());
    }
    Ok(ImageStamp {
        device: m.dev(),
        inode: m.ino(),
        bytes: m.len(),
        mode: m.mode(),
        uid: m.uid(),
        gid: m.gid(),
        modified: (m.mtime(), m.mtime_nsec()),
        changed: (m.ctime(), m.ctime_nsec()),
    })
}
struct LoaderImage {
    file: File,
    stamp: ImageStamp,
}
impl LoaderImage {
    fn capture(file: File, expected: &str) -> io::Result<Self> {
        let stamp = readonly_metadata(&file)?;
        if hash(&file)? != expected || readonly_metadata(&file)? != stamp {
            return Err(invalid());
        }
        Ok(Self { file, stamp })
    }
    fn check(&self, actual: &File) -> io::Result<()> {
        // The original private tmpfs is readonly, with no writable alias or
        // outstanding copy handle. Keep its FD alive and recheck metadata and
        // readonly mount state; never cache by numeric PID or candidate path.
        if readonly_metadata(&self.file)? != self.stamp || readonly_metadata(actual)? != self.stamp
        {
            return Err(invalid());
        }
        Ok(())
    }
}
fn execution_image_hash(
    actual: &File,
    cached: Option<(&LoaderImage, &str)>,
) -> io::Result<(String, bool)> {
    // The original loader proof retains this private readonly inode without
    // writable aliases. Both its held FD and the stopped process's actual FD
    // must still match every original stamp and readonly mount check. Never
    // cache by PID, candidate pathname, or digest equality alone.
    if let Some((original, expected)) = cached
        && original.check(actual).is_ok()
    {
        return Ok((expected.to_owned(), true));
    }
    Ok((hash(actual)?, false))
}
fn initial_maps(bytes: &[u8], image: Identity, loader: Identity) -> io::Result<()> {
    let expected = BTreeSet::from([image, loader]);
    if expected.len() != 2 {
        return Err(invalid());
    }
    let mut seen = BTreeSet::new();
    for line in std::str::from_utf8(bytes)
        .map_err(io::Error::other)?
        .lines()
    {
        let fields = line.split_whitespace().take(5).collect::<Vec<_>>();
        if fields.len() != 5 {
            return Err(invalid());
        }
        if !fields[1].contains('x') {
            continue;
        }
        let inode = fields[4].parse::<u64>().map_err(io::Error::other)?;
        if inode == 0 {
            continue;
        }
        let (major, minor) = fields[3].split_once(':').ok_or_else(invalid)?;
        let value = (
            u32::from_str_radix(major, 16).map_err(io::Error::other)?,
            u32::from_str_radix(minor, 16).map_err(io::Error::other)?,
            inode,
        );
        if !expected.contains(&value) {
            return Err(invalid());
        }
        seen.insert(value);
    }
    if seen != expected {
        return Err(invalid());
    }
    Ok(())
}
struct Pin {
    pid: u32,
    dir: File,
}
impl Pin {
    fn new(pid: u32) -> io::Result<Self> {
        Ok(Self {
            pid,
            dir: File::open(format!("/proc/{pid}"))?,
        })
    }
    fn verify(&self) -> io::Result<()> {
        let a = self.dir.metadata()?;
        let b = fs::metadata(format!("/proc/{}", self.pid))?;
        if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
            return Err(invalid());
        }
        Ok(())
    }
}
pub(crate) struct Guard<'a> {
    runtime: &'a Runtime,
    root: PathBuf,
    payload: String,
    root_id: (u64, u64),
    launcher: File,
    runner: Option<Pin>,
    apks: BTreeMap<u32, Pin>,
    loader: Option<[LoaderImage; 3]>,
    report: SupervisionReport,
}
impl<'a> Guard<'a> {
    pub(crate) fn new(
        runtime: &'a Runtime,
        root: &Path,
        payload: String,
        launcher: File,
    ) -> io::Result<Self> {
        runtime.validate(&runtime.plan)?;
        runtime.validate_root(root)?;
        let policy = runtime.script_report().ok_or_else(invalid)?;
        let native = runtime.native_report().ok_or_else(invalid)?;
        for (name, needed) in [
            ("busybox", &["libc.so", "libgcc_s.so.1"][..]),
            ("libc.so", &[][..]),
            ("libgcc_s.so.1", &["libc.so"][..]),
        ] {
            let file = native
                .files
                .iter()
                .find(|f| f.destination == format!("/candidate-apk-tools/{name}"))
                .ok_or_else(invalid)?;
            if file.needed != needed.iter().map(|s| (*s).to_string()).collect() {
                return Err(invalid());
            }
        }
        let m = fs::metadata(root)?;
        if (m.dev(), m.ino()) != (policy.root_device, policy.root_inode) {
            return Err(invalid());
        }
        Ok(Self {
            runtime,
            root: root.into(),
            payload,
            root_id: (m.dev(), m.ino()),
            launcher,
            runner: None,
            apks: BTreeMap::new(),
            loader: None,
            report: SupervisionReport {
                scope: "originalWorkerExecSupervision".into(),
                plan_sha256: runtime.plan.clone(),
                policy_sha256: policy.policy_sha256.clone(),
                exec_checks: 0,
                image_hash_cache_hits: 0,
                runner_pid: None,
                apk_starts: 0,
                script_checks: 0,
                commit_checks: 0,
                helper_checks: 0,
                helper_policy_sha256: helper_applets::digest(),
                helper_applets: vec![],
                init_checks: 0,
                init_policy_sha256: policy.init_aliases_sha256.clone(),
                init_records: vec![],
                init_records_truncated: false,
                records: vec![],
                records_truncated: false,
                refused: false,
                capture_complete: false,
                can_execute: false,
                last_pid: 0,
                last_check: "prepared".into(),
                last_error: None,
            },
        })
    }
    fn native_hash(&self, name: &str) -> io::Result<&str> {
        self.runtime
            .native_report()
            .ok_or_else(invalid)?
            .files
            .iter()
            .find(|f| f.destination == format!("/candidate-apk-tools/{name}"))
            .map(|f| f.sha256.as_str())
            .ok_or_else(invalid)
    }
    fn payload(&self, pid: u32) -> io::Result<()> {
        verify_payload(pid, self.root_id, &self.payload)
    }
    fn busybox_loader(
        &mut self,
        event: &ExecStop,
        args: &[Vec<u8>],
        env: &[Vec<u8>],
    ) -> io::Result<()> {
        let pid = event.pid();
        loader_environment(env)?;
        shell_startup(args, env)
            .map_err(|_| io::Error::other("candidate shell startup refused"))?;
        nonsecure_auxv(&bounded(format!("/proc/{pid}/auxv"), 4096)?)?;
        let root = PathBuf::from(format!("/proc/{pid}/root"));
        if self.loader.is_none() {
            let capture = |name: &str| {
                LoaderImage::capture(
                    File::open(root.join("candidate-apk-tools").join(name))?,
                    self.native_hash(name)?,
                )
            };
            self.loader = Some([
                capture("busybox")?,
                capture("libc.so")?,
                capture("libgcc_s.so.1")?,
            ]);
        }
        let files = self.loader.as_ref().unwrap();
        for (file, name) in files.iter().zip(["busybox", "libc.so", "libgcc_s.so.1"]) {
            file.check(&File::open(root.join("candidate-apk-tools").join(name))?)?;
        }
        files[0].check(event.executable())?;
        initial_maps(
            &bounded(format!("/proc/{pid}/maps"), 65536)?,
            identity(event.executable())?,
            identity(&files[1].file)?,
        )
    }
    fn rc_common_entry(&self, pid: u32) -> io::Result<()> {
        let expected = self
            .runtime
            .native_report()
            .ok_or_else(invalid)?
            .shell_entries
            .iter()
            .find(|entry| entry.destination == "/etc/rc.common")
            .ok_or_else(invalid)?;
        if expected.snapshot != "/candidate-apk-tools/shell-rc-common" || expected.mode != 0o500 {
            return Err(invalid());
        }
        let root = PathBuf::from(format!("/proc/{pid}/root"));
        let original = LoaderImage::capture(
            File::open(root.join("candidate-apk-tools/shell-rc-common"))?,
            &expected.sha256,
        )?;
        if original.stamp.bytes != expected.bytes {
            return Err(invalid());
        }
        original.check(&File::open(root.join("etc/rc.common"))?)
    }
    pub(crate) fn check(&mut self, event: &ExecStop) -> io::Result<()> {
        self.report.exec_checks += 1;
        self.report.last_pid = event.pid();
        self.report.last_check = "image".into();
        let result = self.check_inner(event);
        if result.is_err() {
            self.report.refused = true;
            self.report.last_error = result
                .as_ref()
                .err()
                .map(|e| e.to_string().chars().take(96).collect());
        }
        result
    }
    fn check_inner(&mut self, event: &ExecStop) -> io::Result<()> {
        let pid = event.pid();
        let cached = match self.loader.as_ref() {
            Some(files) => Some((&files[0], self.native_hash("busybox")?)),
            None => None,
        };
        let (image, reused) = execution_image_hash(event.executable(), cached)?;
        self.report.image_hash_cache_hits += u32::from(reused);
        if event.parent().is_none() {
            self.report.last_check = "launcher".into();
            let a = self.launcher.metadata()?;
            let b = event.executable().metadata()?;
            if self.report.exec_checks != 1
                || (a.dev(), a.ino()) != (b.dev(), b.ino())
                || image != hash(&self.launcher)?
            {
                return Err(invalid());
            }
            return Ok(());
        }
        let args = fields(pid, "cmdline")?;
        if image == self.runtime.sha256 {
            self.report.last_check = "runner".into();
            self.payload(pid)?;
            if self.runner.is_some()
                || args
                    != [
                        b"/candidate-apk-runner".to_vec(),
                        b"--package-candidate-apk".to_vec(),
                    ]
                || !fs::read_to_string(format!("/proc/{pid}/status"))?
                    .lines()
                    .find(|l| l.starts_with("NSpid:"))
                    .is_some_and(|l| l.split_whitespace().last() == Some("1"))
            {
                return Err(invalid());
            }
            self.runner = Some(Pin::new(pid)?);
            self.report.runner_pid = Some(pid);
            return Ok(());
        }
        if self.apks.contains_key(&pid) {
            return Err(invalid());
        }
        if image == self.native_hash("libc.so")? || image == self.native_hash("apk")? {
            self.report.last_check = "apk".into();
            let runner = self.runner.as_ref().ok_or_else(invalid)?;
            runner.verify()?;
            self.payload(pid)?;
            if event.parent() != Some(runner.pid)
                || image != self.native_hash("libc.so")?
                || args.len() < 4
                || args[..4]
                    != [
                        b"/candidate-apk-tools/libc.so".to_vec(),
                        b"--library-path".to_vec(),
                        b"/candidate-apk-tools".to_vec(),
                        b"/candidate-apk-tools/apk".to_vec(),
                    ]
                || self.apks.len() >= 64
            {
                return Err(invalid());
            }
            if hash(&File::open(format!(
                "/proc/{pid}/root/candidate-apk-tools/apk"
            ))?)?
                != self.native_hash("apk")?
            {
                return Err(invalid());
            }
            // A stale numeric PID must never become a new admitted APK identity.
            if self.apks.insert(pid, Pin::new(pid)?).is_some() {
                return Err(invalid());
            }
            self.report.apk_starts += 1;
            return Ok(());
        }
        let script = descriptor(&args)?;
        let parent = event.parent().and_then(|p| self.apks.get(&p));
        if parent.is_none() {
            self.report.last_check = "helper".into();
            // An image hash alone does not establish where a descendant runs.
            // Check the stopped helper before it can execute any user code.
            self.payload(pid)?;
            // This frozen offline recipe admits only the original BusyBox
            // helper image. Neither argv[0], a pathname nor a candidate report
            // can grant another native image permission to execute.
            helper_image(
                &image,
                self.native_hash("busybox")?,
                script,
                event.executable().metadata()?.nlink(),
            )?;
            self.busybox_loader(event, &args, &fields(pid, "environ")?)?;
            let common = helper_shell_entry(&args)
                .map_err(|_| io::Error::other("candidate helper shell entry refused"))?;
            if common {
                self.rc_common_entry(pid)
                    .map_err(|_| io::Error::other("candidate helper rc.common snapshot differs"))?;
                self.report.last_check = "init-helper".into();
                let policy = self.runtime.scripts.as_ref().ok_or_else(invalid)?;
                let entry = policy.init_entry(
                    std::str::from_utf8(&args[2]).map_err(|_| invalid())?,
                    std::str::from_utf8(&args[3]).map_err(|_| invalid())?,
                )?;
                let record = init_redirect::apply(
                    event,
                    &args,
                    &entry,
                    &policy.report().init_aliases.files,
                )?;
                self.report.init_checks += 1;
                if self.report.init_records.len() < 3 {
                    self.report.init_records.push(record);
                } else {
                    self.report.init_records_truncated = true;
                }
            } else {
                let name = helper_applets::select(&args)?;
                self.report.helper_checks += 1;
                if let Err(index) = self.report.helper_applets.binary_search(&name) {
                    self.report.helper_applets.insert(index, name);
                }
            }
            return Ok(());
        }
        let parent = parent.unwrap();
        parent.verify()?;
        self.payload(pid)?;
        if image != self.native_hash("busybox")?
            || args.first().map(Vec::as_slice) != Some(b"/bin/sh")
            || hash(&File::open(format!("/proc/{}/exe", parent.pid))?)?
                != self.native_hash("libc.so")?
        {
            return Err(invalid());
        }
        let apk_pid = parent.pid;
        let env = fields(pid, "environ")?;
        self.busybox_loader(event, &args, &env)?;
        let one = |key: &[u8]| -> io::Result<String> {
            let values = env
                .iter()
                .filter_map(|v| v.strip_prefix(key))
                .collect::<Vec<_>>();
            if values.len() != 1 {
                return Err(invalid());
            }
            String::from_utf8(values[0].to_vec()).map_err(io::Error::other)
        };
        if let Some(fd) = script {
            self.report.last_check = "script".into();
            let file = File::open(format!("/proc/{pid}/fd/{fd}"))?;
            let inherited = File::open(format!("/proc/{apk_pid}/fd/{fd}"))?;
            let a = file.metadata()?;
            let b = inherited.metadata()?;
            if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
                return Err(invalid());
            }
            let checked = self.runtime.check_script_memfd(
                &self.root,
                &self.runtime.plan,
                &file,
                &one(b"APK_PACKAGE=")?,
                &one(b"APK_SCRIPT=")?,
            )?;
            self.report.script_checks += 1;
            if self.report.records.len() < 3 {
                let e = checked.expected;
                self.report.records.push(ScriptRecord {
                    pid,
                    apk_pid,
                    descriptor: fd,
                    package: e.package,
                    version: e.version,
                    hook: e.hook,
                    origin: e.origin.into(),
                    bytes: e.bytes,
                    sha256: e.sha256,
                    seals: checked.seals,
                    device: a.dev(),
                    inode: a.ino(),
                    parent_device: b.dev(),
                    parent_inode: b.ino(),
                    interpreter_sha256: image,
                });
            } else {
                self.report.records_truncated = true
            }
        } else {
            self.report.last_check = "commit".into();
            let path = args
                .get(1)
                .and_then(|a| std::str::from_utf8(a).ok())
                .ok_or_else(invalid)?;
            let hook = self
                .runtime
                .native_report()
                .ok_or_else(invalid)?
                .commit_hooks
                .files
                .iter()
                .find(|h| h.path == path)
                .ok_or_else(invalid)?;
            let kind = one(b"APK_SCRIPT=")?;
            // Frozen APK passes its exact captured root-relative hook path.
            // Bind the relative interpretation to the original candidate root.
            let cwd = fs::metadata(format!("/proc/{pid}/cwd"))?;
            if args.len() != 3
                || (cwd.dev(), cwd.ino()) != self.root_id
                || args.get(2).map(Vec::as_slice) != Some(kind.as_bytes())
                || !["pre-commit", "post-commit"].contains(&kind.as_str())
                || env.iter().any(|e| e.starts_with(b"APK_PACKAGE="))
                || hash(&File::open(format!("/proc/{pid}/root/{path}"))?)? != hook.sha256
            {
                return Err(invalid());
            }
            self.report.commit_checks += 1;
        }
        Ok(())
    }
    pub(crate) fn finish(
        &mut self,
        result: &mut Result<Output, CaptureError>,
    ) -> SupervisionReport {
        self.report.capture_complete = result.is_ok();
        if result.as_ref().is_ok_and(|o| o.status.success()) && self.runner.is_none() {
            self.report.refused = true;
            let output = result.as_mut().unwrap();
            *result = Err(CaptureError {
                failure: Failure::Io(invalid()),
                stdout: std::mem::take(&mut output.stdout),
                stderr: std::mem::take(&mut output.stderr),
            });
            self.report.capture_complete = false;
        }
        self.report.clone()
    }
}
#[cfg(test)]
#[path = "package_candidate_exec_image_cache_tests.rs"]
mod image_cache_tests;
#[cfg(test)]
mod tests {
    use super::*;
    fn startup_args(values: &[&str]) -> Vec<Vec<u8>> {
        values.iter().map(|v| v.as_bytes().to_vec()).collect()
    }
    fn startup_env() -> Vec<Vec<u8>> {
        startup_args(&[
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
            "IPKG_INSTROOT=/",
            "LD_LIBRARY_PATH=/candidate-apk-tools",
        ])
    }
    #[test]
    fn proc_arguments_preserve_empty_operands_and_require_nul_termination() {
        assert_eq!(
            split_fields(b"/bin/sh\0-c\0\0-l\0", true).unwrap(),
            startup_args(&["/bin/sh", "-c", "", "-l"])
        );
        assert_eq!(
            split_fields(b"\0sh\0", true).unwrap(),
            startup_args(&["", "sh"])
        );
        assert_eq!(
            split_fields(b"\0ENV=\0", false).unwrap(),
            startup_args(&["ENV="])
        );
        assert!(split_fields(b"/bin/sh", true).is_err());
        assert!(split_fields(b"", true).is_err());
    }
    #[test]
    fn shell_startup_rejects_login_interactive_stdin_and_unknown_option_forms() {
        let env = startup_env();
        for args in [
            vec!["/bin/sh", "/proc/self/fd/3"],
            vec!["ash", "-e", "//etc/rc.common", "/etc/init.d/rpcd", "enable"],
            vec!["sh", "-ec", "printf ok", "-l"],
            vec!["sh", "-c", "", "--login"],
            vec!["sh", "--", "-l"],
            vec!["grep", "-il", "pattern", "file"],
            vec!["busybox", "grep", "-il", "pattern"],
            vec!["busybox", "ash", "-c", "printf ok"],
        ] {
            shell_startup(&startup_args(&args), &env).unwrap();
        }
        for args in [
            vec![""],
            vec!["-sh", "-c", "printf bad"],
            vec!["-/bin/sh", "-c", "printf bad"],
            vec!["/bin/-ash", "script"],
            vec!["sh", "-lc", "printf bad"],
            vec!["ash", "-ilc", "printf bad"],
            vec!["sh", "--login", "-c", "printf bad"],
            vec!["sh", "--rcfile", "/tmp/rc"],
            vec!["sh", "-o", "login", "script"],
            vec!["sh", "-s"],
            vec!["sh", "-"],
            vec!["sh"],
            vec!["sh", "-c"],
            vec!["sh", "-e"],
            vec!["sh", "--"],
            vec!["sh", ""],
            vec!["busybox", "-sh", "-c", "printf bad"],
            vec!["busybox", "-/bin/ash", "-c", "printf bad"],
            vec!["busybox.static", "sh", "--login"],
            vec!["busybox", "--", "ash", "-ic", "printf bad"],
        ] {
            assert!(
                shell_startup(&startup_args(&args), &env).is_err(),
                "{args:?}"
            );
        }
    }
    #[test]
    fn helper_shell_entry_only_accepts_fixed_offline_rc_common_arguments() {
        for args in [
            ["/bin/sh", "/etc/rc.common", "/etc/init.d/rpcd", "enable"],
            [
                "/bin/sh",
                "//etc/rc.common",
                "//etc/init.d/mwan3",
                "disable",
            ],
        ] {
            assert!(helper_shell_entry(&startup_args(&args)).unwrap());
        }
        for args in [
            vec!["grep", "-c", "pattern", "/tmp/data"],
            vec!["busybox", "grep", "-c", "pattern"],
        ] {
            assert!(!helper_shell_entry(&startup_args(&args)).unwrap());
        }
        for args in [
            vec!["/bin/sh", "-c", "printf bad"],
            vec!["/bin/sh", "/tmp/script", "/etc/init.d/rpcd", "enable"],
            vec!["/bin/sh", "/dev/stdin"],
            vec!["/bin/sh", "/dev/fd/3"],
            vec!["/bin/sh", "/proc/self/fd/3"],
            vec!["/bin/sh", "/etc/rc.common", "/etc/init.d/rpcd", "start"],
            vec!["/bin/sh", "/etc/rc.common", "/etc/init.d/rpcd", "restart"],
            vec!["/bin/sh", "/etc/rc.common", "/tmp/rpcd", "enable"],
            vec!["/bin/sh", "/etc/rc.common", "/etc/init.d/", "enable"],
            vec!["/bin/sh", "/etc/rc.common", "/etc/init.d/.hidden", "enable"],
            vec!["/bin/sh", "/etc/rc.common", "/etc/init.d/a/b", "enable"],
            vec!["/bin/sh", "/etc/rc.common", "/etc/init.d/../rpcd", "enable"],
            vec!["/bin/sh", "/etc/rc.common", "/etc/init.d/$(bad)", "enable"],
            vec!["/bin/sh", "///etc/rc.common", "/etc/init.d/rpcd", "enable"],
            vec!["sh", "/etc/rc.common", "/etc/init.d/rpcd", "enable"],
            vec!["/bin/ash", "/etc/rc.common", "/etc/init.d/rpcd", "enable"],
            vec![
                "/bin/sh",
                "-e",
                "/etc/rc.common",
                "/etc/init.d/rpcd",
                "enable",
            ],
            vec![
                "/bin/sh",
                "/etc/rc.common",
                "/etc/init.d/rpcd",
                "enable",
                "extra",
            ],
            vec![
                "busybox",
                "sh",
                "/etc/rc.common",
                "/etc/init.d/rpcd",
                "enable",
            ],
        ] {
            assert!(
                helper_shell_entry(&startup_args(&args)).is_err(),
                "{args:?}"
            );
        }
        let mut args = startup_args(&["/bin/sh", "/etc/rc.common", "/etc/init.d/a", "enable"]);
        args[2].extend_from_slice(&[b'a'; 64]);
        assert!(helper_shell_entry(&args).is_err());
    }
    #[test]
    fn actual_exec_refuses_unapproved_helper_shell_entry_before_body() {
        use crate::package_command::capture_guarded;
        use std::{io::Write, process::Command, time::Duration};
        let script =
            std::env::temp_dir().join(format!("elysium-helper-shell-entry-{}", std::process::id()));
        let mut fixture = File::options()
            .write(true)
            .create_new(true)
            .open(&script)
            .unwrap();
        fixture
            .write_all(b"printf helper-shell-unapproved-body\n")
            .unwrap();
        drop(fixture);
        for args in [
            vec![
                "-c".to_owned(),
                "printf helper-shell-unapproved-body".to_owned(),
            ],
            vec![script.to_str().unwrap().to_owned()],
        ] {
            let mut command = Command::new("/bin/sh");
            command
                .args(&args)
                .env_clear()
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                .env("IPKG_INSTROOT", "/");
            let error = capture_guarded(command, 1024, Duration::from_secs(3), false, |event| {
                let args = fields(event.pid(), "cmdline")?;
                shell_startup(&args, &fields(event.pid(), "environ")?)?;
                helper_shell_entry(&args).map(|_| ())
            })
            .unwrap_err();
            assert!(matches!(error.failure, Failure::Io(_)));
            assert!(error.stdout.is_empty() && error.stderr.is_empty());
        }
        // Confirm a real exec stop presents the accepted argument boundary,
        // then refuse deliberately before opening any host/outer-guest rc.common.
        let mut command = Command::new("/bin/sh");
        command.args(["/etc/rc.common", "/etc/init.d/rpcd", "enable"]);
        let mut accepted = false;
        let error = capture_guarded(command, 1024, Duration::from_secs(3), false, |event| {
            accepted = helper_shell_entry(&fields(event.pid(), "cmdline")?)?;
            Err(io::Error::other(
                "accepted helper argument fixture stopped before script",
            ))
        })
        .unwrap_err();
        assert!(accepted && matches!(error.failure, Failure::Io(_)));
        assert!(error.stdout.is_empty() && error.stderr.is_empty());
        fs::remove_file(script).unwrap();
    }
    #[test]
    fn shell_startup_requires_fixed_root_path_and_no_startup_or_trace_environment() {
        let args = startup_args(&["sh", "-c", "printf ok"]);
        shell_startup(&args, &startup_env()).unwrap();
        for extra in [
            "ENV=/tmp/rc",
            "ENV=",
            "BASH_ENV=/tmp/rc",
            "PS4=$(printf bad)",
            "PATH=/tmp",
            "IPKG_INSTROOT=/tmp",
        ] {
            let mut env = startup_env();
            env.push(extra.as_bytes().to_vec());
            assert!(shell_startup(&args, &env).is_err(), "{extra}");
        }
        assert!(
            shell_startup(
                &args,
                &startup_args(&["PATH=/usr/sbin:/usr/bin:/sbin:/bin"])
            )
            .is_err()
        );
        assert!(shell_startup(&args, &startup_args(&["IPKG_INSTROOT=/"])).is_err());
    }
    #[test]
    fn actual_exec_refuses_startup_environment_before_shell_output() {
        use crate::package_command::capture_guarded;
        use std::{process::Command, time::Duration};
        for forbidden in [None, Some("ENV"), Some("BASH_ENV"), Some("PS4")] {
            let mut command = Command::new("/bin/sh");
            command
                .args(["-c", "printf shell-startup-ok"])
                .env_clear()
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                .env("IPKG_INSTROOT", "/");
            if let Some(key) = forbidden {
                command.env(key, "/nonexistent-elysium-startup-probe");
            }
            let result = capture_guarded(command, 1024, Duration::from_secs(3), false, |event| {
                shell_startup(
                    &fields(event.pid(), "cmdline")?,
                    &fields(event.pid(), "environ")?,
                )
            });
            if forbidden.is_some() {
                let error = result.unwrap_err();
                assert!(matches!(error.failure, Failure::Io(_)));
                assert!(error.stdout.is_empty() && error.stderr.is_empty());
            } else {
                let output = result.unwrap();
                assert!(output.status.success());
                assert_eq!(output.stdout, b"shell-startup-ok");
            }
        }
    }
    #[test]
    fn busybox_loader_environment_requires_one_fixed_selector_and_no_other_ld_keys() {
        let good = b"LD_LIBRARY_PATH=/candidate-apk-tools".to_vec();
        loader_environment(&[b"PATH=/bin".to_vec(), good.clone()]).unwrap();
        for env in [
            vec![],
            vec![good.clone(), good.clone()],
            vec![b"LD_LIBRARY_PATH=/tmp".to_vec()],
            vec![good.clone(), b"LD_PRELOAD=/tmp/foreign.so".to_vec()],
            vec![good.clone(), b"LD_DEBUG=1".to_vec()],
            vec![b"LD_LIBRARY_PATH=/candidate-apk-tools:/tmp".to_vec()],
        ] {
            assert!(loader_environment(&env).is_err());
        }
    }
    #[test]
    fn busybox_loader_auxv_requires_unique_zero_secure_flag_and_terminator() {
        let aux = |pairs: &[(u64, u64)]| {
            pairs
                .iter()
                .flat_map(|(a, b)| a.to_ne_bytes().into_iter().chain(b.to_ne_bytes()))
                .collect::<Vec<_>>()
        };
        nonsecure_auxv(&aux(&[(23, 0), (0, 0)])).unwrap();
        for value in [
            aux(&[]),
            aux(&[(0, 0)]),
            aux(&[(23, 1), (0, 0)]),
            aux(&[(23, 0)]),
            aux(&[(23, 0), (23, 0), (0, 0)]),
            vec![0; 17],
        ] {
            assert!(nonsecure_auxv(&value).is_err());
        }
    }
    #[test]
    fn busybox_initial_maps_require_original_image_and_interpreter_identities() {
        let image = (8, 1, 10);
        let loader = (8, 1, 20);
        let good = b"1000-2000 r-xp 0 08:01 10 /forged-name\n2000-3000 r-xp 0 08:01 20 /another-name\n3000-4000 r-xp 0 00:00 0 [vdso]\n";
        initial_maps(good, image, loader).unwrap();
        for text in [
            b"".as_slice(),
            b"malformed\n".as_slice(),
            b"1000-2000 r-xp 0 08:01 10\n".as_slice(),
            b"1000-2000 r-xp 0 08:01 99\n".as_slice(),
            b"1000-2000 r-xp 0 08:01 10\n2000-3000 r--p 0 08:01 20\n".as_slice(),
        ] {
            assert!(initial_maps(text, image, loader).is_err());
        }
        let mut foreign = good.to_vec();
        foreign.extend_from_slice(b"4000-5000 r-xp 0 08:01 99 /lib/libc.so\n");
        assert!(initial_maps(&foreign, image, loader).is_err());
        assert!(initial_maps(good, image, image).is_err());
    }
    #[test]
    fn actual_exec_refuses_changed_loader_environment_before_userspace_output() {
        use crate::package_command::capture_guarded;
        use std::{process::Command, time::Duration};
        for bad in [false, true] {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", "printf executed"]).env_clear().env(
                "LD_LIBRARY_PATH",
                crate::package_candidate_native::DESTINATION,
            );
            if bad {
                command.env("LD_PRELOAD", "/nonexistent-elysium-loader-probe.so");
            }
            let result = capture_guarded(command, 1024, Duration::from_secs(3), false, |event| {
                loader_environment(&fields(event.pid(), "environ")?)
            });
            if bad {
                let error = result.unwrap_err();
                assert!(matches!(error.failure, Failure::Io(_)));
                assert!(error.stdout.is_empty() && error.stderr.is_empty());
            } else {
                let output = result.unwrap();
                assert!(output.status.success());
                assert_eq!(output.stdout, b"executed");
            }
        }
    }
    #[test]
    fn helper_image_requires_original_bytes_and_rejects_anonymous_or_fd_scripts() {
        let expected = "a".repeat(64);
        helper_image(&expected, &expected, None, 1).unwrap();
        assert!(helper_image(&"b".repeat(64), &expected, None, 1).is_err());
        assert!(helper_image(&expected, &expected, Some(3), 1).is_err());
        assert!(helper_image(&expected, &expected, None, 0).is_err());
    }
    #[test]
    fn actual_helper_exec_rejects_modified_shell_before_script_side_effect() {
        use crate::package_command::capture_guarded;
        use std::{io::Write, os::unix::fs::PermissionsExt, process::Command, time::Duration};
        struct Directory(PathBuf);
        impl Drop for Directory {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let directory = Directory(std::env::temp_dir().join(format!(
            "elysium-helper-image-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )));
        fs::create_dir(&directory.0).unwrap();
        fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o700)).unwrap();
        let original = File::open("/bin/sh").unwrap();
        let expected = hash(&original).unwrap();
        let modified = directory.0.join("sh");
        fs::copy("/bin/sh", &modified).unwrap();
        File::options()
            .append(true)
            .open(&modified)
            .unwrap()
            .write_all(b"altered")
            .unwrap();
        fs::set_permissions(&modified, fs::Permissions::from_mode(0o700)).unwrap();
        assert_ne!(hash(&File::open(&modified).unwrap()).unwrap(), expected);
        for (shell, admitted) in [(Path::new("/bin/sh"), true), (modified.as_path(), false)] {
            let marker = directory
                .0
                .join(if admitted { "accepted" } else { "refused" });
            let mut command = Command::new("/bin/sh");
            command
                .args([
                    "-c",
                    "\"$1\" -c 'printf admitted > \"$1\"' helper \"$2\" & wait",
                    "root",
                ])
                .arg(shell)
                .arg(&marker);
            let mut checks = 0;
            let result = capture_guarded(command, 1024, Duration::from_secs(3), false, |event| {
                if event.parent().is_some() {
                    checks += 1;
                    assert!(!marker.exists());
                    helper_image(
                        &hash(event.executable())?,
                        &expected,
                        descriptor(&fields(event.pid(), "cmdline")?)?,
                        event.executable().metadata()?.nlink(),
                    )?;
                }
                Ok(())
            });
            assert_eq!(checks, 1);
            if admitted {
                assert!(result.unwrap().status.success());
                assert_eq!(fs::read(&marker).unwrap(), b"admitted");
            } else {
                assert!(matches!(result.unwrap_err().failure, Failure::Io(_)));
                assert!(!marker.exists());
            }
        }
    }
    #[test]
    fn helper_payload_requires_actual_process_root_and_exact_unified_cgroup() {
        let pid = std::process::id();
        let group = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
        let payload = group.trim().strip_prefix("0::").unwrap();
        let root = fs::metadata(format!("/proc/{pid}/root")).unwrap();
        let root_id = (root.dev(), root.ino());
        verify_payload(pid, root_id, payload).unwrap();
        assert!(verify_payload(pid, (root_id.0, root_id.1.wrapping_add(1)), payload).is_err());
        assert!(verify_payload(pid, root_id, &format!("{payload}/other")).is_err());
        assert!(verify_payload(u32::MAX, root_id, payload).is_err());
    }
    #[test]
    fn descriptor_rejects_ambiguous_out_of_range_and_noncanonical_script_paths() {
        let args = |s: &[&str]| s.iter().map(|v| v.as_bytes().to_vec()).collect::<Vec<_>>();
        assert_eq!(
            descriptor(&args(&["/bin/sh", "/proc/self/fd/3"])).unwrap(),
            Some(3)
        );
        assert_eq!(
            descriptor(&args(&["/bin/sh", "-e", "/proc/self/fd/1023"])).unwrap(),
            Some(1023)
        );
        assert_eq!(descriptor(&args(&["/bin/sh", "/etc/hook"])).unwrap(), None);
        for input in [
            vec!["/bin/sh", "/proc/self/fd/03"],
            vec!["/bin/sh", "/proc/self/fd/2"],
            vec!["/bin/sh", "/proc/self/fd/1024"],
            vec!["/bin/sh", "/proc/self/fd/+3"],
            vec!["/bin/sh", "/proc/self/fd/3/extra"],
            vec!["/bin/sh", "/proc/self/fd/3", "/proc/self/fd/4"],
            vec!["/bin/sh", "-c", "text", "/proc/self/fd/3"],
        ] {
            assert!(descriptor(&args(&input)).is_err(), "{input:?}")
        }
    }
    #[test]
    fn pinned_process_identity_and_held_image_reads_do_not_trust_numeric_claims() {
        let pin = Pin::new(std::process::id()).unwrap();
        pin.verify().unwrap();
        let false_parent = Pin {
            pid: 1,
            dir: pin.dir.try_clone().unwrap(),
        };
        assert!(false_parent.verify().is_err());
        let file = File::open("/bin/sh").unwrap();
        use std::io::Seek;
        let before = (&file).stream_position().unwrap();
        let expected = hash(&file).unwrap();
        assert_eq!(expected.len(), 64);
        assert_eq!((&file).stream_position().unwrap(), before);
        assert!(hash(&File::open("/proc").unwrap()).is_err());
    }
}
