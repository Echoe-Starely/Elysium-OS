//! Bounded immutable byte snapshots for a trusted candidate worker.
//! Expected hashes must come from authenticated preparation, never the candidate.
//! This is not signature verification, execution authority or persistent storage.
use crate::{package_transaction::Plan, package_workspace_image::raw_file};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
#[cfg(test)]
use std::os::unix::fs::FileExt;
use std::{
    collections::BTreeSet,
    ffi::CString,
    fs::File,
    io::{self, Write},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
};

#[path = "package_candidate_input_budget.rs"]
mod budget;
#[path = "package_candidate_input_stream.rs"]
mod stream;
use budget::{MAX_BYTES, MAX_FILES};
pub(crate) const DATA_CAPACITY: u64 = budget::CAPACITY;
const SEALS: i32 = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;

pub struct Spec {
    pub destination: String,
    pub bytes: u64,
    pub sha256: String,
}
struct Entry {
    spec: Spec,
    sealed: File,
    original: File,
}
pub struct Inputs {
    plan: String,
    root: PathBuf,
    owner: u32,
    entries: Vec<Entry>,
}
/// Prepared before fork; contains no allocation or pathname construction in child.
pub(crate) struct ChildMount {
    source: CString,
    fd: i32,
    bytes: u64,
}
impl ChildMount {
    pub(crate) fn count_runtime_file(
        &self,
        count: &mut crate::package_candidate_runtime::Inodes,
    ) -> io::Result<()> {
        count.file(self.bytes)
    }
    pub(crate) fn new(source: CString, fd: i32, bytes: u64) -> Self {
        Self { source, fd, bytes }
    }
    pub(crate) fn copy(&self) -> io::Result<()> {
        let fd = unsafe {
            libc::open(
                self.source.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o400,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = [0u8; 8192];
        let mut offset = 0;
        let result = (|| {
            while offset < self.bytes {
                let count = (self.bytes - offset).min(buffer.len() as u64) as usize;
                let read = unsafe {
                    libc::pread(self.fd, buffer.as_mut_ptr().cast(), count, offset as i64)
                };
                if read < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(error);
                }
                if read == 0 {
                    return Err(io::Error::from_raw_os_error(libc::EIO));
                }
                let mut written = 0;
                while written < read as usize {
                    let count = unsafe {
                        libc::write(
                            fd,
                            buffer.as_ptr().add(written).cast(),
                            read as usize - written,
                        )
                    };
                    if count <= 0 {
                        let error = if count == 0 {
                            io::Error::from_raw_os_error(libc::EIO)
                        } else {
                            io::Error::last_os_error()
                        };
                        if error.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(error);
                    }
                    written += count as usize;
                }
                offset += read as u64;
            }
            Ok(())
        })();
        let close = unsafe { libc::close(fd) };
        result?;
        if close != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
pub(crate) struct ChildInputs {
    root: CString,
    directories: Vec<CString>,
    entries: Vec<ChildMount>,
    budget: budget::Report,
}
impl ChildInputs {
    pub(crate) fn install(&self) -> io::Result<()> {
        self.budget
            .validate(self.entries.iter().map(|e| e.bytes), self.directories.len())?;
        let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
        if unsafe {
            libc::mount(
                c"elysium-candidate-inputs".as_ptr(),
                self.root.as_ptr(),
                c"tmpfs".as_ptr(),
                flags,
                c"size=34603008,nr_inodes=512,mode=0700".as_ptr().cast(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        for directory in &self.directories {
            if unsafe { libc::mkdir(directory.as_ptr(), 0o700) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        for entry in &self.entries {
            entry.copy()?;
        }
        if unsafe {
            libc::mount(
                std::ptr::null(),
                self.root.as_ptr(),
                std::ptr::null(),
                libc::MS_REMOUNT | libc::MS_RDONLY | flags,
                std::ptr::null(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
fn invalid(message: &str) -> io::Error {
    io::Error::other(message)
}
fn destination(value: &str) -> bool {
    value.len() <= 256
        && value.starts_with('/')
        && value[1..].split('/').all(|p| {
            !p.is_empty()
                && p != "."
                && p != ".."
                && !p.starts_with(".elysium-input-")
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-~".contains(&b))
        })
        && (value.starts_with("/packages/") || value.starts_with("/upgrade-fixture/"))
}
pub(crate) fn open(root: &Path, name: &str) -> io::Result<File> {
    let mut current = File::open("/")?;
    let full = root.join(name.trim_start_matches('/'));
    let components = full.components().skip(1).collect::<Vec<_>>();
    for (index, component) in components.iter().enumerate() {
        let std::path::Component::Normal(part) = component else {
            return Err(invalid("ambiguous input path"));
        };
        use std::os::unix::ffi::OsStrExt;
        let part = CString::new(part.as_bytes()).map_err(io::Error::other)?;
        let flags = if index + 1 == components.len() {
            0
        } else {
            libc::O_DIRECTORY
        };
        current = raw_file(unsafe {
            libc::openat(
                current.as_raw_fd(),
                part.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK | flags,
            )
        })?;
    }
    Ok(current)
}
#[cfg(test)]
fn read(file: &File, bytes: u64) -> io::Result<Vec<u8>> {
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() != bytes || bytes > MAX_BYTES {
        return Err(invalid("input size or type differs"));
    }
    let mut data = vec![0; bytes as usize];
    file.read_exact_at(&mut data, 0)?;
    Ok(data)
}
/// Private observed-byte snapshot, never an authentication or execution grant.
/// Callers retain their original source and expected-digest checks.
pub(crate) fn seal_source(source: &File, bytes: u64) -> io::Result<(File, String)> {
    stream::snapshot_source(source, bytes)
}

/// Observe a bounded source digest without allocating the complete image.
/// The caller retains its trusted expectation and source identity checks.
pub(crate) fn source_digest(source: &File, bytes: u64) -> io::Result<String> {
    stream::digest(source, bytes)
}

/// Private source snapshot checked against the caller's original trusted digest.
/// Reuses the authenticated transfer; it grants no execution authority.
pub(crate) fn seal_expected_source(source: &File, bytes: u64, expected: &str) -> io::Result<File> {
    stream::capture(source, bytes, expected)
}

pub(crate) fn seal(bytes: &[u8]) -> io::Result<File> {
    let mut file = stream::create()?;
    file.write_all(bytes)?;
    stream::finish(file)
}
impl Inputs {
    pub(crate) fn verify_frozen_artifacts(&self, plan: &Plan) -> io::Result<()> {
        self.validate(&self.root, &plan.digest())?;
        let artifacts = if plan.changes.iter().all(|c| c.to_version.is_none()) {
            Vec::new()
        } else {
            crate::package_artifacts::artifacts_for(plan).map_err(invalid)?
        };
        for artifact in artifacts {
            let path = format!("/packages/{}", artifact.filename);
            let entry = self
                .entries
                .iter()
                .find(|e| e.spec.destination == path)
                .ok_or_else(|| invalid("frozen script artifact missing from sealed inputs"))?;
            if entry.spec.bytes != artifact.bytes
                || entry.spec.sha256 != artifact.sha256
                || stream::digest(&entry.sealed, artifact.bytes)? != artifact.sha256
            {
                return Err(invalid("frozen script artifact differs from sealed inputs"));
            }
        }
        Ok(())
    }
    /// The caller supplies authenticated expectations, not hashes observed from
    /// mutable payload files. The plan itself is always included and compared.
    pub fn capture(root: &Path, plan: &Plan, mut specs: Vec<Spec>) -> io::Result<Self> {
        plan.validate().map_err(invalid)?;
        if !root.is_absolute() || root == Path::new("/") || specs.len() >= MAX_FILES {
            return Err(invalid("invalid input root or count"));
        }
        let mut paths = BTreeSet::new();
        for spec in &specs {
            if !destination(&spec.destination)
                || !paths.insert(spec.destination.clone())
                || !crate::package_transaction::fingerprint(&spec.sha256)
            {
                return Err(invalid("invalid or duplicate input expectation"));
            }
        }
        for path in &paths {
            if paths
                .iter()
                .any(|other| other != path && other.starts_with(&format!("{path}/")))
            {
                return Err(invalid("overlapping input destinations"));
            }
        }
        let plan_bytes = serde_json::to_vec(plan).map_err(io::Error::other)?;
        specs.push(Spec {
            destination: "/plan.json".into(),
            bytes: plan_bytes.len() as u64,
            sha256: format!("{:x}", Sha256::digest(&plan_bytes)),
        });
        let total = specs.iter().try_fold(0u64, |sum, s| {
            sum.checked_add(s.bytes)
                .filter(|n| *n <= MAX_BYTES)
                .ok_or_else(|| invalid("candidate input memory limit exceeded"))
        })?;
        if total == 0 {
            return Err(invalid("empty candidate inputs"));
        }
        // Refuse unsupported copy graphs before reading or sealing any payload.
        budget::Layout::prepare(specs.iter().map(|s| (s.destination.as_str(), s.bytes)))?;
        let memory = crate::package_workload::memory::preparation::Capture::inputs()?;
        let mut entries = Vec::new();
        for spec in specs {
            let original = open(root, &spec.destination)?;
            let layout = crate::package_workspace_mount::output_memory::Layout::source(&original)?;
            layout.verify_file(&original)?;
            memory.before_input_source(spec.bytes, layout.copies())?;
            let sealed = stream::capture(&original, spec.bytes, &spec.sha256)?;
            layout.verify_file(&original)?;
            memory.after_read()?;
            entries.push(Entry {
                spec,
                original,
                sealed,
            });
        }
        let value = Self {
            plan: plan.digest(),
            root: root.to_path_buf(),
            owner: std::process::id(),
            entries,
        };
        value.validate(root, &plan.digest())?;
        Ok(value)
    }
    pub(crate) fn validate(&self, root: &Path, plan: &str) -> io::Result<()> {
        if root != self.root || plan != self.plan || self.owner != std::process::id() {
            return Err(invalid("input owner, root or plan changed"));
        }
        for entry in &self.entries {
            let current = open(root, &entry.spec.destination)?.metadata()?;
            let original = entry.original.metadata()?;
            if !current.is_file()
                || (current.dev(), current.ino()) != (original.dev(), original.ino())
                || unsafe { libc::fcntl(entry.sealed.as_raw_fd(), libc::F_GET_SEALS) } != SEALS
                || entry.sealed.metadata()?.len() != entry.spec.bytes
            {
                return Err(invalid("candidate input identity or seals changed"));
            }
        }
        Ok(())
    }
    fn layout(&self) -> io::Result<budget::Layout> {
        budget::Layout::prepare(
            self.entries
                .iter()
                .map(|e| (e.spec.destination.as_str(), e.spec.bytes)),
        )
    }
    pub(crate) fn apply(&self, profile: &mut Value) -> io::Result<()> {
        let layout = self.layout()?;
        profile["annotations"] = json!({"org.elysium.candidate-inputs":json!({
            "planSha256":self.plan,"scope":"immutableCandidateInputBytesOnly",
            "files":self.entries.iter().map(|entry|json!({"destination":entry.spec.destination,"bytes":entry.spec.bytes,"sha256":entry.spec.sha256})).collect::<Vec<_>>()
        }).to_string()});
        profile["annotations"]["org.elysium.candidate-input-budget"] =
            serde_json::to_value(&layout.report)
                .map_err(io::Error::other)?
                .to_string()
                .into();
        Ok(())
    }
    pub(crate) fn bind_policy(&self, profile: &mut Value, volume: &Path) -> io::Result<()> {
        self.layout()?;
        let roots = self
            .entries
            .iter()
            .map(|entry| entry.spec.destination[1..].split('/').next().unwrap())
            .collect::<BTreeSet<_>>();
        for root in roots {
            let source = volume
                .join(root)
                .to_str()
                .ok_or_else(|| invalid("invalid input volume path"))?
                .to_owned();
            profile["mounts"].as_array_mut().unwrap().push(json!({"destination":format!("/{root}"),"source":source,"type":"bind","options":["bind","ro","nosuid","nodev","noexec"]}));
        }
        Ok(())
    }
    pub(crate) fn child_mounts(&self, volume: &Path) -> io::Result<ChildInputs> {
        self.validate(&self.root, &self.plan)?;
        use std::os::unix::ffi::OsStrExt;
        let input_root = volume;
        let layout = self.layout()?;
        let entries = self
            .entries
            .iter()
            .map(|entry| {
                let source = input_root.join(entry.spec.destination.trim_start_matches('/'));
                Ok(ChildMount {
                    source: CString::new(source.as_os_str().as_bytes())
                        .map_err(io::Error::other)?,
                    fd: entry.sealed.as_raw_fd(),
                    bytes: entry.spec.bytes,
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        Ok(ChildInputs {
            root: CString::new(input_root.as_os_str().as_bytes()).map_err(io::Error::other)?,
            directories: layout
                .directories
                .into_iter()
                .map(|p| {
                    CString::new(input_root.join(p).as_os_str().as_bytes())
                        .map_err(io::Error::other)
                })
                .collect::<io::Result<_>>()?,
            entries,
            budget: layout.report,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn child_copy_uses_exact_sealed_bytes_and_refuses_short_read_or_existing_target() {
        let root = std::env::temp_dir().join(format!("elysium-input-copy-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let bytes = (0..26000).map(|n| (n % 251) as u8).collect::<Vec<_>>();
        let sealed = seal(&bytes).unwrap();
        let path = root.join("copied");
        use std::os::unix::ffi::OsStrExt;
        let child = ChildMount {
            source: CString::new(path.as_os_str().as_bytes()).unwrap(),
            fd: sealed.as_raw_fd(),
            bytes: bytes.len() as u64,
        };
        child.copy().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o400);
        assert!(child.copy().is_err());
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        let short = ChildMount {
            source: CString::new(root.join("short").as_os_str().as_bytes()).unwrap(),
            fd: sealed.as_raw_fd(),
            bytes: bytes.len() as u64 + 1,
        };
        assert_eq!(short.copy().unwrap_err().raw_os_error(), Some(libc::EIO));
        assert_eq!(std::fs::read(root.join("short")).unwrap(), bytes);
        drop(sealed);
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn snapshots_bind_plan_and_destinations_while_source_edits_cannot_change_sealed_bytes() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("elysium-input-tests-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(root.join("packages")).unwrap();
        let plan: Plan = serde_json::from_value(json!({"action":"install","package":"mwan3","beforeFingerprint":"a".repeat(64),"changes":[{"action":"install","package":"mwan3","fromVersion":null,"toVersion":"2.12.0-r3"}]})).unwrap();
        std::fs::write(root.join("plan.json"), serde_json::to_vec(&plan).unwrap()).unwrap();
        let source = root.join("packages/package.apk");
        std::fs::write(&source, b"signed-data").unwrap();
        let specs = || {
            vec![Spec {
                destination: "/packages/package.apk".into(),
                bytes: 11,
                sha256: format!("{:x}", Sha256::digest(b"signed-data")),
            }]
        };
        let inputs = Inputs::capture(&root, &plan, specs()).unwrap();
        assert!(inputs.validate(&root, &"b".repeat(64)).is_err());
        assert!(
            inputs
                .validate(&root.join("other"), &plan.digest())
                .is_err()
        );
        let mut policy = json!({"mounts":[],"linux":{"readonlyPaths":[]}});
        inputs.apply(&mut policy).unwrap();
        let volume = root.join("private-input-volume");
        inputs.bind_policy(&mut policy, &volume).unwrap();
        assert_eq!(policy["mounts"].as_array().unwrap().len(), 2);
        assert_eq!(
            policy["mounts"][0]["source"],
            volume.join("packages").to_str().unwrap()
        );
        assert_eq!(policy["mounts"][1]["destination"], "/plan.json");
        assert!(
            policy["linux"]["readonlyPaths"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        for mount in policy["mounts"].as_array().unwrap() {
            assert!(
                !policy["linux"]["readonlyPaths"]
                    .as_array()
                    .unwrap()
                    .contains(&mount["destination"])
            );
        }
        let manifest: Value = serde_json::from_str(
            policy["annotations"]["org.elysium.candidate-inputs"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(manifest["planSha256"], plan.digest());
        assert_eq!(manifest["files"][0]["sha256"], specs()[0].sha256);
        let budget: Value = serde_json::from_str(
            policy["annotations"]["org.elysium.candidate-input-budget"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(budget["regularFiles"], 2);
        assert_eq!(budget["directories"], 1);
        assert_eq!(budget["requiredInodes"], 4);
        assert_eq!(budget["capacity"], 33 * 1024 * 1024);
        let mut child = inputs.child_mounts(&volume).unwrap();
        child.entries[0].bytes += 1;
        assert_eq!(
            child.install().unwrap_err().to_string(),
            "candidate input data or object budget exceeded"
        );
        assert!(!volume.exists());
        // No such source files exist: directory refusal precedes source reads/seals.
        let deep = (0..64)
            .map(|n| Spec {
                destination: format!("/packages/d{n}/sub/file"),
                bytes: 1,
                sha256: "a".repeat(64),
            })
            .collect();
        assert_eq!(
            Inputs::capture(&root, &plan, deep)
                .err()
                .unwrap()
                .to_string(),
            "candidate input data or object budget exceeded"
        );
        std::fs::write(&source, b"tamper-data").unwrap();
        assert!(Inputs::capture(&root, &plan, specs()).is_err());
        // The input mount reads sealed bytes, never the mutable source alias.
        assert_eq!(read(&inputs.entries[0].sealed, 11).unwrap(), b"signed-data");
        std::fs::rename(&source, root.join("original.apk")).unwrap();
        std::fs::write(&source, b"signed-data").unwrap();
        assert!(inputs.validate(&root, &plan.digest()).is_err());
        std::fs::remove_file(&source).unwrap();
        symlink("../original.apk", &source).unwrap();
        assert!(Inputs::capture(&root, &plan, specs()).is_err());
        std::fs::remove_file(&source).unwrap();
        std::fs::rename(root.join("original.apk"), &source).unwrap();
        std::fs::write(&source, b"signed-data").unwrap();
        let mut duplicate = specs();
        duplicate.extend(specs());
        assert!(Inputs::capture(&root, &plan, duplicate).is_err());
        let mut oversized = specs();
        oversized[0].bytes = MAX_BYTES + 1;
        assert!(Inputs::capture(&root, &plan, oversized).is_err());
        let too_many = (0..MAX_FILES).map(|_| specs().remove(0)).collect();
        assert!(Inputs::capture(&root, &plan, too_many).is_err());
        std::fs::write(root.join("plan.json"), b"{}").unwrap();
        assert!(Inputs::capture(&root, &plan, specs()).is_err());
        drop(inputs);
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn sealed_bytes_reject_write_truncate_and_writable_mapping() {
        let bytes = b"authenticated APK input";
        let file = seal(bytes).unwrap();
        assert!(file.write_at(b"modified", 0).is_err());
        assert!(file.set_len(0).is_err());
        assert!(file.set_len(4096).is_err());
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                bytes.len(),
                libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        assert_eq!(mapped, libc::MAP_FAILED);
        let alias = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .unwrap();
        assert!(alias.write_at(b"alias", 0).is_err());
        assert_eq!(read(&file, bytes.len() as u64).unwrap(), bytes);
    }
    #[test]
    fn only_dedicated_input_paths_are_accepted() {
        for path in [
            "/",
            "/etc/apk/world",
            "/packages",
            "/packages/../etc",
            "/packages//a",
            "/packages/a/",
            "/packages/a\n",
            "packages/a",
        ] {
            assert!(!destination(path), "{path}");
        }
        assert!(destination("/packages/keys/openwrt.pem"));
        assert!(destination("/upgrade-fixture/r2.apk"));
    }
}
