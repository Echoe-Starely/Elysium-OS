//! Service-selected resources bound to the original sealed admission. No authority.
use crate::{
    package_candidate_inputs::seal,
    package_candidate_runtime::Runtime,
    package_candidate_worker::Paths,
    package_transaction::{Plan, Record},
    package_workload_handoff::Context,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{FileExt, MetadataExt},
            process::CommandExt,
        },
    },
    path::{Component, Path, PathBuf},
    process::Command,
};
const SEALS: i32 = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
fn invalid() -> io::Error {
    io::Error::other("candidate service resources differ")
}
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    device: u64,
    inode: u64,
}
fn identity(file: &File) -> io::Result<Identity> {
    let m = file.metadata()?;
    Ok(Identity {
        device: m.dev(),
        inode: m.ino(),
    })
}
pub(crate) fn open_directory(path: &Path) -> io::Result<File> {
    let mut file = File::open("/")?;
    for part in path.components() {
        match part {
            Component::RootDir => (),
            Component::Normal(name) => {
                use std::os::unix::ffi::OsStrExt;
                let name = CString::new(name.as_bytes()).map_err(io::Error::other)?;
                let fd = unsafe {
                    libc::openat(
                        file.as_raw_fd(),
                        name.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                file = unsafe { File::from_raw_fd(fd) };
            }
            _ => return Err(invalid()),
        }
    }
    let meta = file.metadata()?;
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
        return Err(invalid());
    }
    Ok(file)
}
fn directory(path: &Path) -> io::Result<Identity> {
    identity(&open_directory(path)?)
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Manifest {
    schema_version: u32,
    plan_sha256: String,
    record_sha256: String,
    paths: [PathBuf; 6],
    directories: [Identity; 6],
    runtime_sha256: String,
    runtime_bytes: u64,
    runtime_identity: Identity,
}
fn paths(p: &[PathBuf; 6]) -> Paths<'_> {
    Paths {
        recovery_catalog: &p[0],
        recovery_images: &p[1],
        recovery_root: &p[2],
        candidate_catalog: &p[3],
        candidate_images: &p[4],
        candidate_root: &p[5],
    }
}
impl Manifest {
    fn validate(&self, plan: &str, record: &str) -> io::Result<()> {
        if self.schema_version != 1
            || self.plan_sha256 != plan
            || self.record_sha256 != record
            || !crate::package_transaction::fingerprint(plan)
            || !crate::package_transaction::fingerprint(record)
            || !crate::package_transaction::fingerprint(&self.runtime_sha256)
        {
            return Err(invalid());
        }
        paths(&self.paths).validate()
    }
    fn directories(&self) -> io::Result<()> {
        for (i, p) in self.paths.iter().enumerate() {
            if directory(p)? != self.directories[i]
                || self.directories[..i].contains(&self.directories[i])
            {
                return Err(invalid());
            }
        }
        Ok(())
    }
}
/// Prepared by the trusted service before admission; moving it consumes selection.
pub struct Prepared {
    directories: [File; 6],
    manifest: Manifest,
    runtime: Runtime,
}
/// Received original immutable selection and ELF; cannot be cloned or retargeted.
pub struct Request {
    directories: [File; 6],
    manifest: Manifest,
    file: File,
    runtime: Runtime,
    digest: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub record_sha256: String,
    pub resources_sha256: String,
    pub runtime_sha256: String,
    pub runtime_bytes: u64,
    pub directory_count: usize,
    pub can_execute: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LaunchReport {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub runtime_sha256: String,
    pub runtime_bytes: u64,
    pub runtime_device: u64,
    pub runtime_inode: u64,
    pub can_execute: bool,
}
impl Prepared {
    pub(crate) fn launch(&self, plan: &Plan) -> io::Result<(Command, LaunchReport)> {
        if self.manifest.plan_sha256 != plan.digest() || !self.manifest.record_sha256.is_empty() {
            return Err(invalid());
        }
        crate::package_candidate_entry::validate_plan(plan)?;
        self.manifest.directories()?;
        self.runtime.validate(&plan.digest())?;
        let id = identity(self.runtime.file())?;
        Ok((
            self.runtime.supervisor_command(&plan.digest())?,
            LaunchReport {
                scope: "sealedProductSupervisorLaunchOnly",
                plan_sha256: plan.digest(),
                runtime_sha256: self.manifest.runtime_sha256.clone(),
                runtime_bytes: self.manifest.runtime_bytes,
                runtime_device: id.device,
                runtime_inode: id.inode,
                can_execute: false,
            },
        ))
    }
    pub(crate) fn recovery_root(&self) -> &Path {
        &self.manifest.paths[2]
    }
    /// Caller-selected service resources, never paths/digests from packages or HTTP.
    pub fn capture(
        plan: &Plan,
        selected: Paths<'_>,
        source: &File,
        expected: &str,
    ) -> io::Result<Self> {
        Self::capture_selected(plan, selected, || {
            Runtime::capture(source, expected, &plan.digest())
        })
    }
    pub(crate) fn capture_runtime(
        plan: &Plan,
        selected: Paths<'_>,
        runtime: Runtime,
    ) -> io::Result<Self> {
        Self::capture_selected(plan, selected, || Ok(runtime))
    }
    fn capture_selected(
        plan: &Plan,
        selected: Paths<'_>,
        capture: impl FnOnce() -> io::Result<Runtime>,
    ) -> io::Result<Self> {
        plan.validate().map_err(io::Error::other)?;
        selected.validate()?;
        let p = [
            selected.recovery_catalog,
            selected.recovery_images,
            selected.recovery_root,
            selected.candidate_catalog,
            selected.candidate_images,
            selected.candidate_root,
        ]
        .map(Path::to_path_buf);
        let directories: [File; 6] = p
            .iter()
            .map(|p| open_directory(p))
            .collect::<io::Result<Vec<_>>>()?
            .try_into()
            .map_err(|_| invalid())?;
        let ids = directories
            .iter()
            .map(identity)
            .collect::<io::Result<Vec<_>>>()?
            .try_into()
            .map_err(|_| invalid())?;
        let runtime = capture()?;
        runtime.validate(&plan.digest())?;
        let manifest = Manifest {
            schema_version: 1,
            plan_sha256: plan.digest(),
            record_sha256: String::new(),
            paths: p,
            directories: ids,
            runtime_sha256: runtime.sha256().into(),
            runtime_bytes: runtime.byte_len(),
            runtime_identity: identity(runtime.file())?,
        };
        manifest.directories()?;
        Ok(Self {
            manifest,
            runtime,
            directories,
        })
    }
    pub(crate) fn bind(mut self, record: &Record) -> io::Result<Request> {
        self.manifest.record_sha256 = record.digest();
        self.manifest
            .validate(&record.plan.digest(), &record.digest())?;
        self.manifest.directories()?;
        self.runtime.validate(&record.plan.digest())?;
        let bytes = serde_json::to_vec(&self.manifest)?;
        if bytes.len() > 16384 {
            return Err(invalid());
        }
        Ok(Request {
            directories: self.directories,
            file: seal(&bytes)?,
            digest: hash(&bytes),
            manifest: self.manifest,
            runtime: self.runtime,
        })
    }
}
impl Request {
    pub(crate) fn verify_executable(&self) -> io::Result<()> {
        // Only the fixed product entries require the running image to match.
        // Library callers (including the disposable probe) are not that image.
        let source = File::open("/proc/self/exe")?;
        self.verify_executable_file(&source)
    }
    fn verify_executable_file(&self, source: &File) -> io::Result<()> {
        if source.metadata()?.nlink() == 0 {
            self.runtime.validate(&self.manifest.plan_sha256)?;
            if identity(source)? != self.manifest.runtime_identity
                || source.metadata()?.len() != self.manifest.runtime_bytes
                || unsafe { libc::fcntl(source.as_raw_fd(), libc::F_GET_SEALS) } != SEALS
            {
                return Err(invalid());
            }
            return Ok(());
        }
        let captured = Runtime::capture(
            source,
            &self.manifest.runtime_sha256,
            &self.manifest.plan_sha256,
        )?;
        if captured.byte_len() != self.manifest.runtime_bytes {
            return Err(invalid());
        }
        Ok(())
    }
    pub(crate) fn receive(
        files: [File; 8],
        expected: &str,
        plan: &str,
        record: &str,
    ) -> io::Result<Self> {
        let [file, source, d0, d1, d2, d3, d4, d5] = files;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.nlink() != 0
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.len() == 0
            || meta.len() > 16384
            || unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) } != SEALS
        {
            return Err(invalid());
        }
        let mut bytes = vec![0; meta.len() as usize];
        file.read_exact_at(&mut bytes, 0)?;
        if hash(&bytes) != expected {
            return Err(invalid());
        }
        let manifest: Manifest = serde_json::from_slice(&bytes)?;
        manifest.validate(plan, record)?;
        if identity(&source)? != manifest.runtime_identity
            || source.metadata()?.len() != manifest.runtime_bytes
        {
            return Err(invalid());
        }
        let runtime = Runtime::receive(source, &manifest.runtime_sha256, plan)?;
        let value = Self {
            directories: [d0, d1, d2, d3, d4, d5],
            manifest,
            file,
            runtime,
            digest: expected.into(),
        };
        value.validate_before_mount()?;
        Ok(value)
    }
    pub(crate) fn digest(&self) -> &str {
        &self.digest
    }
    pub(crate) fn forward(&self, command: &mut Command) -> io::Result<()> {
        self.validate_before_mount()?;
        let mut files = vec![self.file.try_clone()?, self.runtime.file().try_clone()?];
        for directory in &self.directories {
            files.push(directory.try_clone()?);
        }
        command.args(files.iter().map(|f| f.as_raw_fd().to_string()));
        unsafe {
            command.pre_exec(move || {
                for f in &files {
                    if libc::fcntl(f.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        Ok(())
    }
    pub fn paths(&self) -> Paths<'_> {
        paths(&self.manifest.paths)
    }
    pub fn selected_paths(&self) -> [PathBuf; 6] {
        self.manifest.paths.clone()
    }
    pub fn report(&self) -> Report {
        Report {
            scope: "sealedServiceResourcesOnly",
            plan_sha256: self.manifest.plan_sha256.clone(),
            record_sha256: self.manifest.record_sha256.clone(),
            resources_sha256: self.digest.clone(),
            runtime_sha256: self.manifest.runtime_sha256.clone(),
            runtime_bytes: self.manifest.runtime_bytes,
            directory_count: 6,
            can_execute: false,
        }
    }
    pub(crate) fn validate_before_mount(&self) -> io::Result<()> {
        self.runtime.validate(&self.manifest.plan_sha256)?;
        for (file, expected) in self.directories.iter().zip(&self.manifest.directories) {
            let meta = file.metadata()?;
            if !meta.is_dir()
                || meta.uid() != unsafe { libc::geteuid() }
                || meta.mode() & 0o022 != 0
                || identity(file)? != *expected
            {
                return Err(invalid());
            }
        }
        self.manifest.directories()
    }
    pub(crate) fn into_runtime(
        self,
        context: &Context,
        root: &Path,
    ) -> io::Result<(Runtime, String)> {
        context.verify_worker()?;
        context.verify_resources(&self.digest, &self.manifest.record_sha256)?;
        if root != self.manifest.paths[5] {
            return Err(invalid());
        }
        self.runtime.validate(&context.plan().digest())?;
        Ok((self.runtime, self.manifest.runtime_sha256))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        io::{Seek, SeekFrom},
        os::unix::fs::{PermissionsExt, symlink},
    };
    struct Fixture {
        root: PathBuf,
        paths: [PathBuf; 6],
        source: File,
        digest: String,
        plan: Plan,
    }
    impl Fixture {
        fn new() -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!(
                "service-resources-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            let paths = std::array::from_fn(|i| {
                let p = root.join(format!("directory-{i}"));
                fs::create_dir(&p).unwrap();
                fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
                p
            });
            let mut bytes = vec![0; 4096];
            bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
            bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
            bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
            bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
            bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
            bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
            bytes[64..68].copy_from_slice(&1u32.to_le_bytes());
            bytes[96..104].copy_from_slice(&4096u64.to_le_bytes());
            let source_path = root.join("runner");
            fs::write(&source_path, &bytes).unwrap();
            fs::set_permissions(&source_path, fs::Permissions::from_mode(0o700)).unwrap();
            let plan=serde_json::from_value(serde_json::json!({"action":"install","package":"sample","beforeFingerprint":"a".repeat(64),"changes":[{"action":"install","package":"sample","fromVersion":null,"toVersion":"1-r0"}]})).unwrap();
            Self {
                source: File::open(source_path).unwrap(),
                digest: hash(&bytes),
                root,
                paths,
                plan,
            }
        }
        fn prepare(&self) -> Prepared {
            Prepared::capture(&self.plan, paths(&self.paths), &self.source, &self.digest).unwrap()
        }
        fn request(&self) -> Request {
            self.prepare()
                .bind(&Record::prepared(self.plan.clone()).unwrap())
                .unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
    fn copies(r: &Request) -> [File; 8] {
        let mut files = vec![
            r.file.try_clone().unwrap(),
            r.runtime.file().try_clone().unwrap(),
        ];
        files.extend(r.directories.iter().map(|f| f.try_clone().unwrap()));
        files.try_into().unwrap()
    }
    fn replaced(r: &Request, at: usize, file: File) -> [File; 8] {
        let mut files = copies(r);
        files[at] = file;
        files
    }
    #[test]
    fn captured_runtime_preserves_original_inode_through_resource_handoff() {
        let f = Fixture::new();
        let runtime = Runtime::capture(&f.source, &f.digest, &f.digest)
            .unwrap()
            .bind_prepared(&f.plan)
            .unwrap();
        let original = identity(runtime.file()).unwrap();
        fs::write(
            f.root.join("runner"),
            b"source replaced after immutable capture",
        )
        .unwrap();
        let prepared = Prepared::capture_runtime(&f.plan, paths(&f.paths), runtime).unwrap();
        assert!(identity(prepared.runtime.file()).unwrap() == original);
        assert!(prepared.manifest.runtime_identity == original);
        let request = prepared
            .bind(&Record::prepared(f.plan.clone()).unwrap())
            .unwrap();
        let received = Request::receive(
            copies(&request),
            request.digest(),
            &f.plan.digest(),
            &request.manifest.record_sha256,
        )
        .unwrap();
        assert!(identity(received.runtime.file()).unwrap() == original);
        received
            .verify_executable_file(received.runtime.file())
            .unwrap();
        assert_eq!(received.report().runtime_sha256, f.digest);
    }
    #[test]
    fn captured_runtime_refuses_code_binding_and_another_prepared_plan() {
        let f = Fixture::new();
        let code = Runtime::capture(&f.source, &f.digest, &f.digest).unwrap();
        assert!(Prepared::capture_runtime(&f.plan, paths(&f.paths), code).is_err());
        let runtime = Runtime::capture(&f.source, &f.digest, &f.digest)
            .unwrap()
            .bind_prepared(&f.plan)
            .unwrap();
        let mut other = f.plan.clone();
        other.before_fingerprint = "b".repeat(64);
        assert!(Prepared::capture_runtime(&other, paths(&f.paths), runtime).is_err());
    }
    #[test]
    fn executable_memfd_must_be_the_original_object_not_an_identical_copy() {
        let f = Fixture::new();
        let r = f.request();
        let other = f.request();
        r.verify_executable_file(r.runtime.file()).unwrap();
        r.verify_executable_file(&f.source).unwrap();
        assert!(r.verify_executable_file(other.runtime.file()).is_err());
        assert_eq!(r.report().runtime_sha256, other.report().runtime_sha256);
    }
    #[test]
    fn capture_refuses_ambiguous_alias_unsafe_and_symbolic_directories() {
        let f = Fixture::new();
        let mut selected = f.paths.clone();
        selected[5] = selected[0].clone();
        assert!(Prepared::capture(&f.plan, paths(&selected), &f.source, &f.digest).is_err());
        selected[5] = PathBuf::from("relative");
        assert!(Prepared::capture(&f.plan, paths(&selected), &f.source, &f.digest).is_err());
        assert!(Prepared::capture(&f.plan, paths(&f.paths), &f.source, &"0".repeat(64)).is_err());
        fs::set_permissions(&f.paths[5], fs::Permissions::from_mode(0o777)).unwrap();
        assert!(Prepared::capture(&f.plan, paths(&f.paths), &f.source, &f.digest).is_err());
        fs::remove_dir(&f.paths[5]).unwrap();
        symlink(&f.paths[0], &f.paths[5]).unwrap();
        assert!(Prepared::capture(&f.plan, paths(&f.paths), &f.source, &f.digest).is_err());
    }
    #[test]
    fn receiver_requires_original_seals_digest_plan_record_and_runtime_identity() {
        let f = Fixture::new();
        let mut r = f.request();
        let record = r.manifest.record_sha256.clone();
        let plan = f.plan.digest();
        r.file.seek(SeekFrom::Start(17)).unwrap();
        let received = Request::receive(copies(&r), r.digest(), &plan, &record).unwrap();
        assert_eq!(r.file.stream_position().unwrap(), 17);
        assert_eq!(received.report().runtime_sha256, f.digest);
        for (expected, plan, record) in [
            ("0".repeat(64), plan.clone(), record.clone()),
            (r.digest.clone(), "0".repeat(64), record.clone()),
            (r.digest.clone(), plan.clone(), "0".repeat(64)),
        ] {
            assert!(Request::receive(copies(&r), &expected, &plan, &record).is_err());
        }
        let other = f.request();
        assert!(
            Request::receive(
                replaced(&r, 2, r.directories[1].try_clone().unwrap()),
                r.digest(),
                &plan,
                &record
            )
            .is_err()
        );
        assert!(
            Request::receive(
                replaced(&r, 1, other.runtime.file().try_clone().unwrap()),
                r.digest(),
                &plan,
                &record
            )
            .is_err()
        );
        assert!(
            Request::receive(
                replaced(&r, 0, File::open(f.root.join("runner")).unwrap()),
                r.digest(),
                &plan,
                &record
            )
            .is_err()
        );
        let mut manifest = serde_json::to_value(&r.manifest).unwrap();
        manifest["unexpected"] = true.into();
        let bytes = serde_json::to_vec(&manifest).unwrap();
        assert!(
            Request::receive(
                replaced(&r, 0, seal(&bytes).unwrap()),
                &hash(&bytes),
                &plan,
                &record
            )
            .is_err()
        );
        fs::write(f.root.join("runner"), b"changed after capture").unwrap();
        assert!(Request::receive(copies(&r), r.digest(), &plan, &record).is_ok());
    }
    #[test]
    fn replacing_a_selected_directory_or_binding_to_another_plan_is_refused() {
        let f = Fixture::new();
        let prepared = f.prepare();
        let mut other = f.plan.clone();
        other.before_fingerprint = "b".repeat(64);
        assert!(prepared.launch(&other).is_err());
        // A structurally valid arbitrary plan is not a frozen product action.
        assert!(prepared.launch(&f.plan).is_err());
        assert!(prepared.bind(&Record::prepared(other).unwrap()).is_err());
        let r = f.request();
        fs::rename(&f.paths[5], f.root.join("original")).unwrap();
        fs::remove_dir(f.root.join("original")).unwrap();
        assert_eq!(r.directories[5].metadata().unwrap().nlink(), 0);
        fs::create_dir(&f.paths[5]).unwrap();
        fs::set_permissions(&f.paths[5], fs::Permissions::from_mode(0o700)).unwrap();
        assert!(r.validate_before_mount().is_err());
        assert!(
            Request::receive(
                copies(&r),
                r.digest(),
                &f.plan.digest(),
                &r.manifest.record_sha256
            )
            .is_err()
        );
    }
}
