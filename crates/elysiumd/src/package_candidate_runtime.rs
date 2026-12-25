//! Immutable trusted product ELF, separate from non-executable package inputs.
//! The caller supplies an authenticated source descriptor and digest. This is
//! neither admission authority nor a signature verifier or persistent receipt.
use crate::package_candidate_inputs::ChildMount;
#[cfg(test)]
use crate::package_candidate_inputs::seal;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
#[cfg(test)]
use std::os::unix::fs::FileExt;
use std::{
    ffi::CString,
    fs::File,
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
    process::Command,
};

pub const DESTINATION: &str = "/candidate-apk-runner";
#[path = "package_candidate_runtime_bytes.rs"]
mod bytes;
pub(crate) const DATA_CAPACITY: u64 = bytes::CAPACITY;
#[path = "package_candidate_exec_guard.rs"]
mod exec_guard;
#[path = "package_candidate_runtime_inodes.rs"]
mod inodes;
pub(crate) use exec_guard::Guard;
pub use exec_guard::{ScriptRecord, SupervisionReport};
pub(crate) use inodes::Inodes;
pub(crate) const MAX_BYTES: u64 = 8 * 1024 * 1024;
const SEALS: i32 = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
fn invalid() -> io::Error {
    io::Error::other("invalid candidate product runtime")
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

// This checks the supported executable shape, not arbitrary ELF safety.
fn elf(bytes: &[u8]) -> io::Result<()> {
    if bytes.len() < 64
        || &bytes[..7] != b"\x7fELF\x02\x01\x01"
        || ![2, 3].contains(&u16::from_le_bytes(bytes[16..18].try_into().unwrap()))
        || u16::from_le_bytes(bytes[18..20].try_into().unwrap()) != 62
        || u16::from_le_bytes(bytes[54..56].try_into().unwrap()) != 56
    {
        return Err(invalid());
    }
    let offset = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
    let count = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as u64;
    if count == 0
        || count > 64
        || offset < 64
        || offset
            .checked_add(count * 56)
            .is_none_or(|end| end > bytes.len() as u64)
    {
        return Err(invalid());
    }
    let mut load = false;
    for index in 0..count {
        let start = (offset + index * 56) as usize;
        let kind = u32::from_le_bytes(bytes[start..start + 4].try_into().unwrap());
        let file_offset = u64::from_le_bytes(bytes[start + 8..start + 16].try_into().unwrap());
        let size = u64::from_le_bytes(bytes[start + 32..start + 40].try_into().unwrap());
        if file_offset
            .checked_add(size)
            .is_none_or(|end| end > bytes.len() as u64)
            || kind == 3
        {
            return Err(invalid());
        }
        load |= kind == 1;
        if kind == 2 {
            if size % 16 != 0 {
                return Err(invalid());
            }
            for entry in bytes[file_offset as usize..(file_offset + size) as usize].chunks_exact(16)
            {
                let tag = i64::from_le_bytes(entry[..8].try_into().unwrap());
                if tag == 1 {
                    return Err(invalid());
                }
                if tag == 0 {
                    break;
                }
            }
        }
    }
    if !load {
        return Err(invalid());
    }
    Ok(())
}

// Immutable, read-only bytes borrowed from a held, fully sealed descriptor.
// The view owns only its mapping; the borrow keeps the File alive until unmap.
pub(crate) struct SealedView<'a> {
    address: std::ptr::NonNull<u8>,
    length: usize,
    source: std::marker::PhantomData<&'a File>,
}
impl<'a> SealedView<'a> {
    pub(crate) fn open(file: &'a File, length: usize) -> io::Result<Self> {
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || !(64..=MAX_BYTES).contains(&(length as u64))
            || metadata.len() != length as u64
            || unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) } != SEALS
        {
            return Err(invalid());
        }
        let address = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                length,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if address == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let Some(address) = std::ptr::NonNull::new(address.cast::<u8>()) else {
            // A null mapping cannot form a Rust slice, even if mmap succeeded.
            unsafe { libc::munmap(address, length) };
            return Err(invalid());
        };
        Ok(Self {
            address,
            length,
            source: std::marker::PhantomData,
        })
    }
    pub(crate) fn bytes(&self) -> &[u8] {
        // WRITE/GROW/SHRINK/SEAL prevent bytes or length from changing. Only this
        // owner can unmap, and the slice cannot outlive its borrowed view.
        unsafe { std::slice::from_raw_parts(self.address.as_ptr(), self.length) }
    }
}
impl Drop for SealedView<'_> {
    fn drop(&mut self) {
        // Release exactly the range owned by the successful mmap call.
        unsafe { libc::munmap(self.address.as_ptr().cast(), self.length) };
    }
}

pub struct Runtime {
    sealed: File,
    bytes: u64,
    sha256: String,
    plan: String,
    owner: u32,
    native: Option<crate::package_candidate_native::Native>,
    scripts: Option<crate::package_candidate_script_policy::WorkerPolicy>,
}
impl Runtime {
    /// Move an original code-bound image into the live preparation's Plan.
    /// No recapture, copy, pathname lookup, report import or native policy reuse.
    pub(crate) fn bind_prepared(
        mut self,
        plan: &crate::package_transaction::Plan,
    ) -> io::Result<Self> {
        plan.validate().map_err(io::Error::other)?;
        self.validate(&self.sha256)?;
        if self.native.is_some() || self.scripts.is_some() {
            return Err(invalid());
        }
        self.plan = plan.digest();
        self.validate(&self.plan)?;
        Ok(self)
    }
    pub(crate) fn sha256(&self) -> &str {
        &self.sha256
    }
    fn require_fresh_native(&self) -> io::Result<()> {
        if self.native.is_some() || self.scripts.is_some() {
            return Err(invalid());
        }
        Ok(())
    }
    // Materials must enter Native::capture's original before/after baseline
    // bracket. A runtime already carrying native policy cannot bypass it.
    pub(crate) fn with_fresh_native(
        self,
        context: &crate::package_workload_handoff::Context,
        root: &Path,
        inputs: &crate::package_candidate_inputs::Inputs,
    ) -> io::Result<Self> {
        self.require_fresh_native()?;
        self.with_native(context, root, inputs)
    }
    pub(crate) fn with_native(
        mut self,
        context: &crate::package_workload_handoff::Context,
        root: &Path,
        inputs: &crate::package_candidate_inputs::Inputs,
    ) -> io::Result<Self> {
        self.validate(&context.plan().digest())?;
        if let Some(native) = &self.native {
            native.validate_root(root)?;
        } else {
            let (native, scripts) =
                crate::package_candidate_native::Native::capture(context, root, inputs)?;
            self.native = Some(native);
            self.scripts = Some(scripts);
        }
        self.validate_root(root)?;
        Ok(self)
    }
    pub(crate) fn native_report(&self) -> Option<&crate::package_candidate_native::Report> {
        self.native.as_ref().map(|native| native.report())
    }
    pub(crate) fn validate_root(&self, root: &Path) -> io::Result<()> {
        if let Some(native) = &self.native {
            native.validate_root(root)?;
        }
        if let Some(scripts) = &self.scripts {
            let native = self.native.as_ref().ok_or_else(invalid)?;
            scripts.validate(root, &self.plan, &native.report().baseline_sha256)?;
        }
        Ok(())
    }
    pub(crate) fn script_report(&self) -> Option<&crate::package_candidate_script_policy::Report> {
        self.scripts.as_ref().map(|p| p.report())
    }
    pub(crate) fn classify_effects(
        &self,
        root: &Path,
        inputs: crate::package_candidate_script_policy::EffectInputs<'_>,
    ) -> io::Result<crate::package_backup::EffectClassificationReport> {
        self.validate(inputs.before.plan())?;
        self.validate_root(root)?;
        self.scripts
            .as_ref()
            .ok_or_else(invalid)?
            .classify_effects(root, inputs)
    }
    /// Read-only predicate using the policy retained by this original worker.
    /// The caller must separately stop and bind the actual APK child/interpreter.
    /// No caller-supplied expected digest, report import or execution authority.
    pub fn check_script_memfd(
        &self,
        root: &Path,
        plan: &str,
        file: &File,
        package: &str,
        kind: &str,
    ) -> io::Result<crate::package_script_policy::VerifiedScriptFile> {
        self.validate(plan)?;
        self.validate_root(root)?;
        let native = self.native.as_ref().ok_or_else(invalid)?;
        self.scripts.as_ref().ok_or_else(invalid)?.check(
            root,
            plan,
            &native.report().baseline_sha256,
            file,
            package,
            kind,
        )
    }
    /// Only the immutable captured image supplies the fixed supervisor program.
    /// The command owns its own CLOEXEC handle until spawn/destruction; ELF exec
    /// resolves the fd pathname before CLOEXEC closes it in the new process.
    pub(crate) fn supervisor_command(&self, plan: &str) -> io::Result<Command> {
        let mut command = self.executable_command(plan)?;
        command.args([crate::package_candidate_entry::SUPERVISOR, plan]);
        Ok(command)
    }
    pub(crate) fn dispatch_command(
        &self,
        mode: crate::package_dispatch_transport::Mode,
    ) -> io::Result<Command> {
        let mut command = self.executable_command(&self.plan)?;
        command.args([mode.entry(), &self.sha256]);
        Ok(command)
    }
    fn executable_command(&self, plan: &str) -> io::Result<Command> {
        use std::os::unix::process::CommandExt;
        self.validate(plan)?;
        let source = self.sealed.try_clone()?;
        if unsafe { libc::fchmod(source.as_raw_fd(), 0o500) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut command = Command::new(format!("/proc/self/fd/{}", source.as_raw_fd()));
        command.env_clear();
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(source.as_raw_fd(), libc::F_GET_SEALS) != SEALS
                    || libc::fcntl(source.as_raw_fd(), libc::F_GETFD) != libc::FD_CLOEXEC
                {
                    return Err(io::Error::from_raw_os_error(libc::EPERM));
                }
                Ok(())
            });
        }
        Ok(command)
    }
    pub(crate) fn file(&self) -> &File {
        &self.sealed
    }
    pub(crate) fn receive(sealed: File, expected: &str, plan: &str) -> io::Result<Self> {
        let meta = sealed.metadata()?;
        if !crate::package_transaction::fingerprint(expected)
            || !crate::package_transaction::fingerprint(plan)
            || !meta.is_file()
            || meta.nlink() != 0
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.len() < 64
            || meta.len() > MAX_BYTES
            || unsafe { libc::fcntl(sealed.as_raw_fd(), libc::F_GET_SEALS) } != SEALS
        {
            return Err(invalid());
        }
        let memory = crate::package_workload::memory::preparation::Capture::receive(meta.len())?;
        {
            let view = SealedView::open(&sealed, meta.len() as usize)?;
            if digest(view.bytes()) != expected {
                return Err(invalid());
            }
            elf(view.bytes())?;
        }
        memory.after_read()?;
        let value = Self {
            sealed,
            bytes: meta.len(),
            sha256: expected.into(),
            plan: plan.into(),
            owner: std::process::id(),
            native: None,
            scripts: None,
        };
        value.validate(plan)?;
        Ok(value)
    }
    pub(crate) fn byte_len(&self) -> u64 {
        self.bytes
    }
    /// Expected digest is service-owned, never discovered from candidate files.
    pub fn capture(source: &File, expected: &str, plan: &str) -> io::Result<Self> {
        if !crate::package_transaction::fingerprint(expected)
            || !crate::package_transaction::fingerprint(plan)
        {
            return Err(invalid());
        }
        let before = source.metadata()?;
        if !before.is_file()
            || before.nlink() != 1
            || before.uid() != unsafe { libc::geteuid() }
            || before.mode() & 0o022 != 0
            || before.mode() & 0o100 == 0
            || before.len() < 64
            || before.len() > MAX_BYTES
        {
            return Err(invalid());
        }
        let layout = crate::package_workspace_mount::output_memory::Layout::source(source)?;
        layout.verify_file(source)?;
        let memory = crate::package_workload::memory::preparation::Capture::runtime_source(
            before.len(),
            layout.copies(),
        )?;
        let sealed =
            crate::package_candidate_inputs::seal_expected_source(source, before.len(), expected)?;
        let after = source.metadata()?;
        if (
            before.len(),
            before.mtime(),
            before.mtime_nsec(),
            before.ctime(),
            before.ctime_nsec(),
        ) != (
            after.len(),
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec(),
        ) {
            return Err(invalid());
        }
        {
            let view = SealedView::open(&sealed, before.len() as usize)?;
            elf(view.bytes())?;
        }
        layout.verify_file(source)?;
        memory.after_read()?;
        let value = Self {
            sealed,
            bytes: before.len(),
            sha256: expected.into(),
            plan: plan.into(),
            owner: std::process::id(),
            native: None,
            scripts: None,
        };
        value.validate(plan)?;
        Ok(value)
    }
    pub(crate) fn validate(&self, plan: &str) -> io::Result<()> {
        if self.native.is_some() != self.scripts.is_some() {
            return Err(invalid());
        }
        if let Some(native) = &self.native {
            native.validate(plan)?;
            if let Some(scripts) = &self.scripts {
                scripts.validate(native.root(), plan, &native.report().baseline_sha256)?;
                if native
                    .report()
                    .total_bytes
                    .checked_add(scripts.report().init_aliases.total_bytes as u64)
                    .is_none_or(|n| n > MAX_BYTES)
                {
                    return Err(invalid());
                }
            }
        }
        if self.owner != std::process::id()
            || self.plan != plan
            || self.sealed.metadata()?.len() != self.bytes
            || unsafe { libc::fcntl(self.sealed.as_raw_fd(), libc::F_GET_SEALS) } != SEALS
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub(crate) fn apply(&self, profile: &mut Value, volume: &Path) -> io::Result<()> {
        // The same original copy graph must fit before the first profile edit.
        let budget = self.child(volume)?.inode_budget()?;
        let source = volume.join("runner");
        let source = source.to_str().ok_or_else(invalid)?;
        profile["mounts"].as_array_mut().ok_or_else(invalid)?.push(json!({"destination":DESTINATION,"source":source,"type":"bind","options":["bind","ro","nosuid","nodev"]}));
        profile["annotations"]["org.elysium.candidate-runtime"] = json!({"scope":"immutableTrustedProductElfOnly","planSha256":self.plan,"destination":DESTINATION,"bytes":self.bytes,"sha256":self.sha256}).to_string().into();
        profile["annotations"]["org.elysium.candidate-runtime-inodes"] =
            serde_json::to_string(&budget)?.into();
        profile["annotations"]["org.elysium.candidate-runtime-data"] =
            serde_json::to_string(&budget.data)?.into();
        if let Some(native) = &self.native {
            native.apply(profile, volume)?;
            profile["mounts"].as_array_mut().ok_or_else(invalid)?.push(json!({"destination":crate::package_candidate_native::DESTINATION,"source":volume.join("native"),"type":"bind","options":["bind","ro","nosuid","nodev"]}));
            profile["annotations"]["org.elysium.candidate-native"] =
                serde_json::to_string(native.report())?.into();
            self.scripts
                .as_ref()
                .ok_or_else(invalid)?
                .init_apply(profile, volume)?;
        }
        Ok(())
    }
    pub(crate) fn child(&self, volume: &Path) -> io::Result<ChildRuntime> {
        self.validate(&self.plan)?;
        use std::os::unix::ffi::OsStrExt;
        let root = CString::new(volume.as_os_str().as_bytes()).map_err(io::Error::other)?;
        let target =
            CString::new(volume.join("runner").as_os_str().as_bytes()).map_err(io::Error::other)?;
        let child = ChildRuntime {
            root,
            options: CString::new(format!(
                "size={},nr_inodes={},mode=0700",
                bytes::CAPACITY,
                inodes::CAPACITY
            ))
            .map_err(io::Error::other)?,
            copy: ChildMount::new(target.clone(), self.sealed.as_raw_fd(), self.bytes),
            target,
            init: self
                .scripts
                .as_ref()
                .map(|s| s.init_child(volume))
                .transpose()?,
            native: self
                .native
                .as_ref()
                .map(|native| native.child(volume))
                .transpose()?,
        };
        child.inode_budget()?;
        Ok(child)
    }
}
pub(crate) struct ChildRuntime {
    root: CString,
    options: CString,
    target: CString,
    copy: ChildMount,
    native: Option<crate::package_candidate_native::Child>,
    init: Option<crate::package_candidate_script_policy::InitChild>,
}
impl ChildRuntime {
    fn inode_budget(&self) -> io::Result<inodes::Report> {
        let mut count = Inodes::default();
        count.directories(1)?; // tmpfs root also consumes an inode.
        self.copy.count_runtime_file(&mut count)?;
        if let Some(native) = &self.native {
            native.count_inodes(&mut count)?;
        }
        if let Some(init) = &self.init {
            init.count_inodes(&mut count)?;
        }
        count.finish()
    }
    fn copy(&self) -> io::Result<()> {
        self.copy.copy()?;
        if unsafe { libc::chmod(self.target.as_ptr(), 0o500) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if let Some(native) = &self.native {
            native.copy()?;
        }
        if let Some(init) = &self.init {
            init.copy()?;
        }
        Ok(())
    }
    pub(crate) fn install(&self) -> io::Result<()> {
        self.inode_budget()?;
        let flags = libc::MS_NOSUID | libc::MS_NODEV;
        if unsafe {
            libc::mount(
                c"elysium-candidate-runtime".as_ptr(),
                self.root.as_ptr(),
                c"tmpfs".as_ptr(),
                flags,
                self.options.as_ptr().cast(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        self.copy()?;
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
        if let Some(native) = &self.native {
            native.install_selectors()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};
    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "elysium-runtime-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn source(&self, bytes: &[u8]) -> File {
            let path = self.0.join("source");
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            File::open(path).unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn image() -> Vec<u8> {
        let mut bytes = vec![0; 4096];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
        bytes[64..68].copy_from_slice(&1u32.to_le_bytes());
        bytes[96..104].copy_from_slice(&4096u64.to_le_bytes());
        bytes
    }
    #[test]
    fn runtime_heap_refusal_returns_without_aborting_or_leaking_handles() {
        const TEST: &str = "package_candidate_runtime::tests::runtime_heap_refusal_returns_without_aborting_or_leaking_handles";
        const MODE: &str = "ELYSIUM_TEST_RUNTIME_HEAP_REFUSAL";
        if std::env::var(MODE).as_deref() != Ok("child") {
            let fixture = Fixture::new();
            let mut bytes = image();
            bytes.resize(MAX_BYTES as usize, 0);
            let expected = digest(&bytes);
            let _source = fixture.source(&bytes);
            drop(bytes);
            let output = Command::new(std::env::current_exe().unwrap())
                .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
                .env(MODE, "child")
                .env("ELYSIUM_TEST_RUNTIME_SOURCE", fixture.0.join("source"))
                .env("ELYSIUM_TEST_RUNTIME_HASH", &expected)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "status={} stdout={} stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains("test result: ok. 1 passed; 0 failed;"));
            assert!(text.contains("runtime_heap_refusal_proof="));
            print!("{text}");
            return;
        }
        let source = File::open(std::env::var_os("ELYSIUM_TEST_RUNTIME_SOURCE").unwrap()).unwrap();
        let expected = std::env::var("ELYSIUM_TEST_RUNTIME_HASH").unwrap();
        assert_eq!(source.metadata().unwrap().len(), MAX_BYTES);
        let core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
        let stat = fs::read_to_string("/proc/self/statm").unwrap();
        let pages: u64 = stat.split_whitespace().next().unwrap().parse().unwrap();
        let maximum = pages * unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64 + 4 * 1024 * 1024;
        drop(stat);
        let limit = libc::rlimit {
            rlim_cur: maximum,
            rlim_max: maximum,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
        let mut impossible = Vec::<u8>::new();
        assert!(impossible.try_reserve_exact(MAX_BYTES as usize).is_err());
        let before = fs::read_dir("/proc/self/fd").unwrap().count();
        let error = Runtime::capture(&source, &expected, &expected)
            .err()
            .unwrap();
        assert_eq!(error.raw_os_error(), Some(libc::ENOMEM));
        assert_eq!(fs::read_dir("/proc/self/fd").unwrap().count(), before);
        println!(
            "runtime_heap_refusal_proof={}",
            serde_json::json!({"status":"PASS",
            "sourceBytes":MAX_BYTES,"sourceSha256":expected,"extraAddressSpace":4194304u64,
            "addressSpaceLimit":maximum,"errno":libc::ENOMEM,"originalRuntimeCapture":true,
            "processSurvived":true,"handlesUnchanged":true,"coreDisabled":true,
            "fullTransactionMemoryBudget":false})
        );
    }
    #[test]
    fn prepared_binding_retains_original_sealed_object_after_named_source_changes() {
        let f = Fixture::new();
        let bytes = image();
        let source = f.source(&bytes);
        let hash = digest(&bytes);
        let runtime = Runtime::capture(&source, &hash, &hash).unwrap();
        let before = runtime.file().metadata().unwrap();
        let plan: crate::package_transaction::Plan = serde_json::from_value(json!({
            "action":"install","package":"sample","beforeFingerprint":"a".repeat(64),
            "changes":[{"action":"install","package":"sample","fromVersion":null,"toVersion":"1-r0"}]
        })).unwrap();
        assert!(Runtime::capture(runtime.file(), &hash, &plan.digest()).is_err());
        std::fs::write(f.0.join("source"), b"source replaced after code capture").unwrap();
        let bound = runtime.bind_prepared(&plan).unwrap();
        let after = bound.file().metadata().unwrap();
        assert_eq!(
            (before.dev(), before.ino(), before.len(), before.nlink()),
            (after.dev(), after.ino(), after.len(), 0)
        );
        assert_eq!(bound.sha256(), hash);
        assert_eq!(bound.plan, plan.digest());
        bound.validate(&plan.digest()).unwrap();
        assert_eq!(
            unsafe { libc::fcntl(bound.file().as_raw_fd(), libc::F_GET_SEALS) },
            SEALS
        );
        assert_eq!(
            unsafe { libc::fcntl(bound.file().as_raw_fd(), libc::F_GETFD) },
            libc::FD_CLOEXEC
        );
    }
    #[test]
    fn prepared_binding_refuses_retargeting_invalid_plans_and_foreign_process_owner() {
        let f = Fixture::new();
        let bytes = image();
        let source = f.source(&bytes);
        let hash = digest(&bytes);
        let plan: crate::package_transaction::Plan = serde_json::from_value(json!({
            "action":"install","package":"sample","beforeFingerprint":"a".repeat(64),
            "changes":[{"action":"install","package":"sample","fromVersion":null,"toVersion":"1-r0"}]
        })).unwrap();
        let other = Runtime::capture(&source, &hash, &"b".repeat(64)).unwrap();
        assert!(other.bind_prepared(&plan).is_err());
        let mut foreign = Runtime::capture(&source, &hash, &hash).unwrap();
        foreign.owner += 1;
        assert!(foreign.bind_prepared(&plan).is_err());
        let mut invalid = plan.clone();
        invalid.before_fingerprint = "invalid".into();
        assert!(
            Runtime::capture(&source, &hash, &hash)
                .unwrap()
                .bind_prepared(&invalid)
                .is_err()
        );
        let bound = Runtime::capture(&source, &hash, &hash)
            .unwrap()
            .bind_prepared(&plan)
            .unwrap();
        let mut other = plan.clone();
        other.before_fingerprint = "c".repeat(64);
        assert!(bound.bind_prepared(&other).is_err());
    }
    #[test]
    fn fixed_supervisor_command_owns_original_sealed_elf_after_source_and_runtime_drop() {
        let f = Fixture::new();
        let mut bytes = image();
        // Minimal static x86-64 executable: exit(37), independent of argv/env.
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
        bytes[24..32].copy_from_slice(&0x400080u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
        bytes[68..72].copy_from_slice(&5u32.to_le_bytes());
        bytes[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
        bytes[104..112].copy_from_slice(&4096u64.to_le_bytes());
        bytes[112..120].copy_from_slice(&4096u64.to_le_bytes());
        bytes[128..140].copy_from_slice(&[0xbf, 37, 0, 0, 0, 0xb8, 60, 0, 0, 0, 0x0f, 0x05]);
        let source = f.source(&bytes);
        let plan = "a".repeat(64);
        let runtime = Runtime::capture(&source, &digest(&bytes), &plan).unwrap();
        assert!(runtime.supervisor_command(&"b".repeat(64)).is_err());
        let mut command = runtime.supervisor_command(&plan).unwrap();
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [crate::package_candidate_entry::SUPERVISOR, &plan]
        );
        assert!(
            command
                .get_program()
                .to_str()
                .unwrap()
                .starts_with("/proc/self/fd/")
        );
        drop(runtime);
        drop(source);
        fs::write(f.0.join("source"), b"replaced original executable").unwrap();
        // A CLOEXEC launch handle suffices for ELF exec and is not leaked into main.
        assert_eq!(command.status().unwrap().code(), Some(37));
    }
    #[test]
    fn rejects_interpreters_dependencies_and_malformed_program_headers() {
        let bytes = image();
        assert!(elf(&bytes).is_ok());
        for case in 0..5 {
            let mut b = bytes.clone();
            match case {
                0 => b[4] = 1,
                1 => b[64..68].copy_from_slice(&3u32.to_le_bytes()),
                2 => b[32..40].copy_from_slice(&u64::MAX.to_le_bytes()),
                3 => b[56..58].copy_from_slice(&65u16.to_le_bytes()),
                _ => {
                    b[56..58].copy_from_slice(&2u16.to_le_bytes());
                    b[120..124].copy_from_slice(&2u32.to_le_bytes());
                    b[128..136].copy_from_slice(&256u64.to_le_bytes());
                    b[152..160].copy_from_slice(&16u64.to_le_bytes());
                    b[256..264].copy_from_slice(&1u64.to_le_bytes());
                }
            }
            assert!(elf(&b).is_err(), "case {case}");
        }
    }
    #[test]
    fn capture_rejects_wrong_hash_plan_permissions_links_and_oversize() {
        let f = Fixture::new();
        let bytes = image();
        let source = f.source(&bytes);
        let hash = digest(&bytes);
        assert!(Runtime::capture(&source, &"b".repeat(64), &"a".repeat(64)).is_err());
        assert!(Runtime::capture(&source, &hash, "not-a-plan").is_err());
        fs::set_permissions(f.0.join("source"), fs::Permissions::from_mode(0o777)).unwrap();
        assert!(Runtime::capture(&source, &hash, &"a".repeat(64)).is_err());
        fs::set_permissions(f.0.join("source"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::hard_link(f.0.join("source"), f.0.join("alias")).unwrap();
        assert!(Runtime::capture(&source, &hash, &"a".repeat(64)).is_err());
        fs::remove_file(f.0.join("alias")).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(f.0.join("source"))
            .unwrap()
            .set_len(MAX_BYTES + 1)
            .unwrap();
        assert!(Runtime::capture(&source, &hash, &"a".repeat(64)).is_err());
    }
    #[test]
    fn sealed_runtime_survives_source_mutation_and_copies_only_frozen_bytes() {
        let f = Fixture::new();
        let bytes = image();
        let source = f.source(&bytes);
        let runtime = Runtime::capture(&source, &digest(&bytes), &"a".repeat(64)).unwrap();
        fs::write(f.0.join("source"), b"mutated after capture").unwrap();
        runtime.validate(&"a".repeat(64)).unwrap();
        assert!(runtime.sealed.write_at(b"tamper", 0).is_err());
        assert_eq!(
            unsafe { libc::fcntl(runtime.sealed.as_raw_fd(), libc::F_ADD_SEALS, 0) },
            -1
        );
        let copy = f.0.join("copy");
        fs::create_dir(&copy).unwrap();
        let child = runtime.child(&copy).unwrap();
        assert_eq!(child.inode_budget().unwrap().required, 2);
        assert_eq!(
            child.options.to_bytes(),
            b"size=17825792,nr_inodes=64,mode=0700"
        );
        child.copy().unwrap();
        assert_eq!(fs::read(copy.join("runner")).unwrap(), bytes);
        assert_eq!(
            fs::metadata(copy.join("runner")).unwrap().mode() & 0o777,
            0o500
        );
        assert!(child.copy().is_err());
    }
    #[test]
    fn runtime_inode_refusal_precedes_profile_publication_child_return_and_mount() {
        use crate::{
            package_candidate_inputs::Inputs,
            package_candidate_native::tests::Fixture as NativeFixture,
            package_candidate_script_policy::WorkerPolicy, package_transaction::Plan,
        };
        use std::io::Write;
        fn original(hooks: usize) -> (NativeFixture, Runtime) {
            let f = NativeFixture::new();
            let plan: Plan = serde_json::from_value(json!({"action":"remove","package":"demo","beforeFingerprint":"a".repeat(64),"changes":[{"action":"remove","package":"demo","fromVersion":"1-r1","toVersion":null}]})).unwrap();
            f.write("/plan.json", &serde_json::to_vec(&plan).unwrap());
            f.write(
                "/lib/apk/db/installed",
                format!("P:demo\nV:1-r1\nA:all\nC:X1{}\n", "01".repeat(20)).as_bytes(),
            );
            f.write("/lib/apk/db/triggers", b"");
            let tar = tar::Builder::new(Vec::new()).into_inner().unwrap();
            let mut gzip =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            gzip.write_all(&tar).unwrap();
            f.write("/lib/apk/db/scripts.tar.gz", &gzip.finish().unwrap());
            for i in 0..hooks {
                f.write(
                    &format!("/etc/apk/commit_hooks.d/test-{i:02}"),
                    b"#!/bin/sh\n",
                );
            }
            let inputs = Inputs::capture(&f.0, &plan, vec![]).unwrap();
            let native = f.runtime_snapshot(&plan.digest(), &"b".repeat(64)).unwrap();
            let scripts = WorkerPolicy::snapshot(
                &f.0,
                &plan,
                &"b".repeat(64),
                &inputs,
                native.report().commit_hooks.files.clone(),
            )
            .unwrap();
            let source = Fixture::new();
            let bytes = image();
            let mut runtime =
                Runtime::capture(&source.source(&bytes), &digest(&bytes), &plan.digest()).unwrap();
            runtime.native = Some(native);
            runtime.scripts = Some(scripts);
            runtime.validate(&plan.digest()).unwrap();
            (f, runtime)
        }
        for (keep_native, keep_scripts) in
            [(true, true), (true, false), (false, true), (false, false)]
        {
            let (_root, mut runtime) = original(0);
            if !keep_native {
                runtime.native.take();
            }
            if !keep_scripts {
                runtime.scripts.take();
            }
            assert_eq!(
                runtime.require_fresh_native().is_ok(),
                !keep_native && !keep_scripts
            );
        }
        let (exact_root, exact) = original(16);
        let volume = exact_root.0.join("never-created-volume");
        let mut profile = json!({"mounts":[],"annotations":{"sentinel":"retained"}});
        exact.apply(&mut profile, &volume).unwrap();
        let report: Value = serde_json::from_str(
            profile["annotations"]["org.elysium.candidate-runtime-inodes"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(report["required"], 64);
        let mut child = exact.child(&volume).unwrap();
        assert!(!volume.exists());

        let (over_root, over) = original(17);
        let over_volume = over_root.0.join("never-created-volume");
        let mut profile = json!({"mounts":[],"annotations":{"sentinel":"retained"}});
        let before = profile.clone();
        let expected = "candidate runtime inode budget exceeded";
        assert_eq!(
            over.apply(&mut profile, &over_volume)
                .unwrap_err()
                .to_string(),
            expected
        );
        assert_eq!(profile, before);
        assert_eq!(
            over.child(&over_volume).err().unwrap().to_string(),
            expected
        );
        assert!(!over_volume.exists());

        // Exercise install's own check with the actual over-capacity native
        // graph. The absent mountpoint and ordinary default test context ensure
        // only the budget refusal is accepted, before any mount/copy attempt.
        child.native = Some(over.native.as_ref().unwrap().child(&volume).unwrap());
        assert_eq!(child.install().unwrap_err().to_string(), expected);
        assert!(!volume.exists());
    }
    #[test]
    fn runtime_data_report_uses_the_original_runner_and_does_not_mutate_mount_limits() {
        let f = Fixture::new();
        let body = image();
        let source = f.source(&body);
        let runtime = Runtime::capture(&source, &digest(&body), &"a".repeat(64)).unwrap();
        let mut profile = json!({"mounts":[],"annotations":{}});
        runtime.apply(&mut profile, &f.0).unwrap();
        let report: Value = serde_json::from_str(
            profile["annotations"]["org.elysium.candidate-runtime-data"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        assert_eq!(report["capacity"], bytes::CAPACITY);
        assert_eq!(report["pageBytes"], page);
        assert_eq!(report["logicalFileBytes"], body.len() as u64);
        assert_eq!(
            report["allocatedFileBytes"],
            (body.len() as u64).div_ceil(page) * page
        );
        assert_eq!(report["regularFiles"], 1);
        assert_eq!(report["symlinks"], 0);
        assert_eq!(report["physicalReservation"], false);
        assert_eq!(report["canExecute"], false);
        let child = runtime.child(&f.0).unwrap();
        assert_eq!(
            child.options.to_bytes(),
            b"size=17825792,nr_inodes=64,mode=0700"
        );
        assert_eq!(
            child.inode_budget().unwrap().data.required_data_bytes,
            report["requiredDataBytes"].as_u64().unwrap()
        );
    }
    #[test]
    fn runtime_data_over_capacity_refuses_install_before_any_mount_or_copy() {
        let f = Fixture::new();
        let body = image();
        let source = f.source(&body);
        let runtime = Runtime::capture(&source, &digest(&body), &"a".repeat(64)).unwrap();
        let volume = f.0.join("absent-data-volume");
        let mut child = runtime.child(&volume).unwrap();
        // Test-only inconsistent copy descriptor: refusal must happen before
        // mount or reading its deliberately short source. No production hook.
        child.copy = ChildMount::new(
            child.target.clone(),
            source.as_raw_fd(),
            bytes::CAPACITY + 1,
        );
        assert_eq!(
            child.install().unwrap_err().to_string(),
            "candidate runtime data budget exceeded"
        );
        assert!(!volume.exists());
    }
    #[test]
    fn runtime_is_plan_and_process_bound_with_fixed_executable_mount_only() {
        let f = Fixture::new();
        let bytes = image();
        let source = f.source(&bytes);
        let mut runtime = Runtime::capture(&source, &digest(&bytes), &"a".repeat(64)).unwrap();
        assert!(runtime.validate(&"b".repeat(64)).is_err());
        let mut profile = json!({"mounts":[],"annotations":{"existing":"preserved"}});
        runtime.apply(&mut profile, &f.0).unwrap();
        assert_eq!(profile["annotations"]["existing"], "preserved");
        let budget: Value = serde_json::from_str(
            profile["annotations"]["org.elysium.candidate-runtime-inodes"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            budget,
            json!({"scope":"preparedPrivateRuntimeInodesOnly","capacity":64,"directories":1,"files":1,"symlinks":0,"required":2,"canExecute":false})
        );
        assert_eq!(profile["mounts"][0]["destination"], DESTINATION);
        assert_eq!(
            profile["mounts"][0]["options"],
            json!(["bind", "ro", "nosuid", "nodev"])
        );
        runtime.owner = runtime.owner.wrapping_add(1);
        assert!(runtime.validate(&"a".repeat(64)).is_err());
    }

    #[test]
    fn received_runtime_avoids_complete_heap_under_data_limit() {
        use std::io::{Seek, SeekFrom};
        use std::os::fd::FromRawFd;
        use std::os::unix::process::CommandExt;
        const TEST: &str = "package_candidate_runtime::tests::received_runtime_avoids_complete_heap_under_data_limit";
        const MODE: &str = "ELYSIUM_TEST_RECEIVED_RUNTIME_DATA_LIMIT";
        if std::env::var(MODE).as_deref() != Ok("child") {
            let mut bytes = image();
            bytes.resize(MAX_BYTES as usize, 0);
            let expected = digest(&bytes);
            let sealed = seal(&bytes).unwrap();
            drop(bytes);
            let fd = sealed.as_raw_fd();
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
                .env(MODE, "child")
                .env("ELYSIUM_TEST_RECEIVED_RUNTIME_FD", fd.to_string())
                .env("ELYSIUM_TEST_RECEIVED_RUNTIME_HASH", &expected);
            unsafe {
                command.pre_exec(move || {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let output = command.output().unwrap();
            assert!(
                output.status.success(),
                "status={} stdout={} stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains("test result: ok. 1 passed; 0 failed;"));
            assert!(text.contains("runtime_receive_data_observation="));
            print!("{text}");
            return;
        }
        let fd: i32 = std::env::var("ELYSIUM_TEST_RECEIVED_RUNTIME_FD")
            .unwrap()
            .parse()
            .unwrap();
        let file = unsafe { File::from_raw_fd(fd) };
        assert_eq!(
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) },
            0
        );
        let expected = std::env::var("ELYSIUM_TEST_RECEIVED_RUNTIME_HASH").unwrap();
        let mut observer = file.try_clone().unwrap();
        observer.seek(SeekFrom::Start(7)).unwrap();
        let before = file.metadata().unwrap();
        assert_eq!(before.len(), MAX_BYTES);
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_GET_SEALS) }, SEALS);
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) }, 0);
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let data_kib: u64 = status
            .lines()
            .find_map(|line| line.strip_prefix("VmData:"))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        drop(status);
        let extra = 4 * 1024 * 1024u64;
        let maximum = data_kib * 1024 + extra;
        let limit = libc::rlimit {
            rlim_cur: maximum,
            rlim_max: maximum,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_DATA, &limit) }, 0);
        let mut heap = Vec::<u8>::new();
        assert!(heap.try_reserve_exact(MAX_BYTES as usize).is_err());
        drop(heap);
        // Independently establish that the same-sized immutable file mapping
        // still fits; RLIMIT_AS is unchanged and no fixture bytes execute.
        let address = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                MAX_BYTES as usize,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                fd,
                0,
            )
        };
        assert_ne!(address, libc::MAP_FAILED);
        assert!(!address.is_null());
        let mapped =
            unsafe { std::slice::from_raw_parts(address.cast::<u8>(), MAX_BYTES as usize) };
        assert_eq!(digest(mapped), expected);
        elf(mapped).unwrap();
        assert_eq!(unsafe { libc::munmap(address, MAX_BYTES as usize) }, 0);
        let maps = fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .count();
        let handles = fs::read_dir("/proc/self/fd").unwrap().count();
        let outcome = Runtime::receive(file, &expected, &expected);
        let value = outcome.unwrap();
        assert_eq!(value.byte_len(), MAX_BYTES);
        assert_eq!(value.sha256(), expected);
        value.validate(&expected).unwrap();
        drop(value);
        // receive owns the supplied descriptor, including on refusal.
        assert_eq!(fs::read_dir("/proc/self/fd").unwrap().count() + 1, handles);
        assert_eq!(
            fs::read_to_string("/proc/self/maps")
                .unwrap()
                .lines()
                .count(),
            maps
        );
        assert_eq!(observer.stream_position().unwrap(), 7);
        let after = observer.metadata().unwrap();
        assert_eq!(
            (
                before.dev(),
                before.ino(),
                before.len(),
                before.nlink(),
                before.ctime(),
                before.ctime_nsec()
            ),
            (
                after.dev(),
                after.ino(),
                after.len(),
                after.nlink(),
                after.ctime(),
                after.ctime_nsec()
            )
        );
        println!(
            "runtime_receive_data_observation={}",
            json!({"status":"PASS","variant":"product",
            "scope":"actualPrivateRuntimeReceiveUnderDataLimitOnly","sourceBytes":MAX_BYTES,
            "sourceSha256":expected,"extraDataBytes":extra,"dataLimitBytes":maximum,
            "wholeHeapAllocationRefused":true,"readOnlyMappingAccepted":true,
            "received":true,"errno":0,"handlesUnchangedExceptConsumedInput":true,
            "mappingsUnchanged":true,"observerOffsetUnchanged":true,"sourceMetadataUnchanged":true,
            "coreDisabled":true,"fixtureExecuted":false,"fullTransactionMemoryBudget":false,
            "physicalMemoryPeakMeasured":false,"validTransactionPerformanceClaimed":false,
            "originalUnhandledAbortClaimed":false,"wholeProductReleaseConfiguration":false})
        );
    }

    #[test]
    fn received_sealed_runtime_preserves_original_identity_digest_and_offset_at_bounds() {
        use std::io::{Seek, SeekFrom};
        for length in [120usize, 4096, 8193, MAX_BYTES as usize] {
            let mut bytes = image();
            bytes.resize(length, 0);
            bytes[96..104].copy_from_slice(&(length as u64).to_le_bytes());
            let expected = digest(&bytes);
            let file = seal(&bytes).unwrap();
            drop(bytes);
            let mut observer = file.try_clone().unwrap();
            observer.seek(SeekFrom::Start(7)).unwrap();
            let before = observer.metadata().unwrap();
            let handles = fs::read_dir("/proc/self/fd").unwrap().count();
            let maps = fs::read_to_string("/proc/self/maps")
                .unwrap()
                .lines()
                .count();
            let runtime = Runtime::receive(file, &expected, &"a".repeat(64)).unwrap();
            let after = runtime.file().metadata().unwrap();
            assert_eq!(
                (before.dev(), before.ino(), before.len(), before.nlink()),
                (after.dev(), after.ino(), after.len(), after.nlink())
            );
            assert_eq!(runtime.byte_len(), length as u64);
            assert_eq!(runtime.sha256(), expected);
            runtime.validate(&"a".repeat(64)).unwrap();
            assert!(runtime.validate(&"b".repeat(64)).is_err());
            assert_eq!(observer.stream_position().unwrap(), 7);
            assert_eq!(fs::read_dir("/proc/self/fd").unwrap().count(), handles);
            assert_eq!(
                fs::read_to_string("/proc/self/maps")
                    .unwrap()
                    .lines()
                    .count(),
                maps
            );
            drop(runtime);
            assert_eq!(fs::read_dir("/proc/self/fd").unwrap().count() + 1, handles);
        }
    }

    #[test]
    fn received_runtime_refuses_bad_digest_plan_elf_seals_links_and_owner_without_leaks() {
        use std::io::{Seek, SeekFrom, Write};
        use std::os::fd::FromRawFd;
        for case in 0..6 {
            let fixture = Fixture::new();
            let mut bytes = image();
            if case == 2 {
                bytes[18..20].copy_from_slice(&3u16.to_le_bytes());
            }
            let hash = digest(&bytes);
            let file = if case == 3 {
                let fd = unsafe {
                    libc::memfd_create(
                        c"runtime-unsealed-negative".as_ptr(),
                        libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
                    )
                };
                assert!(fd >= 0);
                let mut file = unsafe { File::from_raw_fd(fd) };
                file.write_all(&bytes).unwrap();
                file
            } else if case == 4 {
                fixture.source(&bytes)
            } else {
                seal(&bytes).unwrap()
            };
            if case == 5 {
                if unsafe { libc::geteuid() } != 0 {
                    continue;
                }
                assert_eq!(unsafe { libc::fchown(file.as_raw_fd(), 1, u32::MAX) }, 0);
            }
            let mut observer = file.try_clone().unwrap();
            observer.seek(SeekFrom::Start(7)).unwrap();
            let before = observer.metadata().unwrap();
            let expected = if case == 0 { "b".repeat(64) } else { hash };
            let plan = if case == 1 {
                "invalid".to_string()
            } else {
                "a".repeat(64)
            };
            let handles = fs::read_dir("/proc/self/fd").unwrap().count();
            let maps = fs::read_to_string("/proc/self/maps")
                .unwrap()
                .lines()
                .count();
            assert!(
                Runtime::receive(file, &expected, &plan).is_err(),
                "case {case}"
            );
            assert_eq!(fs::read_dir("/proc/self/fd").unwrap().count() + 1, handles);
            assert_eq!(
                fs::read_to_string("/proc/self/maps")
                    .unwrap()
                    .lines()
                    .count(),
                maps
            );
            assert_eq!(observer.stream_position().unwrap(), 7);
            let after = observer.metadata().unwrap();
            assert_eq!(
                (
                    before.dev(),
                    before.ino(),
                    before.len(),
                    before.nlink(),
                    before.uid()
                ),
                (
                    after.dev(),
                    after.ino(),
                    after.len(),
                    after.nlink(),
                    after.uid()
                )
            );
        }
    }

    #[test]
    fn sealed_read_only_view_requires_full_seals_exact_length_and_releases_mapping() {
        use std::io::{Seek, SeekFrom};
        let fixture = Fixture::new();
        let bytes = image();
        let named = fixture.source(&bytes);
        assert!(SealedView::open(&named, bytes.len()).is_err());
        let file = seal(&bytes).unwrap();
        let mut observer = file.try_clone().unwrap();
        observer.seek(SeekFrom::Start(7)).unwrap();
        for length in [
            0usize,
            63,
            bytes.len() - 1,
            bytes.len() + 1,
            MAX_BYTES as usize + 1,
        ] {
            assert!(SealedView::open(&file, length).is_err());
        }
        let handles = fs::read_dir("/proc/self/fd").unwrap().count();
        let maps = fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .count();
        {
            let view = SealedView::open(&file, bytes.len()).unwrap();
            assert_eq!(view.bytes(), bytes);
            let address = view.bytes().as_ptr() as usize;
            let text = fs::read_to_string("/proc/self/maps").unwrap();
            let permission = text
                .lines()
                .find_map(|line| {
                    let mut fields = line.split_whitespace();
                    let (start, end) = fields.next()?.split_once('-')?;
                    let start = usize::from_str_radix(start, 16).ok()?;
                    let end = usize::from_str_radix(end, 16).ok()?;
                    (start <= address && address < end).then(|| fields.next().unwrap())
                })
                .unwrap();
            assert_eq!(permission, "r--p");
        }
        assert_eq!(fs::read_dir("/proc/self/fd").unwrap().count(), handles);
        assert_eq!(
            fs::read_to_string("/proc/self/maps")
                .unwrap()
                .lines()
                .count(),
            maps
        );
        assert_eq!(observer.stream_position().unwrap(), 7);
    }

    #[test]
    fn fresh_runtime_capture_avoids_complete_heap_under_data_limit() {
        use std::io::{Seek, SeekFrom};
        use std::os::fd::FromRawFd;
        use std::os::unix::process::CommandExt;
        const TEST: &str = "package_candidate_runtime::tests::fresh_runtime_capture_avoids_complete_heap_under_data_limit";
        const MODE: &str = "ELYSIUM_TEST_FRESH_RUNTIME_DATA_LIMIT";
        if std::env::var(MODE).as_deref() != Ok("child") {
            let mut bytes = image();
            bytes.resize(MAX_BYTES as usize, 0);
            let expected = digest(&bytes);
            let fixture = Fixture::new();
            let source = fixture.source(&bytes);
            drop(bytes);
            let fd = source.as_raw_fd();
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
                .env(MODE, "child")
                .env("ELYSIUM_TEST_FRESH_RUNTIME_FD", fd.to_string())
                .env("ELYSIUM_TEST_FRESH_RUNTIME_HASH", &expected);
            unsafe {
                command.pre_exec(move || {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let output = command.output().unwrap();
            assert!(
                output.status.success(),
                "status={} stdout={} stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains("test result: ok. 1 passed; 0 failed;"));
            assert!(text.contains("runtime_fresh_data_observation="));
            print!("{text}");
            return;
        }
        let fd: i32 = std::env::var("ELYSIUM_TEST_FRESH_RUNTIME_FD")
            .unwrap()
            .parse()
            .unwrap();
        let file = unsafe { File::from_raw_fd(fd) };
        assert_eq!(
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) },
            0
        );
        let expected = std::env::var("ELYSIUM_TEST_FRESH_RUNTIME_HASH").unwrap();
        let mut observer = file.try_clone().unwrap();
        observer.seek(SeekFrom::Start(7)).unwrap();
        let before = file.metadata().unwrap();
        assert_eq!(before.len(), MAX_BYTES);
        assert_eq!(before.nlink(), 1);
        assert_eq!(before.mode() & 0o777, 0o700);
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) }, 0);
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let data_kib: u64 = status
            .lines()
            .find_map(|line| line.strip_prefix("VmData:"))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        drop(status);
        let extra = 4 * 1024 * 1024u64;
        let maximum = data_kib * 1024 + extra;
        let limit = libc::rlimit {
            rlim_cur: maximum,
            rlim_max: maximum,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_DATA, &limit) }, 0);
        let mut heap = Vec::<u8>::new();
        assert!(heap.try_reserve_exact(MAX_BYTES as usize).is_err());
        drop(heap);
        let mut address_space = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut address_space) },
            0
        );
        let pages: u64 = fs::read_to_string("/proc/self/statm")
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let virtual_bytes = pages * unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        assert!(
            address_space.rlim_cur == libc::RLIM_INFINITY
                || address_space.rlim_cur >= virtual_bytes + 2 * MAX_BYTES
        );
        let maps = fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .count();
        let handles = fs::read_dir("/proc/self/fd").unwrap().count();
        let outcome = Runtime::capture(&file, &expected, &expected);
        let value = outcome.unwrap();
        assert_eq!(value.byte_len(), MAX_BYTES);
        assert_eq!(value.sha256(), expected);
        value.validate(&expected).unwrap();
        let sealed_meta = value.file().metadata().unwrap();
        assert_eq!(sealed_meta.nlink(), 0);
        assert_ne!(
            (sealed_meta.dev(), sealed_meta.ino()),
            (before.dev(), before.ino())
        );
        assert_eq!(
            unsafe { libc::fcntl(value.file().as_raw_fd(), libc::F_GET_SEALS) },
            SEALS
        );
        drop(value);
        // Capture borrows the source; neither success nor refusal consumes it.
        assert_eq!(fs::read_dir("/proc/self/fd").unwrap().count(), handles);
        assert_eq!(
            fs::read_to_string("/proc/self/maps")
                .unwrap()
                .lines()
                .count(),
            maps
        );
        assert_eq!(observer.stream_position().unwrap(), 7);
        let after = observer.metadata().unwrap();
        assert_eq!(
            (
                before.dev(),
                before.ino(),
                before.len(),
                before.nlink(),
                before.ctime(),
                before.ctime_nsec()
            ),
            (
                after.dev(),
                after.ino(),
                after.len(),
                after.nlink(),
                after.ctime(),
                after.ctime_nsec()
            )
        );
        println!(
            "runtime_fresh_data_observation={}",
            json!({"status":"PASS","variant":"product",
            "scope":"actualPrivateRuntimeCaptureUnderDataLimitOnly","sourceBytes":MAX_BYTES,
            "sourceSha256":expected,"extraDataBytes":extra,"dataLimitBytes":maximum,
            "wholeHeapAllocationRefused":true,"addressSpaceLimitUnchanged":true,
            "captured":true,"errno":0,"handlesUnchanged":true,
            "mappingsUnchanged":true,"observerOffsetUnchanged":true,"sourceMetadataUnchanged":true,
            "coreDisabled":true,"fixtureExecuted":false,"fullTransactionMemoryBudget":false,
            "physicalMemoryPeakMeasured":false,"validTransactionPerformanceClaimed":false,
            "originalUnhandledAbortClaimed":false,"wholeProductReleaseConfiguration":false})
        );
    }

    #[test]
    fn fresh_runtime_stream_authenticates_chunk_edges_and_preserves_frozen_identity() {
        use std::io::{Seek, SeekFrom};
        for length in [120usize, 8191, 8192, 8193, MAX_BYTES as usize] {
            let fixture = Fixture::new();
            let mut bytes = image();
            bytes.resize(length, 0);
            bytes[96..104].copy_from_slice(&(length as u64).to_le_bytes());
            let expected = digest(&bytes);
            let source = fixture.source(&bytes);
            drop(bytes);
            let mut observer = source.try_clone().unwrap();
            observer.seek(SeekFrom::Start(7)).unwrap();
            let before = source.metadata().unwrap();
            let handles = fs::read_dir("/proc/self/fd").unwrap().count();
            let maps = fs::read_to_string("/proc/self/maps")
                .unwrap()
                .lines()
                .count();
            assert!(Runtime::capture(&source, &"b".repeat(64), &"a".repeat(64)).is_err());
            assert_eq!(fs::read_dir("/proc/self/fd").unwrap().count(), handles);
            assert_eq!(
                fs::read_to_string("/proc/self/maps")
                    .unwrap()
                    .lines()
                    .count(),
                maps
            );
            let runtime = Runtime::capture(&source, &expected, &"a".repeat(64)).unwrap();
            assert_eq!(runtime.byte_len(), length as u64);
            assert_eq!(runtime.sha256(), expected);
            let meta = runtime.file().metadata().unwrap();
            assert_eq!(meta.nlink(), 0);
            assert_ne!((meta.dev(), meta.ino()), (before.dev(), before.ino()));
            assert_eq!(
                unsafe { libc::fcntl(runtime.file().as_raw_fd(), libc::F_GET_SEALS) },
                SEALS
            );
            assert_eq!(
                unsafe { libc::fcntl(runtime.file().as_raw_fd(), libc::F_GETFD) },
                libc::FD_CLOEXEC
            );
            assert_eq!(observer.stream_position().unwrap(), 7);
            fs::write(fixture.0.join("source"), b"changed after capture").unwrap();
            runtime.validate(&"a".repeat(64)).unwrap();
            let mut actual = Sha256::new();
            let mut buffer = [0; 8192];
            let mut offset = 0;
            while offset < length {
                let count = (length - offset).min(buffer.len());
                runtime
                    .file()
                    .read_exact_at(&mut buffer[..count], offset as u64)
                    .unwrap();
                actual.update(&buffer[..count]);
                offset += count;
            }
            assert_eq!(format!("{:x}", actual.finalize()), expected);
            assert_eq!(
                fs::read_to_string("/proc/self/maps")
                    .unwrap()
                    .lines()
                    .count(),
                maps
            );
            drop(runtime);
            assert_eq!(fs::read_dir("/proc/self/fd").unwrap().count(), handles);
        }
    }

    #[test]
    #[ignore = "requires a disposable OpenWrt guest and its actual memory controller"]
    fn fresh_runtime_source_pressure_refuses_cold_source_and_readmits() {
        const TEST: &str = "package_candidate_runtime::tests::fresh_runtime_source_pressure_refuses_cold_source_and_readmits";
        crate::package_preparation_heap_tests::verify_runtime_streamed_physical(
            TEST,
            "actualRuntimeFreshSourceStreamAdmissionOnly",
            |parent| {
                use std::sync::atomic::{AtomicUsize, Ordering};
                static NEXT: AtomicUsize = AtomicUsize::new(0);
                let root = parent.join(format!(
                    "runtime-fresh-pressure-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                fs::create_dir(&root).unwrap();
                let fixture = Fixture(root.clone());
                let mut bytes = image();
                bytes.resize(7 * 1024 * 1024, 0);
                drop(fixture.source(&bytes));
                (fixture, root, "/source")
            },
            |root| {
                let expected = std::env::var("ELYSIUM_SEALED_PRESSURE_SHA").unwrap_or_else(|_| {
                    let mut sha = Sha256::new();
                    sha.update(image());
                    for _ in 0..1791 {
                        sha.update([0; 4096]);
                    }
                    format!("{:x}", sha.finalize())
                });
                let source = File::open(root.join("source"))?;
                let runtime = Runtime::capture(&source, &expected, &"a".repeat(64))?;
                runtime.validate(&"a".repeat(64))?;
                Ok((runtime.byte_len(), runtime.sha256().to_string()))
            },
        );
    }
}
