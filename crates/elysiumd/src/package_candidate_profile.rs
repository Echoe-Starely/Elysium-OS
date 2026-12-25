//! Fixed private APK candidate policy, bound to original worker and mounted image.
//! This builds bytes only. The trusted launcher still owns publication, immutable
//! artifacts, namespaces, preparation locks and final sandbox/effect validation.
use crate::{
    package_workload_handoff::Context,
    package_workspace_mount::{self, Receipt},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs::File, io, os::unix::fs::MetadataExt, path::Path};

pub(crate) const MAX_CONFIGURATION_BYTES: usize = 65536;

fn encode_profile(value: &Value) -> io::Result<Vec<u8>> {
    crate::package_bounded_json::encode::<MAX_CONFIGURATION_BYTES>(value).map_err(|error| {
        error.into_io(
            io::ErrorKind::InvalidData,
            "candidate profile exceeds publication limit",
        )
    })
}

pub struct Profile<'a> {
    context: &'a Context,
    image: &'a File,
    root: std::path::PathBuf,
    bytes: Vec<u8>,
    mounted: Receipt,
    inputs: Option<crate::package_candidate_inputs::Inputs>,
    input_volume: Option<std::path::PathBuf>,
    runtime: Option<crate::package_candidate_runtime::Runtime>,
    runtime_volume: Option<std::path::PathBuf>,
}
// Opaque original-profile edit state; only this module can construct or edit it.
pub(crate) struct Publication {
    value: Value,
    original_sha256: [u8; 32],
}
impl Publication {
    fn from_bytes(bytes: &[u8]) -> io::Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_CONFIGURATION_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "candidate profile exceeds publication limit",
            ));
        }
        Ok(Self {
            value: serde_json::from_slice(bytes).map_err(io::Error::other)?,
            original_sha256: Sha256::digest(bytes).into(),
        })
    }
    fn verify(&self, bytes: &[u8]) -> io::Result<()> {
        if self.original_sha256 != <[u8; 32]>::from(Sha256::digest(bytes)) {
            return Err(io::Error::other("publication original profile differs"));
        }
        Ok(())
    }
    pub(crate) fn root(&self) -> io::Result<&Path> {
        self.value["root"]["path"]
            .as_str()
            .map(Path::new)
            .ok_or_else(|| io::Error::other("candidate root missing"))
    }
}
impl Profile<'_> {
    pub(crate) fn publication(&self) -> io::Result<Publication> {
        Publication::from_bytes(&self.bytes)
    }
    pub(crate) fn admit_memory(&self) -> io::Result<crate::package_workload::memory::Admission> {
        self.context.admit_memory()
    }
    // Bundle retains one original Value across trusted input/runtime/launcher edits.
    // Final bytes are published only after the original validation sequence.
    pub(crate) fn bind_launcher(
        &mut self,
        annotation: String,
        publication: Publication,
    ) -> io::Result<()> {
        self.validate()?;
        publication.verify(&self.bytes)?;
        let mut profile = publication.value;
        if profile["annotations"].is_null() {
            profile["annotations"] = json!({});
        }
        let annotations = profile["annotations"]
            .as_object_mut()
            .ok_or_else(|| io::Error::other("invalid launcher annotations"))?;
        if annotations
            .insert("org.elysium.candidate-launcher".into(), annotation.into())
            .is_some()
        {
            return Err(io::Error::other("launcher already bound"));
        }
        self.bytes = encode_profile(&profile)?;
        Ok(())
    }
    pub(crate) fn supervision(
        &self,
        launcher: &File,
    ) -> io::Result<Option<crate::package_candidate_runtime::Guard<'_>>> {
        self.validate()?;
        self.runtime
            .as_ref()
            .map(|runtime| {
                crate::package_candidate_runtime::Guard::new(
                    runtime,
                    &self.root,
                    self.context.payload_path()?,
                    launcher.try_clone()?,
                )
            })
            .transpose()
    }
    pub fn validate(&self) -> io::Result<()> {
        self.context.verify_worker()?;
        if let Some(runtime) = &self.runtime {
            runtime.validate(&self.context.plan().digest())?;
            runtime.validate_root(&self.root)?;
        }
        if let Some(inputs) = &self.inputs {
            inputs.validate(&self.root, &self.context.plan().digest())?;
        }
        if self.mounted != package_workspace_mount::verify_candidate(self.image, &self.root, false)?
        {
            return Err(io::Error::other("candidate profile mount changed"));
        }
        Ok(())
    }
    pub(crate) fn stop_payload(&self) -> io::Result<()> {
        self.context.stop_payload()
    }
    /// Trusted service ELF plus the original-baseline APK startup closure.
    /// This does not grant execution authority.
    pub fn with_runtime(
        mut self,
        runtime: crate::package_candidate_runtime::Runtime,
    ) -> io::Result<Self> {
        self.validate()?;
        let runtime = runtime.with_native(
            self.context,
            &self.root,
            self.inputs
                .as_ref()
                .ok_or_else(|| io::Error::other("original inputs required for script policy"))?,
        )?;
        runtime.validate(&self.context.plan().digest())?;
        runtime.validate_root(&self.root)?;
        if self.runtime.is_some() || self.inputs.is_none() || self.input_volume.is_some() {
            return Err(io::Error::other(
                "runtime requires fresh input-bound candidate profile",
            ));
        }
        self.runtime = Some(runtime);
        Ok(self)
    }
    pub(crate) fn runtime_mount(
        &self,
    ) -> io::Result<Option<crate::package_candidate_runtime::ChildRuntime>> {
        self.validate()?;
        self.runtime
            .as_ref()
            .map(|runtime| {
                runtime.child(
                    self.runtime_volume
                        .as_deref()
                        .ok_or_else(|| io::Error::other("runtime volume not bound"))?,
                )
            })
            .transpose()
    }
    pub(crate) fn publication_runtime(
        &mut self,
        publication: &mut Publication,
        volume: &Path,
    ) -> io::Result<()> {
        publication.verify(&self.bytes)?;
        let profile = &mut publication.value;
        if self.runtime_volume.is_some() {
            return Err(io::Error::other("runtime publication already bound"));
        }
        if let Some(runtime) = &self.runtime {
            runtime.apply(profile, volume)?;
            self.runtime_volume = Some(volume.to_path_buf());
        }
        Ok(())
    }
    pub(crate) fn input_mounts(
        &self,
    ) -> io::Result<Option<crate::package_candidate_inputs::ChildInputs>> {
        self.validate()?;
        self.inputs
            .as_ref()
            .map(|inputs| {
                inputs.child_mounts(
                    self.input_volume
                        .as_deref()
                        .ok_or_else(|| io::Error::other("input volume not bound to publication"))?,
                )
            })
            .transpose()
    }
    pub(crate) fn publication_inputs(
        &mut self,
        publication: &mut Publication,
        volume: &Path,
    ) -> io::Result<()> {
        publication.verify(&self.bytes)?;
        let profile = &mut publication.value;
        if self.input_volume.is_some() {
            return Err(io::Error::other("candidate input volume already bound"));
        }
        if let Some(inputs) = &self.inputs {
            inputs.bind_policy(profile, volume)?;
            self.input_volume = Some(volume.to_path_buf());
        }
        Ok(())
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub(crate) fn classify_effects(
        &self,
        before: &crate::package_backup::TreeSnapshot,
        after: &crate::package_backup::TreeSnapshot,
        state: &crate::package_candidate_state::CandidateState,
        effects: &crate::package_backup::EffectsReport,
    ) -> io::Result<crate::package_backup::EffectClassificationReport> {
        self.validate()?;
        #[derive(serde::Deserialize)]
        struct Mount<'a> {
            #[serde(borrow)]
            destination: &'a str,
        }
        #[derive(serde::Deserialize)]
        struct Original<'a> {
            #[serde(borrow)]
            mounts: Vec<Mount<'a>>,
        }
        // Only this retained original profile is parsed. No caller supplied
        // Value, report, destination list or mount configuration enters here.
        let original: Original<'_> = serde_json::from_slice(&self.bytes)?;
        let mounts = original
            .mounts
            .iter()
            .map(|m| m.destination.trim_start_matches('/'))
            .collect::<Vec<_>>();
        let profile_sha256 = format!("{:x}", Sha256::digest(&self.bytes));
        self.runtime
            .as_ref()
            .ok_or_else(|| io::Error::other("original runtime missing"))?
            .classify_effects(
                &self.root,
                crate::package_candidate_script_policy::EffectInputs {
                    before,
                    after,
                    state,
                    mounts: &mounts,
                    profile_sha256: &profile_sha256,
                    effects,
                },
            )
    }
    pub fn mounted(&self) -> &Receipt {
        &self.mounted
    }
}
/// Trusted candidate worker only. No caller-selected cgroup, host mappings,
/// mounts, capabilities, environment or syscall policy enters this API.
pub fn build<'a>(
    context: &'a Context,
    image: &'a File,
    root: &Path,
    args: &[&str],
) -> io::Result<Profile<'a>> {
    build_inner(context, image, root, args, None)
}
pub fn build_with_inputs<'a>(
    context: &'a Context,
    image: &'a File,
    root: &Path,
    args: &[&str],
    inputs: crate::package_candidate_inputs::Inputs,
) -> io::Result<Profile<'a>> {
    inputs.validate(root, &context.plan().digest())?;
    build_inner(context, image, root, args, Some(inputs))
}
fn build_inner<'a>(
    context: &'a Context,
    image: &'a File,
    root: &Path,
    args: &[&str],
    inputs: Option<crate::package_candidate_inputs::Inputs>,
) -> io::Result<Profile<'a>> {
    context.verify_worker()?;
    let root_text = root
        .to_str()
        .ok_or_else(|| io::Error::other("non-UTF8 candidate root"))?;
    validate_input(root_text, args)?;
    if std::fs::metadata("/proc/self/ns/mnt")?.ino() == std::fs::metadata("/proc/1/ns/mnt")?.ino() {
        return Err(io::Error::other(
            "private candidate mount namespace required",
        ));
    }
    let mounted = package_workspace_mount::verify_candidate(image, root, false)?;
    let mut profile = content(root_text, args, &context.payload_path()?)?;
    if let Some(inputs) = &inputs {
        inputs.apply(&mut profile)?;
    }
    let bytes = encode_profile(&profile)?;
    context.verify_worker()?;
    if mounted != package_workspace_mount::verify_candidate(image, root, false)? {
        return Err(io::Error::other(
            "candidate mount changed during policy construction",
        ));
    }
    Ok(Profile {
        bytes,
        mounted,
        context,
        image,
        root: root.to_path_buf(),
        inputs,
        input_volume: None,
        runtime: None,
        runtime_volume: None,
    })
}
fn absolute(value: &str) -> bool {
    value.len() <= 4096
        && value.starts_with('/')
        && value.len() > 1
        && !value.chars().any(char::is_control)
        && value[1..]
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}
fn validate_input(root: &str, args: &[&str]) -> io::Result<()> {
    if !absolute(root)
        || args.is_empty()
        || args.len() > 64
        || !absolute(args[0])
        || args
            .iter()
            .any(|arg| arg.len() > 4096 || arg.contains('\0'))
        || args.iter().map(|arg| arg.len() + 1).sum::<usize>() > 16384
    {
        return Err(io::Error::other(
            "invalid or excessive candidate policy input",
        ));
    }
    Ok(())
}
fn content(root: &str, args: &[&str], payload: &str) -> io::Result<Value> {
    validate_input(root, args)?;
    // Bundle creates a private network namespace before exec. The remaining
    // six namespaces are created by ujail; omitting OCI NEWNET prevents frozen
    // ujail from asking host procd to spawn unowned network helper services.
    // Never execute these bytes without that trusted launcher.
    // Frozen x86-64 candidate policy; unknown syscalls terminate the payload.
    // Kernel restart of the already allowed timed waits after tracing signals.
    // Frozen upgrade reproduced SIGSYS with orig_rax=219 without this entry.
    let calls = "read write readv writev close fstat newfstatat stat lstat lseek mmap mprotect munmap brk rt_sigaction rt_sigprocmask rt_sigreturn restart_syscall ioctl pread64 access pipe pipe2 select pselect6 ppoll poll sched_yield mremap msync mincore madvise dup dup2 dup3 nanosleep clock_nanosleep getpid getppid socket connect sendto recvfrom sendmsg recvmsg shutdown bind listen getsockname getpeername setsockopt getsockopt fork vfork execve exit exit_group wait4 waitid kill tkill tgkill uname fcntl flock fsync fdatasync truncate ftruncate getdents getdents64 getcwd chdir fchdir rename renameat renameat2 mkdir mkdirat rmdir creat link linkat unlink unlinkat symlink symlinkat readlink readlinkat chmod fchmod fchmodat chown fchown lchown fchownat umask gettimeofday getuid getgid geteuid getegid getresuid getresgid getgroups getpgid getpgrp setpgid setsid capget sigaltstack statfs fstatfs prctl arch_prctl set_tid_address set_robust_list futex clock_gettime clock_getres sysinfo getrlimit setrlimit prlimit64 utime utimes utimensat getrandom rseq faccessat faccessat2 open openat memfd_create sendfile";
    let namespace_flags: u64 =
        0x00020000 | 0x02000000 | 0x04000000 | 0x08000000 | 0x10000000 | 0x20000000 | 0x40000000;
    // Frozen ujail inserts a /proc/sys child remount even without readonlyPaths,
    // losing three protection flags. Reserve it explicitly with all four flags.
    // Omit source: ujail binds the newly mounted private proc's own child, never
    // the host /proc/sys. bind must precede flags in this launcher's parser.
    let mut profile = json!({
        "ociVersion":"1.0.2", "hostname":"elysium-package",
        "root":{"path":root,"readonly":false},
        "process":{"terminal":false,"user":{"uid":0,"gid":0,"additionalGids":[]},
            "args":args,"cwd":"/",
            "env":["PATH=/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL=C","IPKG_INSTROOT=/"],"noNewPrivileges":true,
            "capabilities":{"bounding":[],"effective":[],"permitted":[],"inheritable":[],"ambient":[]},
            "rlimits":[{"type":"RLIMIT_NOFILE","soft":1024,"hard":1024},{"type":"RLIMIT_CORE","soft":0,"hard":0},{"type":"RLIMIT_FSIZE","soft":16777216,"hard":16777216}]},
        "mounts":[{"destination":"/proc","type":"proc","source":"proc","options":["ro","nosuid","nodev","noexec"]},
            {"destination":"/proc/sys","type":"bind","options":["bind","ro","nosuid","nodev","noexec"]}],
        "linux":{"namespaces":[{"type":"mount"},{"type":"pid"},{"type":"ipc"},{"type":"uts"},{"type":"cgroup"},{"type":"user"}],
            "uidMappings":[{"containerID":0,"hostID":0,"size":65536}],
            "gidMappings":[{"containerID":0,"hostID":0,"size":65536}],
            "cgroupsPath":payload,
            "resources":{"unified":crate::package_workload::limits::payload_oci_resources()},
            "readonlyPaths":[],
            "maskedPaths":["/proc/kcore","/proc/keys","/proc/timer_list","/proc/sysrq-trigger","/sys"],
            "seccomp":{"defaultAction":"SCMP_ACT_KILL_PROCESS","architectures":["SCMP_ARCH_X86_64"],
                "syscalls":[{"names":calls.split_whitespace().collect::<Vec<_>>(),"action":"SCMP_ACT_ALLOW"},
                    {"names":["clone"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":namespace_flags,"valueTwo":0,"op":"SCMP_CMP_MASKED_EQ"}]},
                    {"names":["clone3"],"action":"SCMP_ACT_ERRNO","errnoRet":38},
                    {"names":["keyctl"],"action":"SCMP_ACT_ERRNO","errnoRet":13},
                    {"names":["mount","unshare"],"action":"SCMP_ACT_ERRNO","errnoRet":1}]}}
    });
    let caps = json!([
        "CAP_CHOWN",
        "CAP_DAC_OVERRIDE",
        "CAP_FOWNER",
        "CAP_FSETID",
        "CAP_SETUID",
        "CAP_SETGID"
    ]);
    for set in ["bounding", "effective", "permitted"] {
        profile["process"]["capabilities"][set] = caps.clone();
    }
    for name in ["null", "zero", "random", "urandom"] {
        let device = format!("/dev/{name}");
        profile["mounts"].as_array_mut().unwrap().push(json!({"destination":device,"source":device,"type":"bind","options":["bind","rw","nosuid","noexec"]}));
    }
    Ok(profile)
}

#[cfg(test)]
#[path = "package_candidate_profile_bytes_tests.rs"]
mod byte_limit_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn root_and_program_cannot_select_host_or_ambiguous_paths() {
        for root in [
            "/",
            "relative",
            "/tmp/../etc",
            "/tmp//candidate",
            "/tmp/./candidate",
            "/tmp/candidate/",
            "/tmp/\nroot",
        ] {
            assert!(
                content(root, &["/usr/sbin/apk"], "/bound/payload").is_err(),
                "{root}"
            );
        }
        for exe in [
            "",
            "apk",
            "/",
            "/usr/../bin/apk",
            "/usr//bin/apk",
            "/usr/bin/apk\0",
        ] {
            assert!(content("/private/candidate", &[exe], "/bound/payload").is_err());
        }
    }
    #[test]
    fn argument_limits_fail_before_serialization() {
        assert!(content("/private/candidate", &[], "/bound/payload").is_err());
        assert!(content("/private/candidate", &["/bin/apk"; 65], "/bound/payload").is_err());
        let too_long = "a".repeat(4097);
        assert!(
            content(
                "/private/candidate",
                &["/bin/apk", &too_long],
                "/bound/payload"
            )
            .is_err()
        );
        let block = "a".repeat(4096);
        assert!(
            content(
                "/private/candidate",
                &["/bin/apk", &block, &block, &block, &block],
                "/bound/payload"
            )
            .is_err()
        );
        assert!(
            content(
                "/private/candidate",
                &["/bin/apk", "bad\0arg"],
                "/bound/payload"
            )
            .is_err()
        );
        let profile = content(
            "/private/candidate",
            &["/bin/apk", "--no-network", "add", "sample"],
            "/bound/payload",
        )
        .unwrap();
        assert_eq!(profile["mounts"][0]["destination"], "/proc");
        assert_eq!(
            profile["mounts"][0]["options"],
            json!(["ro", "nosuid", "nodev", "noexec"])
        );
        assert_eq!(profile["mounts"][1]["destination"], "/proc/sys");
        assert!(profile["mounts"][1].get("source").is_none());
        assert_eq!(
            profile["mounts"][1]["options"],
            json!(["bind", "ro", "nosuid", "nodev", "noexec"])
        );
        // No duplicate readonlyPaths; the product also verifies after exec.
        assert_eq!(profile["linux"]["readonlyPaths"], json!([]));
    }
    #[test]
    fn publication_editor_rejects_other_original_bytes_and_keeps_escaped_values() {
        let original=br#"{"root":{"path":"/private/candidate"},"annotations":{"existing":"quote\" newline\n"}}"#;
        let mut publication = Publication::from_bytes(original).unwrap();
        assert_eq!(publication.root().unwrap(), Path::new("/private/candidate"));
        publication.verify(original).unwrap();
        let other = br#"{"root":{"path":"/private/candidate"},"annotations":{}}"#;
        assert_eq!(
            publication.verify(other).unwrap_err().to_string(),
            "publication original profile differs"
        );
        let mut reference: Value = serde_json::from_slice(original).unwrap();
        for (key, value) in [
            ("input", "a\"\n"),
            ("runtime", "中文\\"),
            ("launcher", "last"),
        ] {
            reference["annotations"][key] = value.into();
            reference = serde_json::from_slice(&serde_json::to_vec(&reference).unwrap()).unwrap();
            publication.value["annotations"][key] = value.into();
            publication.verify(original).unwrap();
        }
        assert_eq!(
            serde_json::to_vec(&publication.value).unwrap(),
            serde_json::to_vec(&reference).unwrap()
        );
        assert_eq!(
            Publication::from_bytes(b"{").err().unwrap().kind(),
            io::ErrorKind::Other
        );
    }
}
