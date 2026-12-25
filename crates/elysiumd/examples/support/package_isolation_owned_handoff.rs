//! Disposable command-line adapter and negative probes for product handoff code.
use elysiumd::package_workload_handoff;
pub use package_workload_handoff::Handoff;
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    os::fd::{AsRawFd, BorrowedFd, FromRawFd},
};

pub struct Context(package_workload_handoff::Context);
impl std::ops::Deref for Context {
    type Target = package_workload_handoff::Context;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
// Mutation probes alone need borrowed copies after product admission. Raw
// inherited numbers never become File owners, even in the test adapter.
fn inherited(raw: &[String]) -> io::Result<[File; 4]> {
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu")
        || raw.len() != 4
    {
        return Err(io::Error::other("invalid ownership receiver"));
    }
    let fds = raw
        .iter()
        .map(|v| v.parse::<i32>().map_err(io::Error::other))
        .collect::<io::Result<Vec<_>>>()?;
    for (i, fd) in fds.iter().enumerate() {
        if *fd <= 2 || fds[..i].contains(fd) || unsafe { libc::fcntl(*fd, libc::F_GETFD) } < 0 {
            return Err(io::Error::other("invalid inherited ownership descriptor"));
        }
    }
    Ok(fds
        .into_iter()
        .map(|fd| {
            unsafe { BorrowedFd::borrow_raw(fd) }
                .try_clone_to_owned()
                .map(File::from)
        })
        .collect::<io::Result<Vec<_>>>()?
        .try_into()
        .unwrap())
}
impl Context {
    pub fn take_resources(&mut self) -> io::Result<elysiumd::package_candidate_resources::Request> {
        self.0.take_resources()
    }
    pub fn into_inner(self) -> package_workload_handoff::Context {
        self.0
    }
    pub fn receive(plan: &str, raw: &[String]) -> io::Result<Self> {
        if raw.len() == 12 {
            package_workload_handoff::Context::receive_resources_inherited(plan, raw).map(Self)
        } else {
            package_workload_handoff::Context::receive_inherited(plan, raw).map(Self)
        }
    }
    pub fn observer(plan: &str, raw: &[String]) -> io::Result<Self> {
        if raw.len() == 12 {
            package_workload_handoff::Context::observer_resources_inherited(plan, raw).map(Self)
        } else {
            package_workload_handoff::Context::observer_inherited(plan, raw).map(Self)
        }
    }
}
fn copies(files: &[File; 4]) -> io::Result<[File; 4]> {
    Ok([
        files[0].try_clone()?,
        files[1].try_clone()?,
        files[2].try_clone()?,
        files[3].try_clone()?,
    ])
}
fn altered(
    files: &[File; 4],
    change: impl FnOnce(&mut serde_json::Value),
) -> io::Result<[File; 4]> {
    let mut copied = copies(files)?;
    copied[0].seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    (&mut copied[0]).take(65537).read_to_end(&mut bytes)?;
    let mut envelope: serde_json::Value = serde_json::from_slice(&bytes)?;
    change(&mut envelope);
    let raw = unsafe {
        libc::memfd_create(
            c"elysium-test-handoff".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut file = unsafe { File::from_raw_fd(raw) };
    file.write_all(&serde_json::to_vec(&envelope)?)?;
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    if unsafe { libc::fcntl(raw, libc::F_ADD_SEALS, seals) } != 0 {
        return Err(io::Error::last_os_error());
    }
    copied[0] = file;
    Ok(copied)
}

pub fn probe(plan: &str, raw: &[String]) -> Result<serde_json::Value, String> {
    probe_inner(plan, raw).map_err(|e| e.to_string())
}
fn probe_inner(plan: &str, raw: &[String]) -> io::Result<serde_json::Value> {
    let context = package_workload_handoff::Context::receive_inherited(plan, raw)?;
    // These refusals must precede any role/transport read and must not consume
    // the originals needed by the admitted worker and the mutation probes.
    for invalid in [
        vec!["0".into(), raw[1].clone(), raw[2].clone(), raw[3].clone()],
        vec![
            format!("0{}", raw[0]),
            raw[1].clone(),
            raw[2].clone(),
            raw[3].clone(),
        ],
        vec![
            raw[0].clone(),
            raw[0].clone(),
            raw[2].clone(),
            raw[3].clone(),
        ],
        vec![
            raw[0].clone(),
            i32::MAX.to_string(),
            raw[2].clone(),
            raw[3].clone(),
        ],
    ] {
        if package_workload_handoff::Context::receive_inherited(plan, &invalid).is_ok() {
            return Err(io::Error::other(
                "invalid product inherited protocol accepted",
            ));
        }
    }
    let originals: Vec<i32> = raw.iter().map(|s| s.parse().unwrap()).collect();
    drop(package_workload_handoff::Context::receive_inherited(
        plan, raw,
    )?);
    if originals.iter().any(|fd| {
        let flags = unsafe { libc::fcntl(*fd, libc::F_GETFD) };
        flags < 0 || flags & libc::FD_CLOEXEC == 0
    }) {
        return Err(io::Error::other("product receiver lost original handles"));
    }
    let files = inherited(raw)?;
    let source = std::env::var_os("ELYSIUM_OWNED_BASELINE_SOURCE")
        .ok_or_else(|| io::Error::other("baseline source missing"))?;
    let source = std::path::Path::new(&source);
    context.verify_candidate_baseline(source)?;
    for field in ["manifestSha256", "planSha256"] {
        let changed = altered(&files, |v| {
            v["record"]["backup"][field] = serde_json::json!("f".repeat(64))
        })?;
        let refused = match package_workload_handoff::Context::receive(plan, changed) {
            Err(_) => true,
            Ok(other) => other.verify_candidate_baseline(source).is_err(),
        };
        if !refused {
            return Err(io::Error::other("wrong baseline accepted"));
        }
    }
    let extra = source.join("unexpected-candidate-entry");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&extra)?;
    let rejected = context.verify_candidate_baseline(source).is_err();
    drop(file);
    std::fs::remove_file(&extra)?;
    if !rejected {
        return Err(io::Error::other("extra candidate file accepted"));
    }
    context.verify_candidate_baseline(source)?;
    for field in ["bootId", "cgroupInode", "runId"] {
        let changed = altered(&files, |v| {
            let replacement = match field {
                "bootId" => serde_json::json!("01234567-89ab-cdef-0123-456789abcdef"),
                "cgroupInode" => serde_json::json!(v["workload"][field].as_u64().unwrap() + 1),
                _ => serde_json::json!("f".repeat(64)),
            };
            v["workload"][field] = replacement.clone();
            v["record"]["workload"][field] = replacement;
        })?;
        if package_workload_handoff::Context::receive(plan, changed).is_ok() {
            return Err(io::Error::other("wrong ownership accepted"));
        }
    }
    let mut swapped = copies(&files)?;
    swapped.swap(2, 3);
    if package_workload_handoff::Context::receive(plan, swapped).is_ok() {
        return Err(io::Error::other("swapped worker/payload pins accepted"));
    }
    let originals = files.each_ref().map(AsRawFd::as_raw_fd);
    drop(context);
    let _context = package_workload_handoff::Context::receive(plan, files)?;
    for fd in originals {
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC == 0 {
            return Err(io::Error::other("ownership descriptor would escape exec"));
        }
    }
    Ok(
        serde_json::json!({"planSha256":_context.plan().digest(),"payloadPath":_context.payload_path()?,
        "sealedOwnershipVerified":true,"wrongOwnershipRejected":true,"wrongBaselineRejected":true,
        "extraCandidateFileRejected":true,"handlesCloseOnExec":true,
        "productInheritedReceiverVerified":true,"inheritedSyntaxRejected":true,"originalHandlesRemainOpen":true,"canExecute":false}),
    )
}

// Parent remains outside the workload; its worker must survive local Context drop.
pub fn forward_probe(plan: &str, raw: &[String]) -> Result<serde_json::Value, String> {
    let context = Context::observer(plan, raw).map_err(|e| e.to_string())?;
    let source =
        std::env::var_os("ELYSIUM_OWNED_BASELINE_SOURCE").ok_or("baseline source missing")?;
    let mut command =
        std::process::Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    command
        .env_clear()
        .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
        .env("ELYSIUM_OWNED_BASELINE_SOURCE", source)
        .args(["--owned-handoff-probe", plan]);
    context
        .forward(&mut command, true)
        .map_err(|e| e.to_string())?;
    drop(context);
    // Encourage reuse of the closed original fd numbers before exec.
    let _pressure: Vec<_> = (0..16)
        .map(|_| File::open("/dev/null"))
        .collect::<io::Result<_>>()
        .map_err(|e| e.to_string())?;
    let output = elysiumd::package_command::capture(
        &mut command,
        65536,
        std::time::Duration::from_secs(8),
        false,
    )
    .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "forwarded worker failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let mut value: serde_json::Value =
        serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())?;
    value["commandOwnsForwardedHandles"] = serde_json::json!(true);
    Ok(value)
}

pub fn resource_refusals(plan: &str, raw: &[String]) -> io::Result<()> {
    if raw.len() != 12 {
        return Err(io::Error::other(
            "twelve resource ownership handles required",
        ));
    }
    let null = File::open("/dev/null")?;
    for case in 0..8 {
        let mut changed = raw.to_vec();
        match case {
            0 => changed[0] = "0".into(),
            1 => changed[0] = changed[1].clone(),
            2 => changed.swap(0, 1),
            3 => changed[0] = null.as_raw_fd().to_string(),
            4 => changed[1] = null.as_raw_fd().to_string(),
            6 => changed.swap(2, 3),
            _ => (),
        }
        if case == 7 {
            if package_workload_handoff::Context::receive_inherited(plan, &raw[8..]).is_ok() {
                return Err(io::Error::other(
                    "resource worker accepted transport downgrade",
                ));
            }
            continue;
        }
        let selected = if case == 5 {
            "0".repeat(64)
        } else {
            plan.into()
        };
        if package_workload_handoff::Context::receive_resources_inherited(&selected, &changed)
            .is_ok()
        {
            return Err(io::Error::other("changed service resources accepted"));
        }
    }
    Ok(())
}
