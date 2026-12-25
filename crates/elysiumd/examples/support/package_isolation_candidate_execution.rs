//! Actual ujail failure probes inside the disposable, owned candidate mount.
use elysiumd::{
    package_candidate_bundle::Bundle, package_candidate_profile, package_command::Failure,
    package_workload_handoff::Context,
};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{self, Read},
    path::Path,
    time::{Duration, Instant},
};

fn members(path: &Path) -> io::Result<String> {
    let mut text = String::new();
    File::open(path)?.take(4097).read_to_string(&mut text)?;
    if text.len() > 4096 {
        return Err(io::Error::other("excessive cgroup observation"));
    }
    Ok(text)
}
pub fn checkpoint(mode: &str, phase: &str) -> io::Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt, sync::OnceLock};
    static START: OnceLock<Instant> = OnceLock::new();
    let elapsed = START.get_or_init(Instant::now).elapsed().as_millis();
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(format!("/root/package-worker-{mode}.trace"))?;
    writeln!(file, "{elapsed} {phase}")
}
pub fn product_pid1(context: &Context) -> io::Result<bool> {
    use sha2::{Digest, Sha256};
    let expected = fs::read_to_string("/tmp/package-startup-elysiumd.sha256")?;
    let group = Path::new("/sys/fs/cgroup").join(context.payload_path()?.trim_start_matches('/'));
    let members = members(&group.join("cgroup.procs"))?;
    for pid in members.lines().take(65) {
        if pid.parse::<u32>().is_err() {
            return Err(io::Error::other("invalid payload PID"));
        }
        let observed = (|| -> io::Result<bool> {
            let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
            if status
                .lines()
                .find_map(|s| s.strip_prefix("NSpid:"))
                .and_then(|s| s.split_whitespace().last())
                != Some("1")
            {
                return Ok(false);
            }
            let mut bytes = Vec::new();
            File::open(format!("/proc/{pid}/exe"))?
                .take(8 * 1024 * 1024 + 1)
                .read_to_end(&mut bytes)?;
            Ok(bytes.len() <= 8 * 1024 * 1024
                && format!("{:x}", Sha256::digest(&bytes)) == expected.trim_end())
        })();
        match observed {
            Ok(true) => return Ok(true),
            Ok(false) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}
pub fn inputs(
    context: &Context,
    root: &Path,
    mode: &str,
) -> io::Result<elysiumd::package_candidate_inputs::Inputs> {
    use elysiumd::package_candidate_inputs::{Inputs, Spec};
    if mode == "install" || mode == "remove" {
        return elysiumd::package_candidate_materials::capture_inputs(root, context.plan());
    }
    let specs = match mode {
        // Fixed unsigned historical fixtures only, not a product trusted catalog.
        "upgrade" => vec![Spec {
            destination: "/upgrade-fixture/r2.apk".into(),
            bytes: fs::metadata(root.join("upgrade-fixture/r2.apk"))?.len(),
            sha256: "04139576e2f29663d3478e9cb215977d1be76c7e844cbc225d418789614d5465".into(),
        }],
        _ => return Err(io::Error::other("unknown input fixture")),
    };
    Inputs::capture(root, context.plan(), specs)
}
pub fn runtime_source() -> io::Result<(File, String)> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let open = |path: &str| {
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
    };
    let expected = open("/tmp/package-startup-elysiumd.sha256")?;
    let meta = expected.metadata()?;
    if !meta.is_file()
        || meta.len() != 65
        || meta.nlink() != 1
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o7777 != 0o600
    {
        return Err(io::Error::other("untrusted product runtime digest"));
    }
    let mut digest = String::new();
    expected.take(66).read_to_string(&mut digest)?;
    if digest.len() != 65 || !digest.ends_with('\n') {
        return Err(io::Error::other("invalid product runtime digest"));
    }
    let source = open("/tmp/package-startup-elysiumd")?;
    Ok((source, digest.trim_end().into()))
}
pub fn runtime(context: &Context) -> io::Result<elysiumd::package_candidate_runtime::Runtime> {
    let (source, digest) = runtime_source()?;
    elysiumd::package_candidate_runtime::Runtime::capture(
        &source,
        &digest,
        &context.plan().digest(),
    )
}
pub fn material_checks(
    context: &Context,
    root: &Path,
    mode: &str,
    resources: elysiumd::package_candidate_resources::Request,
) -> io::Result<(
    Value,
    Option<elysiumd::package_candidate_materials::Materials>,
)> {
    use elysiumd::package_candidate_materials::Materials;
    if mode == "upgrade" {
        if !elysiumd::package_candidate_materials::capture_inputs(root, context.plan())
            .err()
            .is_some_and(|e| e.to_string() == "candidate materials action not supported")
        {
            return Err(io::Error::other(
                "historical upgrade admitted as product materials",
            ));
        }
        return Ok((
            json!({"historicalUpgradeRefused":true,"canExecute":false}),
            None,
        ));
    }
    let (source, digest) = runtime_source()?;
    if Materials::capture(context, root, &source, &"0".repeat(64)).is_ok() {
        return Err(io::Error::other("materials accepted wrong runtime digest"));
    }
    let materials = Materials::capture_resources(context, root, resources)?;
    if !materials
        .validate(context, &root.join("wrong-materials-root"))
        .err()
        .is_some_and(|e| e.to_string() == "candidate materials identity differs")
    {
        return Err(io::Error::other("materials accepted changed root"));
    }
    let report = materials.report();
    if report.plan_sha256 != context.plan().digest()
        || report.runtime_sha256 != digest
        || report.runtime_bytes != source.metadata()?.len()
        || report.input_files
            != if mode == "remove" {
                1
            } else {
                context.plan().changes.len() + 7
            }
        || report.can_execute
        || report.transaction_finalized
    {
        return Err(io::Error::other(
            "materials report differs from original plan",
        ));
    }
    let checks = json!({"runtimeDigestRefused":true,"changedRootRefused":true,"originalPlanBound":true,"report":report,"canExecute":false});
    Ok((checks, Some(materials)))
}
pub fn precheck(context: &Context, image: &File, root: &Path) -> io::Result<Value> {
    use std::os::unix::fs::PermissionsExt;
    let invalid_path = bundle_path("owned-remove-wrong-image")?;
    if elysiumd::package_candidate_execution::Removal::publish(
        context,
        &File::open("/dev/null")?,
        root,
        inputs(context, root, "remove")?,
        runtime(context)?,
        &invalid_path,
    )
    .is_ok()
        || invalid_path.exists()
    {
        return Err(io::Error::other(
            "product removal accepted unrelated backing image",
        ));
    }
    let executor = elysiumd::package_candidate_execution::Removal::publish(
        context,
        image,
        root,
        inputs(context, root, "remove")?,
        runtime(context)?,
        &bundle_path("owned-remove-precheck")?,
    )?;
    let path = root.join("lib/apk/db/installed");
    let permissions = fs::metadata(&path)?.permissions();
    fs::set_permissions(
        &path,
        fs::Permissions::from_mode(permissions.mode() ^ 0o004),
    )?;
    let refused = executor.execute();
    fs::set_permissions(&path, permissions)?;
    if !refused
        .err()
        .is_some_and(|e| e.to_string() == "candidate differs from bound full-tree baseline")
    {
        return Err(io::Error::other(
            "product removal pre-spawn baseline refusal missing",
        ));
    }
    let diagnostic = executor.diagnostics()?;
    if diagnostic.phase != elysiumd::package_candidate_diagnostics::Phase::Prepared
        || !diagnostic.stdout.is_empty()
        || !diagnostic.stderr.is_empty()
        || !executor
            .execute()
            .err()
            .is_some_and(|e| e.to_string() == "candidate execution already attempted")
    {
        return Err(io::Error::other(
            "pre-spawn refusal executed or allowed a retry",
        ));
    }
    context.verify_candidate_baseline(root)?;
    Ok(
        json!({"wrongImageRefusedBeforePublication":true,"baselineRefusalBeforeSpawn":true,"attemptConsumed":true,"candidateUnchanged":true,"diagnosticsPhase":"prepared","canExecute":false}),
    )
}
pub fn verify(context: &Context, image: &File, root: &Path, mode: &str) -> io::Result<Value> {
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu") {
        return Err(io::Error::other("disposable candidate required"));
    }
    let payload = Path::new("/sys/fs/cgroup").join(context.payload_path()?.trim_start_matches('/'));
    let before_services = super::candidate::services().map_err(io::Error::other)?;
    let mut checks = Vec::new();
    for name in ["stdout", "stderr", "observer", "nonzero"] {
        context.verify()?;
        let attack = match mode {
            "install" => "/packages/base.adb",
            "upgrade" => "/upgrade-fixture/r2.apk",
            _ => "/plan.json",
        };
        let attack_script = format!(
            "for p in /plan.json {attack}; do (printf tamper >\"$p\") 2>/dev/null && exit 91; mv \"$p\" /tmp/replaced-input 2>/dev/null && exit 92; rm \"$p\" 2>/dev/null && exit 93; ln \"$p\" /tmp/alias-input 2>/dev/null && exit 94; done; printf sealed-inputs-protected; printf candidate-deliberate-exit >&2; exit 7"
        );
        let script = match name {
            "stdout" => {
                "/bin/busybox setsid /bin/sleep 30 >/dev/null 2>&1 & while :; do printf 0123456789abcdef; done"
            }
            "stderr" => {
                "/bin/busybox setsid /bin/sleep 30 >/dev/null 2>&1 & while :; do printf 0123456789abcdef >&2; done"
            }
            "observer" => "/bin/busybox setsid /bin/sleep 30 >/dev/null 2>&1 & exec /bin/sleep 30",
            _ => &attack_script,
        };
        let removal_checks = mode == "remove" && name == "nonzero";
        let install_checks = mode == "install" && name == "nonzero";
        let args = if removal_checks {
            vec!["/probe", "--candidate-removal-checks"]
        } else if install_checks {
            vec!["/probe", "--candidate-install-checks"]
        } else {
            vec!["/bin/sh", "-c", script]
        };
        let profile = package_candidate_profile::build_with_inputs(
            context,
            image,
            root,
            &args,
            inputs(context, root, mode)?,
        )?;
        let profile = if removal_checks || install_checks {
            profile.with_runtime(runtime(context)?)?
        } else {
            profile
        };
        let path = bundle_path(&format!("owned-{mode}-failure-{name}"))?;
        let bundle = Bundle::publish(profile, &path)?;
        let start = Instant::now();
        let mut live_payload = false;
        let output = bundle.execute_observed(|running| {
            if name == "observer" && running {
                context.verify()?;
                let observed_members = members(&payload.join("cgroup.procs"))?;
                if observed_members.lines().count() >= 2 {
                    use std::os::unix::fs::MetadataExt;
                    let worker = fs::metadata("/proc/self/ns/net")?;
                    for member in observed_members.lines() {
                        let pid = member.parse::<u32>().map_err(io::Error::other)?;
                        let network = match fs::metadata(format!("/proc/{pid}/ns/net")) {
                            Ok(value) => value,
                            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
                            Err(error) => return Err(error),
                        };
                        if (worker.dev(), worker.ino()) == (network.dev(), network.ino()) {
                            return Err(io::Error::other(
                                "candidate retained worker network namespace",
                            ));
                        }
                    }
                    live_payload = true;
                    return Err(io::Error::other("candidate-observer-rejection"));
                }
                if start.elapsed() > Duration::from_secs(5) {
                    return Err(io::Error::other("candidate live payload not observed"));
                }
            }
            Ok(())
        })?;
        let retained = bundle.diagnostics()?;
        let (out, err) = match &output {
            Ok(value) => (&value.stdout, &value.stderr),
            Err(value) => (&value.stdout, &value.stderr),
        };
        if retained.phase != elysiumd::package_candidate_diagnostics::Phase::PayloadStopped
            || &retained.stdout != out
            || &retained.stderr != err
        {
            return Err(io::Error::other(
                "candidate diagnostics differ from captured bytes",
            ));
        }
        match name {
            "stdout" | "stderr" => {
                let error = output.expect_err("flood must fail");
                if !matches!(error.failure, Failure::OutputLimit)
                    || error.stdout.len() > 128 * 1024
                    || error.stderr.len() > 128 * 1024
                    || if name == "stdout" {
                        error.stdout.len()
                    } else {
                        error.stderr.len()
                    } != 128 * 1024
                {
                    return Err(io::Error::other(format!(
                        "candidate {name} flood not bounded: {:?}; stdout={}; stderr={}; stderr-prefix={:?}",
                        error.failure,
                        error.stdout.len(),
                        error.stderr.len(),
                        String::from_utf8_lossy(&error.stderr[..error.stderr.len().min(512)])
                    )));
                }
            }
            "observer" => {
                let error = output.expect_err("observer must fail");
                if !live_payload
                    || !matches!(error.failure,Failure::Io(ref e) if e.to_string()=="candidate-observer-rejection")
                {
                    return Err(io::Error::other("candidate observer failure not preserved"));
                }
            }
            _ => {
                let output = output.map_err(io::Error::other)?;
                if output.status.code() != Some(7)
                    || !String::from_utf8_lossy(&output.stdout).contains("sealed-inputs-protected")
                    || (removal_checks
                        && !String::from_utf8_lossy(&output.stdout)
                            .contains("product-removal-checks-protected"))
                    || (install_checks
                        && !String::from_utf8_lossy(&output.stdout)
                            .contains("product-install-checks-protected"))
                    || !String::from_utf8_lossy(&output.stderr)
                        .contains("candidate-deliberate-exit")
                {
                    return Err(io::Error::other(format!(
                        "candidate input protection or exit differs: code={:?}, stdout={:?}, stderr={:?}",
                        output.status.code(),
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    )));
                }
            }
        }
        context.verify()?;
        if !members(&payload.join("cgroup.events"))?
            .lines()
            .any(|line| line == "populated 0")
            || !members(&payload.join("cgroup.procs"))?.trim().is_empty()
        {
            return Err(io::Error::other("candidate failure left payload running"));
        }
        if super::candidate::services().map_err(io::Error::other)? != before_services {
            return Err(io::Error::other(
                "candidate failure changed host procd services",
            ));
        }
        bundle.validate()?;
        if bundle.execute().is_ok() {
            return Err(io::Error::other("failed candidate publication replayed"));
        }
        if !fs::metadata(path.join("config.json"))?.is_file() {
            return Err(io::Error::other("failure evidence disappeared"));
        }
        checks.push(name);
    }
    Ok(
        json!({"checks":checks,"originalPayloadEmpty":true,"hostServicesUnchanged":true,"privateNetworkVerified":true,"diagnosticsRetained":true,"replayRefused":true,"sealedInputsProtected":true,"productRemovalEntryChecks":mode=="remove","productInstallEntryChecks":mode=="install","canExecute":false}),
    )
}

// Fixture-owned persistent publication root, never inside the candidate tree.
pub fn bundle_path(name: &str) -> io::Result<std::path::PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let root = Path::new("/root/package-candidate-bundles");
    match fs::DirBuilder::new().mode(0o700).create(root) {
        Ok(()) => File::open("/root")?.sync_all()?,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    Ok(root.join(name))
}
pub fn diagnostics(mode: &str) -> Result<Value, String> {
    diagnostics_inner(mode).map_err(|e| e.to_string())
}
fn diagnostics_inner(mode: &str) -> io::Result<Value> {
    use elysiumd::package_candidate_diagnostics::{self, Phase};
    use sha2::{Digest, Sha256};
    if std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() != Ok("disposable-qemu")
        || !["install", "upgrade", "remove"].contains(&mode)
    {
        return Err(io::Error::other("invalid diagnostics fixture request"));
    }
    if let Some(report) = super::product_entry::diagnostics(mode)? {
        return Ok(report);
    }
    let mut reports = serde_json::Map::new();
    let mut suffixes = vec![
        "failure-stdout",
        "failure-stderr",
        "failure-observer",
        "failure-nonzero",
        "bundle",
    ];
    if mode == "remove" {
        suffixes.push("precheck");
    }
    for suffix in suffixes {
        let path =
            Path::new("/root/package-candidate-bundles").join(format!("owned-{mode}-{suffix}"));
        let mut config = Vec::new();
        File::open(path.join("config.json"))?
            .take(65537)
            .read_to_end(&mut config)?;
        if config.len() > 65536 {
            return Err(io::Error::other("excessive diagnostics configuration"));
        }
        let hash = format!("{:x}", Sha256::digest(&config));
        let report = package_candidate_diagnostics::read(&path, &hash)?;
        if (suffix == "precheck" && report.phase != Phase::Prepared)
            || (suffix != "bundle" && suffix != "precheck" && report.phase != Phase::PayloadStopped)
        {
            return Err(io::Error::other("failure diagnostics incomplete"));
        }
        let mut bytes = Vec::new();
        File::open(path.join("diagnostics.bin"))?
            .take(2 * 1024 * 1024)
            .read_to_end(&mut bytes)?;
        reports.insert(suffix.into(),json!({"configurationSha256":hash,"diagnosticsSha256":format!("{:x}",Sha256::digest(&bytes)),"phase":report.phase,"outcome":report.outcome,"stdoutBytes":report.stdout.len(),"stderrBytes":report.stderr.len()}));
    }
    Ok(json!({"scope":"disposableCandidateDiagnosticsOnly","reports":reports,"canExecute":false}))
}

// PID1 fixture observer only; native command selection belongs to the product.
pub fn product_command() -> Result<std::process::Command, String> {
    use std::process::Command;
    let before = super::candidate::hashes("/")?;
    let runner = "/candidate-apk-runner";
    for name in [
        "apk",
        "libc.so",
        "libmbedcrypto.so.16",
        "libz.so.1",
        "libgcc_s.so.1",
        "busybox",
    ] {
        let path = format!("/candidate-apk-tools/{name}");
        let original = fs::read(&path).map_err(|e| e.to_string())?;
        if fs::write(&path, b"tamper")
            .err()
            .and_then(|e| e.raw_os_error())
            != Some(libc::EROFS)
            || fs::rename(&path, "/candidate-apk-tools/replaced").is_ok()
            || fs::remove_file(&path).is_ok()
            || fs::hard_link(&path, "/candidate-apk-tools/alias").is_ok()
            || fs::read(&path).map_err(|e| e.to_string())? != original
        {
            return Err("candidate native APK closure was writable or replaceable".into());
        }
    }
    let original = fs::read(runner).map_err(|e| e.to_string())?;
    if fs::write(runner, b"tamper").is_ok()
        || fs::rename(runner, "/tmp/replaced-runtime").is_ok()
        || fs::remove_file(runner).is_ok()
        || fs::hard_link(runner, "/tmp/aliased-runtime").is_ok()
        || fs::read(runner).map_err(|e| e.to_string())? != original
    {
        return Err("candidate product runtime was writable or replaceable".into());
    }
    for inherited in [false, true] {
        let source = fs::File::open("/dev/null").map_err(|e| e.to_string())?;
        let mut rejected = Command::new("/candidate-apk-runner");
        rejected
            .arg("--package-candidate-apk")
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .env("IPKG_INSTROOT", "/");
        // A pre_exec callback switches Rust's spawn path to a fork/error
        // channel that is outside this candidate's reviewed syscall set.
        // Duplicate in the single-threaded observer instead; RAII closes
        // its copy after the bounded child call, without widening seccomp.
        let inherited_fd = if inherited {
            use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
            let fd = unsafe { libc::fcntl(source.as_raw_fd(), libc::F_DUPFD, 800) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            if fd.as_raw_fd() != 800 {
                return Err("candidate test descriptor 800 already occupied".into());
            }
            Some(fd)
        } else {
            rejected.arg("unexpected");
            None
        };
        let output =
            elysiumd::package_command::capture(&mut rejected, 4096, Duration::from_secs(5), false)
                .map_err(|e| e.to_string())?;
        drop(inherited_fd);
        let expected = if inherited {
            "unexpected candidate APK descriptor"
        } else {
            "internal protocol required"
        };
        if output.status.code() != Some(2)
            || !output.stdout.is_empty()
            || !String::from_utf8_lossy(&output.stderr).contains(expected)
            || super::candidate::hashes("/")? != before
        {
            return Err(format!(
                "product APK refusal did not preserve state: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
    }
    let mut command = Command::new("/candidate-apk-runner");
    command
        .arg("--package-candidate-apk")
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("IPKG_INSTROOT", "/");
    Ok(command)
}
