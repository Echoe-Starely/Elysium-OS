//! Internal frozen APK payload, after the trusted launcher has admitted a candidate.
//! This checks misuse and confines command selection; it grants no authority,
//! journal success, service activation or active-system recovery.
use crate::{
    package_artifacts,
    package_candidate_state::CandidateState,
    package_command::{self, CaptureError},
    package_preflight::{self, Action},
    package_transaction::{ChangeAction, Plan},
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{FileTypeExt, OpenOptionsExt},
    path::Path,
    process::{Command, Output},
    time::Duration,
};

const CAPABILITIES: u64 = 0xdb;
const OUTPUT: usize = 128 * 1024;
fn invalid(message: &str) -> io::Error {
    io::Error::other(message)
}
fn text(path: &str) -> io::Result<String> {
    use std::os::unix::fs::OpenOptionsExt;
    // proc status reports st_size=0 while generating content on read. Keep a
    // strict read bound, without applying the regular-artifact size equality.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let mut bytes = Vec::new();
    file.take(16385).read_to_end(&mut bytes)?;
    if bytes.len() > 16384 {
        return Err(invalid("candidate status exceeds limit"));
    }
    String::from_utf8(bytes).map_err(io::Error::other)
}
fn status(value: &str) -> io::Result<()> {
    for (name, expected) in [
        ("CapInh:", 0),
        ("CapPrm:", CAPABILITIES),
        ("CapEff:", CAPABILITIES),
        ("CapBnd:", CAPABILITIES),
        ("CapAmb:", 0),
    ] {
        let values = value
            .lines()
            .filter_map(|line| line.strip_prefix(name))
            .collect::<Vec<_>>();
        if values.len() != 1 || u64::from_str_radix(values[0].trim(), 16).ok() != Some(expected) {
            return Err(invalid("candidate APK capabilities differ"));
        }
    }
    Ok(())
}
fn filesystem(path: &str, flags: u64) -> io::Result<u64> {
    let name = std::ffi::CString::new(path).map_err(io::Error::other)?;
    let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(name.as_ptr(), &mut stats) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if stats.f_flag & flags != flags {
        return Err(invalid(&format!(
            "candidate APK mount protection missing: {path} flags={:#x} required={flags:#x}",
            stats.f_flag
        )));
    }
    Ok(stats.f_flag)
}
fn descriptors() -> io::Result<()> {
    struct Directory(*mut libc::DIR);
    impl Drop for Directory {
        fn drop(&mut self) {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let pointer = unsafe { libc::opendir(c"/proc/self/fd".as_ptr()) };
    if pointer.is_null() {
        return Err(io::Error::last_os_error());
    }
    let directory = Directory(pointer);
    let own = unsafe { libc::dirfd(directory.0) };
    for _ in 0..1025 {
        unsafe {
            *libc::__errno_location() = 0;
        }
        let entry = unsafe { libc::readdir(directory.0) };
        if entry.is_null() {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(0) {
                Ok(())
            } else {
                Err(error)
            };
        }
        let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        let fd = std::str::from_utf8(name)
            .map_err(io::Error::other)?
            .parse::<i32>()
            .map_err(io::Error::other)?;
        if fd > 2 && fd != own {
            return Err(invalid("unexpected candidate APK descriptor"));
        }
    }
    Err(invalid("excessive candidate APK descriptor entries"))
}
/// This is a payload shape check, not proof of admission. Only the owning
/// coordinator/worker may select the root, supply inputs and invoke this path.
fn context() -> io::Result<()> {
    if unsafe { libc::geteuid() } != 0
        || std::env::var("IPKG_INSTROOT").as_deref() != Ok("/")
        || unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } != 1
        || unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) } != 2
    {
        return Err(invalid("internal isolated candidate APK context required"));
    }
    descriptors()?;
    status(&text("/proc/self/status")?)?;
    status(&text("/proc/1/status")?)?;
    let protected = libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV | libc::ST_NOEXEC;
    for path in ["/proc", "/proc/sys", "/plan.json"] {
        filesystem(path, protected)?;
    }
    filesystem("/", libc::ST_NOSUID | libc::ST_NODEV)?;
    for path in crate::package_candidate_native::ANCHORS {
        let readonly = filesystem(path, libc::ST_NOSUID | libc::ST_NODEV)? & libc::ST_RDONLY != 0;
        if readonly != (path == crate::package_candidate_shell::FUNCTION_DIRECTORY)
            || !std::fs::metadata(path)?.is_dir()
        {
            return Err(invalid("candidate ancestor directory protection differs"));
        }
    }
    filesystem(
        crate::package_candidate_runtime::DESTINATION,
        libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV,
    )?;
    for path in [
        crate::package_candidate_native::DESTINATION,
        crate::package_candidate_native::LOADER,
        crate::package_candidate_native::APK,
        "/bin/busybox",
        "/lib/libc.so",
        "/lib/libgcc_s.so.1",
        "/etc/apk/commit_hooks.d",
        "/lib/apk/commit_hooks.d",
    ] {
        filesystem(path, libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV)?;
    }
    for (path, _) in crate::package_candidate_shell::SOURCES {
        filesystem(path, libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV)?;
    }
    filesystem(
        crate::package_candidate_shell::FUNCTION_SNAPSHOT,
        libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV,
    )?;
    for path in [
        crate::package_candidate_script_exec::DESTINATION,
        crate::package_candidate_script_exec::LEGACY_DESTINATION,
    ] {
        filesystem(path, protected)?;
    }
    for path in [
        crate::package_candidate_script_policy::INIT_DESTINATION,
        "/i/o",
        "/i/t",
    ] {
        filesystem(path, protected)?;
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(path)?;
        if !m.is_dir() || m.mode() & 0o7777 != 0o500 || m.uid() != 0 || m.gid() != 0 {
            return Err(invalid("candidate init alias protection differs"));
        }
    }
    crate::package_candidate_script_exec::verify_mounted()?;
    crate::package_candidate_shell::verify_mounted()?;
    crate::package_candidate_selectors::verify_mounted()
}
fn arguments(plan: &Plan) -> io::Result<Vec<String>> {
    plan.validate().map_err(invalid)?;
    if plan.action == Action::Remove {
        // Limit this internal path to the frozen package/version identities.
        // Reuse catalog selection with old versions, without reading artifacts
        // or admitting any install/upgrade mixed into a removal transaction.
        if plan
            .changes
            .iter()
            .any(|c| c.action != ChangeAction::Remove)
            || !plan.changes.iter().any(|c| c.package == plan.package)
        {
            return Err(invalid("candidate APK removal plan not supported"));
        }
        let mut frozen = plan.clone();
        frozen.action = Action::Install;
        for change in &mut frozen.changes {
            change.action = ChangeAction::Install;
            change.to_version = change.from_version.take();
        }
        package_artifacts::artifacts_for(&frozen).map_err(invalid)?;
        return Ok([
            "--no-network",
            "--preserve-env",
            "--no-cache",
            "--no-logfile",
            "--no-progress",
            "--repositories-file",
            "/dev/null",
            "del",
            "--",
            &plan.package,
        ]
        .map(str::to_owned)
        .to_vec());
    }
    match plan.action {
        Action::Install
            if plan
                .changes
                .iter()
                .all(|c| c.action == ChangeAction::Install) => {}
        Action::Upgrade
            if plan
                .changes
                .iter()
                .all(|c| matches!(c.action, ChangeAction::Install | ChangeAction::Upgrade))
                && plan
                    .changes
                    .iter()
                    .any(|c| c.package == plan.package && c.action == ChangeAction::Upgrade) => {}
        _ => return Err(invalid("candidate APK action not supported")),
    }
    let artifacts = package_artifacts::artifacts_for(plan).map_err(invalid)?;
    let target = artifacts
        .iter()
        .find(|a| a.name == plan.package)
        .ok_or_else(|| invalid("candidate APK target missing"))?;
    let mut args = [
        "--no-network",
        "--preserve-env",
        "--no-cache",
        "--no-logfile",
        "--no-progress",
        "--repositories-file",
        "/dev/null",
        "--keys-dir",
        "/packages/keys",
    ]
    .map(str::to_owned)
    .to_vec();
    for repository in ["target", "kmods", "base", "packages", "routing"] {
        args.extend(["--repository".into(), format!("/packages/{repository}.adb")]);
    }
    args.push("add".into());
    if plan.action == Action::Upgrade {
        args.push("--upgrade".into());
    }
    args.extend(["--".into(), format!("{}={}", target.name, target.version)]);
    Ok(args)
}
pub(crate) fn validate_removal(plan: &Plan) -> io::Result<()> {
    if plan.action != Action::Remove {
        return Err(invalid("candidate removal action required"));
    }
    arguments(plan).map(|_| ())
}
pub(crate) fn validate_install(plan: &Plan) -> io::Result<()> {
    if plan.action != Action::Install {
        return Err(invalid("candidate install action required"));
    }
    arguments(plan).map(|_| ())
}
pub(crate) fn validate_upgrade(plan: &Plan) -> io::Result<()> {
    if plan.action != Action::Upgrade {
        return Err(invalid("candidate upgrade action required"));
    }
    arguments(plan).map(|_| ())
}
/// Signed additions/forward upgrades only; not removal or downgrade preparation.
pub(crate) fn validate_update(plan: &Plan) -> io::Result<()> {
    match plan.action {
        Action::Install => validate_install(plan),
        Action::Upgrade => validate_upgrade(plan),
        _ => Err(invalid("candidate APK update action not supported")),
    }
}
fn verify_inputs(plan: &Plan) -> io::Result<()> {
    if plan.action == Action::Remove {
        // Removal uses installed metadata and scripts, not repository inputs.
        // Their identity is bound by preparation and checked around simulation.
        return Ok(());
    }
    filesystem(
        "/packages",
        libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV | libc::ST_NOEXEC,
    )?;
    let mut specs = package_artifacts::candidate_input_specs(plan).map_err(invalid)?;
    specs.push(crate::package_candidate_inputs::Spec {
        destination: "/packages/keys/openwrt-25.12.pem".into(),
        bytes: 0,
        sha256: "27d61d827d64ccf2f46dce5f52aec6279404d4a00686dafb22f52f3b4ee675f8".into(),
    });
    for spec in specs {
        let bytes = package_preflight::read_regular(
            Path::new(&spec.destination),
            if spec.bytes == 0 { 16384 } else { spec.bytes },
        )
        .map_err(invalid)?;
        if (spec.bytes != 0 && bytes.len() as u64 != spec.bytes)
            || format!("{:x}", Sha256::digest(&bytes)) != spec.sha256
        {
            return Err(invalid("candidate APK input digest differs"));
        }
    }
    Ok(())
}
fn simulation(plan: &Plan, output: &str) -> io::Result<()> {
    // Validate the exact action-specific frozen recipe before considering output.
    arguments(plan)?;
    let changes = package_preflight::parse_changes(output).map_err(invalid)?;
    let expected = plan
        .changes
        .iter()
        .map(|c| {
            (
                c.package.as_str(),
                (
                    match c.action {
                        ChangeAction::Install => "install",
                        ChangeAction::Upgrade => "upgrade",
                        ChangeAction::Remove => "remove",
                        ChangeAction::Downgrade => "downgrade",
                    },
                    c.from_version.as_deref(),
                    c.to_version.as_deref(),
                ),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let actual = changes
        .iter()
        .map(|c| {
            (
                c.package.as_str(),
                (c.action, c.from_version.as_deref(), c.to_version.as_deref()),
            )
        })
        .collect::<BTreeMap<_, _>>();
    if actual != expected {
        return Err(invalid("candidate APK solver differs from bound plan"));
    }
    Ok(())
}
fn command(args: &[String]) -> Command {
    // Execute the sealed musl loader explicitly: the ELF's original PT_INTERP
    // and the candidate's symlinks/search configuration cannot select a loader.
    let mut command = Command::new(crate::package_candidate_native::LOADER);
    command
        .args([
            "--library-path",
            crate::package_candidate_native::DESTINATION,
            crate::package_candidate_native::APK,
        ])
        .args(args)
        .current_dir("/")
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env(
            "LD_LIBRARY_PATH",
            crate::package_candidate_native::DESTINATION,
        )
        .env("IPKG_INSTROOT", "/");
    command
}
fn output_pipe(descriptor: u8) -> io::Result<File> {
    // Reopening the own proc descriptor creates a separate open description:
    // O_NONBLOCK must not alter the launcher's inherited stdout/stderr flags.
    let file = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(format!("/proc/self/fd/{descriptor}"))?;
    if !file.metadata()?.file_type().is_fifo() {
        return Err(invalid("candidate APK output pipe required"));
    }
    Ok(file)
}
/// The caller prints bounded raw diagnostics. Exit zero is only native APK
/// completion; the independent outer supervisor must stop and assess all effects.
pub fn execute() -> io::Result<Result<Output, CaptureError>> {
    context()?;
    let bytes = package_preflight::read_regular(Path::new("/plan.json"), 65536).map_err(invalid)?;
    let plan: Plan = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    let args = arguments(&plan)?;
    verify_inputs(&plan)?;
    let version = package_command::capture(
        &mut command(&["--version".into()]),
        OUTPUT,
        Duration::from_secs(5),
        false,
    )
    .map_err(io::Error::other)?;
    if !version.status.success()
        || !version.stderr.is_empty()
        || !version.stdout.starts_with(b"apk-tools 3.0.5,")
    {
        return Err(invalid("unsupported candidate APK version"));
    }
    let before = CandidateState::capture(Path::new("/"))?;
    let mut simulated = args.clone();
    simulated.insert(0, "--simulate".into());
    let result = package_command::capture(
        &mut command(&simulated),
        OUTPUT,
        Duration::from_secs(30),
        false,
    )
    .map_err(io::Error::other)?;
    if !result.status.success() || !result.stderr.is_empty() {
        return Err(invalid("candidate APK simulation rejected"));
    }
    simulation(
        &plan,
        std::str::from_utf8(&result.stdout).map_err(io::Error::other)?,
    )?;
    if !before.same_state(&CandidateState::capture(Path::new("/"))?) {
        return Err(invalid("candidate changed during APK simulation"));
    }
    verify_inputs(&plan)?;
    let mut stdout = output_pipe(1)?;
    let mut stderr = output_pipe(2)?;
    crate::package_candidate_script_seals::admit_write(|| {
        package_command::capture_forwarded(
            &mut command(&args),
            OUTPUT,
            Duration::from_secs(30),
            |stream, bytes| {
                let result = match stream {
                    package_command::Stream::Stdout => stdout.write(bytes),
                    package_command::Stream::Stderr => stderr.write(bytes),
                };
                match result {
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) =>
                    {
                        Ok(0)
                    }
                    other => other,
                }
            },
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    // A fixed private write recipe keeps output supervision while avoiding a
    // second logfile inside the candidate. Never admit a caller-selected path.
    fn private_log_option(args: &[String], action: &str) {
        let positions = args
            .iter()
            .enumerate()
            .filter_map(|(i, arg)| (arg == "--no-logfile").then_some(i))
            .collect::<Vec<_>>();
        assert_eq!(positions.len(), 1);
        let action_position = args.iter().position(|arg| arg == action).unwrap();
        assert!(positions[0] < action_position);
        assert!(!args.iter().any(|arg| arg.starts_with("--logfile=")));
    }
    fn upgrade() -> Plan {
        serde_json::from_value(serde_json::json!({"action":"upgrade","package":"rpcd","beforeFingerprint":"a".repeat(64),"changes":[{"action":"upgrade","package":"rpcd","fromVersion":"2026.06.04~28faf640-r1","toVersion":"2026.07.19~e37ed9d8-r1"}]})).unwrap()
    }
    #[test]
    fn signed_upgrade_recipe_preserves_offline_trust_and_refuses_unsigned_or_reverse_changes() {
        let p = upgrade();
        let args = arguments(&p).unwrap();
        private_log_option(&args, "add");
        assert_eq!(
            &args[args.len() - 4..],
            ["add", "--upgrade", "--", "rpcd=2026.07.19~e37ed9d8-r1"]
        );
        for forbidden in [
            "--allow-untrusted",
            "--force-non-repository",
            "--no-scripts",
            "--no-commit-hooks",
        ] {
            assert!(!args.iter().any(|a| a == forbidden));
        }
        let mut bad = p.clone();
        bad.changes[0].action = ChangeAction::Downgrade;
        assert!(validate_upgrade(&bad).is_err());
        bad = p.clone();
        bad.changes.push(plan().changes.remove(0));
        assert!(validate_upgrade(&bad).is_ok());
        bad.changes[1].action = ChangeAction::Remove;
        bad.changes[1].from_version = bad.changes[1].to_version.take();
        assert!(validate_upgrade(&bad).is_err());
        bad = p;
        bad.package = "elysiumd".into();
        bad.changes[0].package = "elysiumd".into();
        bad.changes[0].from_version = Some("0.1.0-r1".into());
        bad.changes[0].to_version = Some("0.1.0-r2".into());
        assert!(validate_upgrade(&bad).is_err());
    }
    #[test]
    fn upgrade_solver_matches_actions_and_versions_for_every_dependency() {
        let mut p = upgrade();
        p.changes.push(plan().changes.remove(0));
        let output = "(1/2) Upgrading rpcd (2026.06.04~28faf640-r1 -> 2026.07.19~e37ed9d8-r1)\n(2/2) Installing mwan3 (2.12.0-r3)\nOK: 1 MiB in 2 packages\n";
        assert!(simulation(&p, output).is_ok());
        for bad in [
            output.replace("Upgrading", "Downgrading"),
            output.replace("28faf640-r1", "28faf640-r2"),
            output.replace("2.12.0-r3", "2.12.0-r2"),
            output.replace("(2/2) Installing mwan3 (2.12.0-r3)\n", ""),
            format!("{output}WARNING: ignored\n"),
        ] {
            assert!(simulation(&p, &bad).is_err(), "{bad}");
        }
    }
    fn plan() -> Plan {
        serde_json::from_value(serde_json::json!({"action":"install","package":"mwan3","beforeFingerprint":"a".repeat(64),"changes":[{"action":"install","package":"mwan3","fromVersion":null,"toVersion":"2.12.0-r3"}]})).unwrap()
    }
    #[test]
    fn fixed_recipe_has_only_frozen_target_and_offline_signed_repositories() {
        let args = arguments(&plan()).unwrap();
        private_log_option(&args, "add");
        assert_eq!(&args[args.len() - 3..], ["add", "--", "mwan3=2.12.0-r3"]);
        assert!(args.contains(&"--no-network".into()));
        assert_eq!(
            args.iter().filter(|a| a.as_str() == "--repository").count(),
            5
        );
        for forbidden in [
            "--allow-untrusted",
            "--no-scripts",
            "--no-commit-hooks",
            "--root",
        ] {
            assert!(!args.contains(&forbidden.into()));
        }
        let mut p = plan();
        p.action = Action::Upgrade;
        assert!(arguments(&p).is_err());
        p = plan();
        p.changes[0].to_version = Some("unfrozen".into());
        assert!(arguments(&p).is_err());
        p = plan();
        p.package = "other".into();
        assert!(arguments(&p).is_err());
    }
    #[test]
    fn solver_must_match_every_bound_change_before_native_write() {
        let p = plan();
        assert!(
            simulation(
                &p,
                "(1/1) Installing mwan3 (2.12.0-r3)\nOK: 1 MiB in 1 packages\n"
            )
            .is_ok()
        );
        for output in [
            "OK: 1 MiB in 1 packages\n",
            "(1/1) Installing mwan3 (0.0-r1)\nOK: 1 MiB in 1 packages\n",
            "(1/1) Purging mwan3 (2.12.0-r3)\nOK: 1 MiB in 1 packages\n",
            "(1/2) Installing mwan3 (2.12.0-r3)\n(2/2) Installing unexpected (1-r1)\nOK: 1 MiB in 2 packages\n",
        ] {
            assert!(simulation(&p, output).is_err());
        }
    }
    fn removal() -> Plan {
        let mut plan = plan();
        plan.action = Action::Remove;
        for change in &mut plan.changes {
            change.action = ChangeAction::Remove;
            change.from_version = change.to_version.take();
        }
        plan
    }
    #[test]
    fn removal_recipe_is_offline_without_repository_or_artifact_inputs() {
        let plan = removal();
        private_log_option(&arguments(&plan).unwrap(), "del");
        assert_eq!(
            arguments(&plan).unwrap(),
            [
                "--no-network",
                "--preserve-env",
                "--no-cache",
                "--no-logfile",
                "--no-progress",
                "--repositories-file",
                "/dev/null",
                "del",
                "--",
                "mwan3"
            ]
        );
        // No APK files, public key, or repository mount is needed for deletion.
        verify_inputs(&plan).unwrap();
    }
    #[test]
    fn removal_refuses_unfrozen_versions_missing_target_and_mixed_changes() {
        let mut p = removal();
        p.changes[0].from_version = Some("unfrozen".into());
        assert!(arguments(&p).is_err());
        p = removal();
        p.package = "other".into();
        assert!(arguments(&p).is_err());
        p = removal();
        p.changes.push(plan().changes.remove(0));
        p.changes[1].package = "ip-tiny".into();
        p.changes[1].to_version = Some("6.18.0-r2".into());
        assert!(arguments(&p).is_err());
        p = removal();
        p.changes[0].package = "unknown".into();
        p.package = "unknown".into();
        assert!(arguments(&p).is_err());
        p = removal();
        p.action = Action::Upgrade;
        assert!(arguments(&p).is_err());
    }
    #[test]
    fn removal_solver_refuses_wrong_versions_additions_duplicates_and_trailers() {
        let p = removal();
        assert!(
            simulation(
                &p,
                "(1/1) Purging mwan3 (2.12.0-r3)\nOK: 1 MiB in 1 packages\n"
            )
            .is_ok()
        );
        for output in [
            "OK: 1 MiB in 1 packages\n",
            "(1/1) Purging mwan3 (2.12.0-r2)\nOK: 1 MiB in 1 packages\n",
            "(1/1) Installing mwan3 (2.12.0-r3)\nOK: 1 MiB in 1 packages\n",
            "(1/2) Purging mwan3 (2.12.0-r3)\n(2/2) Purging unknown (1-r1)\nOK: 1 MiB in 1 packages\n",
            "(1/2) Purging mwan3 (2.12.0-r3)\n(2/2) Purging mwan3 (2.12.0-r3)\nOK: 1 MiB in 1 packages\n",
            "(1/1) Purging mwan3 (2.12.0-r3)\nOK: 1 MiB in 1 packages\nWARNING: extra\n",
            "(1/1) Purging mwan3 (2.12.0-r3)\n",
        ] {
            assert!(simulation(&p, output).is_err(), "{output}");
        }
    }
    #[test]
    fn capability_shape_rejects_missing_duplicate_and_privileged_fields() {
        assert!(text("/proc/self/status").unwrap().contains("CapBnd:"));
        let valid = "CapInh:\t0\nCapPrm:\tdb\nCapEff:\tdb\nCapBnd:\tdb\nCapAmb:\t0\n";
        assert!(status(valid).is_ok());
        assert!(status(&valid.replace("CapEff:\tdb", "CapEff:\t2000db")).is_err());
        assert!(status(&format!("{valid}CapEff:\tdb\n")).is_err());
        assert!(status(&valid.replace("CapAmb:\t0\n", "")).is_err());
    }
    #[test]
    fn ordinary_process_is_refused_before_any_apk_command() {
        assert!(execute().is_err());
    }
}
