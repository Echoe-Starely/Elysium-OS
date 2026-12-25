//! Offline APK simulation against a compiled-in catalog. No package mutation path exists.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs, io::Read, path::Path, sync::Mutex};
#[cfg(target_os = "linux")]
use std::{process::Command, time::Duration};

const CATALOG: &str =
    include_str!("../../../platform/openwrt/profiles/multi-uplink-artifacts.json");
const CATALOG_ROOT: &str = "/var/lib/elysium/package-catalog";
#[cfg(target_os = "linux")]
const MAX_OUTPUT: usize = 256 * 1024;
static PREFLIGHT: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Action {
    Install,
    Upgrade,
    Remove,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Intent {
    pub action: Action,
    pub package: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Change {
    pub action: &'static str,
    pub package: String,
    pub from_version: Option<String>,
    pub to_version: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Preflight {
    pub schema_version: u8,
    pub read_only: bool,
    pub can_execute: bool,
    pub intent: Intent,
    pub catalog_status: &'static str,
    pub dependency_status: &'static str,
    pub state_fingerprint: Option<String>,
    pub changes: Vec<Change>,
    pub blockers: Vec<&'static str>,
    pub recovery: &'static str,
}

pub(crate) fn package_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+._-".contains(&b))
        && !value.ends_with(".apk")
}

pub fn parse_intent(body: &[u8]) -> Result<Intent, &'static str> {
    if body.len() > 1024 {
        return Err("invalid_intent");
    }
    let intent: Intent = serde_json::from_slice(body).map_err(|_| "invalid_intent")?;
    if !package_name(&intent.package) {
        return Err("invalid_intent");
    }
    Ok(intent)
}

fn response(intent: Intent) -> Preflight {
    Preflight {
        schema_version: 1,
        read_only: true,
        can_execute: false,
        intent,
        catalog_status: "unavailable",
        dependency_status: "notEvaluated",
        state_fingerprint: None,
        changes: vec![],
        blockers: vec!["executionDisabled", "recoveryUnavailable"],
        recovery: "unavailable",
    }
}

// Values are server-observed only. Neither paths nor trust/recovery flags are request fields.
pub fn local_preflight(intent: Intent) -> Preflight {
    let mut result = response(intent);
    let Ok(_guard) = PREFLIGHT.try_lock() else {
        result.blockers.push("preflightBusy");
        return result;
    };
    match probe(&result.intent) {
        Ok((fingerprint, changes)) => {
            result.catalog_status = "verifiedFrozenIndexes";
            result.dependency_status = "solved";
            result.state_fingerprint = Some(fingerprint);
            if changes.iter().any(|c| protected(&c.package)) {
                result.blockers.push("coreSystemChange");
            }
            if changes.is_empty() {
                result.blockers.push("noChanges");
            }
            if result.intent.action == Action::Remove
                && !changes
                    .iter()
                    .any(|c| c.action == "remove" && c.package == result.intent.package)
            {
                result.blockers.push("targetRetained");
            }
            result.changes = changes;
        }
        Err(reason) => result.blockers.push(reason),
    }
    result
}

pub(crate) fn protected(name: &str) -> bool {
    name.starts_with("kmod-")
        || name.starts_with("libc")
        || name.starts_with("libubus")
        || name.starts_with("libuci")
        || name.starts_with("apk-")
        || name.starts_with("elysium")
        || [
            "kernel",
            "base-files",
            "busybox",
            "procd",
            "ubus",
            "ubusd",
            "uci",
            "netifd",
            "firewall4",
            "dnsmasq",
            "dropbear",
            "fstools",
            "opkg",
        ]
        .contains(&name)
}

pub(crate) fn read_regular(path: &Path, limit: u64) -> Result<Vec<u8>, &'static str> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(|_| "catalogUnavailable")?;
    let before = file.metadata().map_err(|_| "catalogUnavailable")?;
    if !before.is_file() || before.len() > limit {
        return Err("catalogUnavailable");
    }
    let mut bytes = vec![];
    (&file)
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "catalogUnavailable")?;
    let after = file.metadata().map_err(|_| "stateChanged")?;
    if bytes.len() as u64 != before.len()
        || before.len() != after.len()
        || before.modified().ok() != after.modified().ok()
    {
        return Err("stateChanged");
    }
    Ok(bytes)
}

fn catalog() -> serde_json::Value {
    serde_json::from_str(CATALOG).expect("compiled catalog")
}

fn native_state() -> Result<Sha256, &'static str> {
    #[cfg(target_os = "linux")]
    crate::package_script_policy::supported_layout(
        &fs::File::open("/").map_err(|_| "targetUnavailable")?,
    )?;
    let mut hash = Sha256::new();
    for path in [
        "/etc/openwrt_release",
        "/lib/apk/db/installed",
        "/lib/apk/db/scripts.tar.gz",
        "/lib/apk/db/triggers",
        "/etc/apk/world",
    ] {
        let bytes = read_regular(Path::new(path), 32 * 1024 * 1024)?;
        hash.update(path.as_bytes());
        hash.update((bytes.len() as u64).to_le_bytes());
        hash.update(bytes);
    }
    if Path::new("/usr/lib/opkg/status").exists() {
        return Err("unsupportedManager");
    }
    #[cfg(target_os = "linux")]
    {
        let hooks = crate::package_script_policy::commit_hooks(
            &fs::File::open("/").map_err(|_| "targetUnavailable")?,
        )?;
        // Bind global hook paths, modes, lengths and contents to every new plan.
        hash.update(serde_json::to_vec(&hooks).map_err(|_| "invalidCommitHooks")?);
    }
    let keys = fs::read_dir("/etc/apk/keys").map_err(|_| "trustUnavailable")?;
    let mut paths = keys
        .map(|e| e.map(|e| e.path()).map_err(|_| "trustUnavailable"))
        .collect::<Result<Vec<_>, _>>()?;
    if paths.is_empty() || paths.len() > 16 {
        return Err("trustUnavailable");
    }
    paths.sort();
    for path in paths {
        let bytes = read_regular(&path, 16384).map_err(|_| "trustUnavailable")?;
        hash.update(path.as_os_str().as_encoded_bytes());
        hash.update((bytes.len() as u64).to_le_bytes());
        hash.update(bytes);
    }
    Ok(hash)
}

pub(crate) fn state() -> Result<String, &'static str> {
    let mut hash = native_state()?;
    for repo in catalog()["repositories"].as_array().expect("repositories") {
        let id = repo["id"].as_str().expect("id");
        let index = read_regular(
            &Path::new(CATALOG_ROOT).join(id).join("packages.adb"),
            4 * 1024 * 1024,
        )?;
        let digest = format!("{:x}", Sha256::digest(&index));
        if Some(index.len() as u64) != repo["index"]["bytes"].as_u64()
            || Some(digest.as_str()) != repo["index"]["sha256"].as_str()
        {
            return Err("catalogMismatch");
        }
        hash.update(id.as_bytes());
        hash.update(digest.as_bytes());
    }
    Ok(format!("{:x}", hash.finalize()))
}

/// Finalization of an already admitted signed release does not re-admit APK
/// execution. Preserve the fingerprint's compiled catalog component even after
/// OpenWrt clears its volatile index cache; native files, hooks and keys are still
/// read independently. Fresh execution must continue to use `state()` above.
#[cfg(target_os = "linux")]
pub(crate) fn activation_state() -> Result<String, &'static str> {
    let mut hash = native_state()?;
    for repo in catalog()["repositories"].as_array().expect("repositories") {
        hash.update(repo["id"].as_str().expect("repository id").as_bytes());
        hash.update(
            repo["index"]["sha256"]
                .as_str()
                .expect("compiled index digest")
                .as_bytes(),
        );
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn arguments(intent: &Intent) -> Vec<String> {
    let mut args: Vec<String> = [
        "--simulate",
        "--no-network",
        "--no-cache",
        "--no-progress",
        "--repositories-file",
        "/dev/null",
        "--keys-dir",
        "/etc/apk/keys",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    for repo in catalog()["repositories"].as_array().expect("repositories") {
        args.push("--repository".into());
        args.push(format!(
            "{}/{}/packages.adb",
            CATALOG_ROOT,
            repo["id"].as_str().expect("id")
        ));
    }
    args.push(
        match intent.action {
            Action::Install => "add",
            Action::Upgrade => "add",
            Action::Remove => "del",
        }
        .into(),
    );
    if intent.action == Action::Upgrade {
        args.push("--upgrade".into());
    }
    args.push("--".into());
    args.push(intent.package.clone());
    args
}

pub(crate) fn run_apk(args: &[String]) -> Result<String, &'static str> {
    execute_apk(args, false)
}

#[cfg(target_os = "linux")]
pub(crate) fn run_apk_discard(args: &[String]) -> Result<(), &'static str> {
    execute_apk(args, true).map(|_| ())
}

#[cfg(not(target_os = "linux"))]
fn execute_apk(_args: &[String], _discard_stdout: bool) -> Result<String, &'static str> {
    Err("solverUnavailable")
}

#[cfg(target_os = "linux")]
fn execute_apk(args: &[String], discard_stdout: bool) -> Result<String, &'static str> {
    let mut command = Command::new("/usr/bin/apk");
    command
        .args(args)
        .current_dir("/")
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C");
    let output = crate::package_command::capture(
        &mut command,
        MAX_OUTPUT,
        Duration::from_secs(10),
        discard_stdout,
    )
    .map_err(|error| match error.failure {
        crate::package_command::Failure::OutputLimit => "solverRejected",
        _ => "solverUnavailable",
    })?;
    // Do not expose raw errors, URLs or successful runs with ignored-index warnings.
    if !output.status.success() || !output.stderr.is_empty() {
        return Err("solverRejected");
    }
    String::from_utf8(output.stdout).map_err(|_| "unsupportedSolverOutput")
}

pub(crate) fn verify_openwrt_release() -> Result<(), &'static str> {
    let release =
        read_regular(Path::new("/etc/openwrt_release"), 8192).map_err(|_| "unsupportedPlatform")?;
    let release = String::from_utf8(release).map_err(|_| "unsupportedPlatform")?;
    if !release.lines().any(|l| l == "DISTRIB_RELEASE='25.12.5'")
        || !release.lines().any(|l| l == "DISTRIB_ARCH='x86_64'")
    {
        return Err("unsupportedPlatform");
    }
    Ok(())
}

fn probe(intent: &Intent) -> Result<(String, Vec<Change>), &'static str> {
    verify_openwrt_release()?;
    if !run_apk(&["--version".into()])?.starts_with("apk-tools 3.0.5,") {
        return Err("unsupportedPlatform");
    }
    let before = state()?;
    let inventory = crate::package_inventory::local_inventory(0).map_err(|_| "stateChanged")?;
    if intent.action != Action::Install
        && !inventory.packages.iter().any(|p| p.name == intent.package)
    {
        return Err("targetNotInstalled");
    }
    let output = run_apk(&arguments(intent))?;
    let changes = parse_changes(&output)?;
    if state()? != before {
        return Err("stateChanged");
    }
    Ok((before, changes))
}

fn version(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+._-~:".contains(&b))
}

pub(crate) fn parse_changes(output: &str) -> Result<Vec<Change>, &'static str> {
    let mut changes = vec![];
    let mut expected_total = None;
    let mut summary = false;
    for line in output.lines() {
        if line.starts_with("OK:") {
            if summary {
                return Err("unsupportedSolverOutput");
            }
            summary = true;
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        if summary {
            return Err("unsupportedSolverOutput");
        }
        let (number, rest) = line
            .strip_prefix('(')
            .and_then(|l| l.split_once(") "))
            .ok_or("unsupportedSolverOutput")?;
        let (index, total) = number.split_once('/').ok_or("unsupportedSolverOutput")?;
        let index: usize = index
            .trim()
            .parse()
            .map_err(|_| "unsupportedSolverOutput")?;
        let total: usize = total
            .trim()
            .parse()
            .map_err(|_| "unsupportedSolverOutput")?;
        if index != changes.len() + 1
            || total > 512
            || total < index
            || expected_total.is_some_and(|n| n != total)
        {
            return Err("unsupportedSolverOutput");
        }
        expected_total = Some(total);
        let (action, rest) = rest.split_once(' ').ok_or("unsupportedSolverOutput")?;
        let (name, versions) = rest.split_once(" (").ok_or("unsupportedSolverOutput")?;
        let versions = versions
            .strip_suffix(')')
            .ok_or("unsupportedSolverOutput")?;
        if !package_name(name) || changes.iter().any(|c: &Change| c.package == name) {
            return Err("unsupportedSolverOutput");
        }
        let (action, from, to) = match action {
            "Installing" => ("install", None, Some(versions)),
            "Purging" => ("remove", Some(versions), None),
            "Upgrading" | "Downgrading" => {
                let (from, to) = versions
                    .split_once(" -> ")
                    .or_else(|| versions.split_once(" to "))
                    .ok_or("unsupportedSolverOutput")?;
                (
                    if action == "Upgrading" {
                        "upgrade"
                    } else {
                        "downgrade"
                    },
                    Some(from),
                    Some(to),
                )
            }
            _ => return Err("unsupportedSolverOutput"),
        };
        if from.is_some_and(|v| !version(v)) || to.is_some_and(|v| !version(v)) {
            return Err("unsupportedSolverOutput");
        }
        changes.push(Change {
            action,
            package: name.into(),
            from_version: from.map(str::to_owned),
            to_version: to.map(str::to_owned),
        });
    }
    if !summary || expected_total.is_some_and(|n| n != changes.len()) {
        return Err("unsupportedSolverOutput");
    }
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn request_cannot_supply_paths_trust_recovery_or_options() {
        for body in [
            r#"{"action":"install","package":"--force"}"#,
            r#"{"action":"remove","package":"../busybox"}"#,
            r#"{"action":"install","package":"test.apk"}"#,
            r#"{"action":"install","package":"foo","trusted":true}"#,
            r#"{"action":"execute","package":"foo"}"#,
            r#"{"action":"install","package":"foo=1"}"#,
        ] {
            assert!(parse_intent(body.as_bytes()).is_err());
        }
        assert!(parse_intent(br#"{"action":"upgrade","package":"tcpdump"}"#).is_ok());
    }
    #[test]
    fn all_actions_keep_simulation_network_and_catalog_boundary() {
        for action in [Action::Install, Action::Upgrade, Action::Remove] {
            let intent = Intent {
                action,
                package: "tcpdump".into(),
            };
            let args = arguments(&intent);
            for required in [
                "--simulate",
                "--no-network",
                "--no-cache",
                "--repositories-file",
                "--keys-dir",
            ] {
                assert!(args.iter().any(|a| a == required));
            }
            assert!(
                !args
                    .iter()
                    .any(|a| a == "--allow-untrusted" || a == "--force")
            );
            assert_eq!(args.last().unwrap(), "tcpdump");
            let blocked = response(intent);
            assert!(!blocked.can_execute);
            assert_eq!(blocked.recovery, "unavailable");
        }
    }
    #[test]
    fn parses_complete_changes_without_treating_unknown_output_as_empty_success() {
        let plan = parse_changes("( 1/3) Installing a (1-r0)\n(2/3) Upgrading b (1 -> 2)\n(3/3) Purging c (1)\nOK: 4 MiB in 3 packages\n").unwrap();
        assert_eq!(plan.len(), 3);
        assert_eq!(plan[1].from_version.as_deref(), Some("1"));
        assert!(
            parse_changes("OK: 1 MiB in 1 packages\n")
                .unwrap()
                .is_empty()
        );
        for text in [
            "",
            "WARNING: bad index\nOK: x",
            "(1/2) Installing a (1)\nOK: x",
            "(2/2) Installing a (1)\nOK: x",
            "(1/1) Executing script\nOK: x",
            "(1/1) Installing ../x (1)\nOK: x",
            "OK: x\nextra",
        ] {
            assert!(parse_changes(text).is_err(), "{text}");
        }
        for name in ["kernel", "kmod-test", "busybox", "elysiumd", "netifd"] {
            assert!(protected(name));
        }
        assert!(!protected("tcpdump"));
    }
}
