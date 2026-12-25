//! Fixed candidate-only pre-commit experiment. Not a product execution permit.
//! Empty CLI changes are not a NULL change-array; other hooks can precede this one.
use elysiumd::{package_candidate_state::CandidateState, package_native_lock::NativeApkLock};
use serde_json::{Value, json};
use std::{
    fs, io::Write, os::unix::fs::PermissionsExt, path::Path, process::Command, time::Duration,
};

const HOOK: &str = "/etc/apk/commit_hooks.d/elysium-test-state-guard";
const EXPECTED: &str = "/tmp/elysium-commit-expected.json";
const REPORT: &str = "/tmp/elysium-commit-observed.json";
const POST_REPORT: &str = "/tmp/elysium-commit-post.json";
const ORDER_LOG: &str = "/tmp/elysium-commit-order.log";

fn context() -> Result<(), String> {
    if !Path::new("/upgrade-fixture/r2.apk").is_file()
        || !fs::read_to_string("/proc/self/status")
            .map_err(|e| e.to_string())?
            .contains("Seccomp:\t2")
        || std::env::var("IPKG_INSTROOT").as_deref() != Ok("/")
    {
        return Err("fixed isolated upgrade context required".into());
    }
    Ok(())
}

pub fn hook(phase: &str) -> Result<Value, String> {
    context()?;
    if !matches!(phase, "pre-commit" | "post-commit") {
        return Err("unexpected commit phase".into());
    }
    // A separate open description must contend while APK executes this hook.
    if NativeApkLock::acquire().err().map(|e| e.kind()) != Some(std::io::ErrorKind::WouldBlock) {
        return Err("native APK lock not held at commit hook".into());
    }
    if Path::new(ORDER_LOG).exists() {
        let mut log = fs::OpenOptions::new()
            .append(true)
            .open(ORDER_LOG)
            .map_err(|e| e.to_string())?;
        writeln!(log, "{phase}:guard").map_err(|e| e.to_string())?;
    }
    let expected: Value = serde_json::from_slice(&fs::read(EXPECTED).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let matched = super::candidate::hashes("/")? == expected;
    let report = json!({"phase":phase,"nativeLockContended":true,"preparedStateMatches":matched,"canExecute":false});
    let path = if phase == "pre-commit" {
        REPORT
    } else {
        POST_REPORT
    };
    fs::write(path, serde_json::to_vec(&report).unwrap()).map_err(|e| e.to_string())?;
    if phase == "pre-commit" && !matched {
        return Err("prepared state changed before native commit".into());
    }
    Ok(report)
}

pub fn prepare_and_reject_stale(command: &mut Command) -> Result<(), String> {
    context()?;
    let lock = NativeApkLock::acquire().map_err(|e| e.to_string())?;
    fs::create_dir_all("/etc/apk/commit_hooks.d").map_err(|e| e.to_string())?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(HOOK)
        .map_err(|e| e.to_string())?;
    file.write_all(b"#!/bin/sh\nexec /probe --candidate-commit-guard \"$1\"\n")
        .map_err(|e| e.to_string())?;
    drop(file);
    fs::set_permissions(HOOK, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    fs::write(
        EXPECTED,
        serde_json::to_vec(&super::candidate::hashes("/")?).unwrap(),
    )
    .map_err(|e| e.to_string())?;
    lock.validate().map_err(|e| e.to_string())?;
    drop(lock);
    // Deliberately change a fingerprinted database input during the unlocked
    // interval. The actual APK must refuse before changing any package state.
    let world = fs::read("/etc/apk/world").map_err(|e| e.to_string())?;
    let text = std::str::from_utf8(&world).map_err(|e| e.to_string())?;
    let mut entries: Vec<_> = text.lines().collect();
    entries.reverse();
    let changed = format!("{}\n", entries.join("\n"));
    if changed.as_bytes() == world {
        return Err("world fixture order did not change".into());
    }
    fs::write("/etc/apk/world", changed).map_err(|e| e.to_string())?;
    let before = CandidateState::capture(Path::new("/")).map_err(|e| e.to_string())?;
    let output =
        elysiumd::package_command::capture(command, 256 * 1024, Duration::from_secs(30), false)
            .map_err(|e| e.to_string())?;
    fs::write("/tmp/commit-stale.stdout", &output.stdout).map_err(|e| e.to_string())?;
    fs::write("/tmp/commit-stale.stderr", &output.stderr).map_err(|e| e.to_string())?;
    let report: Value = serde_json::from_slice(&fs::read(REPORT).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    if output.status.success()
        || report["nativeLockContended"] != true
        || report["preparedStateMatches"] != false
        || !before.same_state(&CandidateState::capture(Path::new("/")).map_err(|e| e.to_string())?)
    {
        return Err("stale preparation was not rejected without package writes".into());
    }
    fs::write(
        "/tmp/commit-stale.json",
        serde_json::to_vec(&report).unwrap(),
    )
    .map_err(|e| e.to_string())?;
    // Restore only our injected candidate fixture change, then re-prepare under
    // the original lock protocol. Never reuse the failed observation marker.
    let lock = NativeApkLock::acquire().map_err(|e| e.to_string())?;
    fs::write("/etc/apk/world", world).map_err(|e| e.to_string())?;
    fs::remove_file(REPORT).map_err(|e| e.to_string())?;
    if super::candidate::hashes("/")?
        != serde_json::from_slice::<Value>(&fs::read(EXPECTED).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?
    {
        return Err("candidate state not restored before retry".into());
    }
    lock.validate().map_err(|e| e.to_string())?;
    Ok(())
}

// No package version changes does not imply that APK skips its pre-commit hook.
fn no_change_command(option: Option<&str>, label: &str, success: bool) -> Result<(), String> {
    no_change_command_for(option, label, success, "elysiumd")
}
fn no_change_command_for(
    option: Option<&str>,
    label: &str,
    success: bool,
    package: &'static str,
) -> Result<(), String> {
    let mut command = Command::new("/usr/bin/apk");
    command.args([
        "--allow-untrusted",
        "--force-non-repository",
        "--no-network",
        "--preserve-env",
        "--no-cache",
        "--no-logfile",
        "--no-progress",
        "--repositories-file",
        "/dev/null",
    ]);
    if let Some(option) = option {
        command.arg(option);
    }
    command.args(["add", "--", package]);
    let output = elysiumd::package_command::capture(
        &mut command,
        256 * 1024,
        Duration::from_secs(30),
        false,
    )
    .map_err(|e| e.to_string())?;
    fs::write(format!("/tmp/commit-{label}.stdout"), &output.stdout).map_err(|e| e.to_string())?;
    fs::write(format!("/tmp/commit-{label}.stderr"), &output.stderr).map_err(|e| e.to_string())?;
    if output.status.success() != success || (success && !output.stderr.is_empty()) {
        return Err(format!(
            "no-change {label}: {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(())
}
fn read_report(path: &str) -> Result<Value, String> {
    serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}
fn observe_no_change() -> Result<Value, String> {
    context()?;
    let before = CandidateState::capture(Path::new("/")).map_err(|e| e.to_string())?;
    let world = fs::read("/etc/apk/world").map_err(|e| e.to_string())?;
    let entries: std::collections::BTreeSet<_> = std::str::from_utf8(&world)
        .map_err(|e| e.to_string())?
        .lines()
        .map(str::to_owned)
        .collect();
    if !entries.contains("elysiumd=0.1.0-r2") || entries.contains("elysiumd") {
        return Err("no-change fixture requires original exact-version world intent".into());
    }
    let pre = fs::read(REPORT).map_err(|e| e.to_string())?;
    let post = fs::read(POST_REPORT).map_err(|e| e.to_string())?;
    let stale_expected = fs::read(EXPECTED).map_err(|e| e.to_string())?;
    fs::remove_file(REPORT).map_err(|e| e.to_string())?;
    fs::remove_file(POST_REPORT).map_err(|e| e.to_string())?;
    no_change_command(None, "no-change-stale", false)?;
    let rejected = read_report(REPORT)?;
    if rejected["nativeLockContended"] != true
        || rejected["preparedStateMatches"] != false
        || Path::new(POST_REPORT).exists()
        || !before.same_state(&CandidateState::capture(Path::new("/")).map_err(|e| e.to_string())?)
    {
        return Err("no-change stale intent was not refused before writes".into());
    }
    fs::remove_file(REPORT).map_err(|e| e.to_string())?;
    let original_hashes = super::candidate::hashes("/")?;
    let mut expected_entries = entries;
    expected_entries.remove("elysiumd=0.1.0-r2");
    expected_entries.insert("elysiumd".into());
    for (option, label) in [
        (None, "no-change-fresh"),
        (Some("--no-commit-hooks"), "no-hooks"),
        (Some("--no-scripts"), "no-scripts"),
    ] {
        let lock = NativeApkLock::acquire().map_err(|e| e.to_string())?;
        fs::write(
            EXPECTED,
            if option.is_none() {
                serde_json::to_vec(&original_hashes).unwrap()
            } else {
                stale_expected.clone()
            },
        )
        .map_err(|e| e.to_string())?;
        lock.validate().map_err(|e| e.to_string())?;
        drop(lock);
        no_change_command(option, label, true)?;
        let mut hashes_before = original_hashes.clone();
        let mut hashes_after = super::candidate::hashes("/")?;
        hashes_before
            .as_object_mut()
            .unwrap()
            .remove("etc/apk/world");
        hashes_after
            .as_object_mut()
            .unwrap()
            .remove("etc/apk/world");
        let new_world = fs::read_to_string("/etc/apk/world").map_err(|e| e.to_string())?;
        let new_entries: std::collections::BTreeSet<_> =
            new_world.lines().map(str::to_owned).collect();
        if hashes_before != hashes_after
            || new_entries != expected_entries
            || world == new_world.as_bytes()
        {
            return Err(
                "no-change command did not produce exactly the expected world write".into(),
            );
        }
        if option.is_none() {
            let pre = read_report(REPORT)?;
            let post = read_report(POST_REPORT)?;
            if pre["preparedStateMatches"] != true
                || pre["nativeLockContended"] != true
                || post["phase"] != "post-commit"
                || post["nativeLockContended"] != true
                || post["preparedStateMatches"] != false
            {
                return Err("no-change fresh commit lacks pre/post lock evidence".into());
            }
            fs::remove_file(REPORT).map_err(|e| e.to_string())?;
            fs::remove_file(POST_REPORT).map_err(|e| e.to_string())?;
        } else if Path::new(REPORT).exists() || Path::new(POST_REPORT).exists() {
            return Err("disabled commit hook unexpectedly ran".into());
        }
        // Restore only this test's world intent, keeping all package state exact.
        let lock = NativeApkLock::acquire().map_err(|e| e.to_string())?;
        fs::write("/etc/apk/world", &world).map_err(|e| e.to_string())?;
        if !before.same_state(&CandidateState::capture(Path::new("/")).map_err(|e| e.to_string())?)
        {
            return Err("no-change fixture did not restore original APK state".into());
        }
        lock.validate().map_err(|e| e.to_string())?;
    }
    fs::write(EXPECTED, stale_expected).map_err(|e| e.to_string())?;
    fs::write(REPORT, pre).map_err(|e| e.to_string())?;
    fs::write(POST_REPORT, post).map_err(|e| e.to_string())?;
    Ok(
        json!({"scope":"fixedCandidateNoChangeHooksOnly","staleNoVersionChangeRejected":true,
        "freshWorldOnlyChangeAccepted":true,"installedScriptsTriggersAndNetworkUnchanged":true,
        "preAndPostCommitHeldNativeLock":true,"noCommitHooksBypassedGuardForWorldWrite":true,
        "noScriptsBypassedGuardForWorldWrite":true,"originalWorldIntentRestored":true,"canExecute":false}),
    )
}

fn observe_ordering() -> Result<Value, String> {
    context()?;
    let before = CandidateState::capture(Path::new("/")).map_err(|e| e.to_string())?;
    let original_hashes = super::candidate::hashes("/")?;
    let saved =
        [EXPECTED, REPORT, POST_REPORT].map(|path| fs::read(path).map_err(|e| e.to_string()));
    let [saved_expected, saved_pre, saved_post] = saved;
    let (saved_expected, saved_pre, saved_post) = (saved_expected?, saved_pre?, saved_post?);
    let hooks = [
        (
            "/etc/apk/commit_hooks.d/00-elysium-test-order-a",
            "etc-first",
        ),
        (
            "/lib/apk/commit_hooks.d/10-elysium-test-order-b",
            "lib-next",
        ),
        (
            "/etc/apk/commit_hooks.d/20-elysium-test-order-shadow",
            "etc-shadow",
        ),
        (
            "/lib/apk/commit_hooks.d/20-elysium-test-order-shadow",
            "lib-shadow",
        ),
        (
            "/lib/apk/commit_hooks.d/zz-elysium-test-order-last",
            "lib-last",
        ),
        (
            "/etc/apk/commit_hooks.d/.elysium-test-order-hidden",
            "hidden",
        ),
    ];
    let lock = NativeApkLock::acquire().map_err(|e| e.to_string())?;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(ORDER_LOG)
        .map_err(|e| e.to_string())?;
    for (path, label) in hooks {
        fs::create_dir_all(Path::new(path).parent().unwrap()).map_err(|e| e.to_string())?;
        let mut hook = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| e.to_string())?;
        write!(
            hook,
            "#!/bin/sh\nprintf '%s:%s\\n' \"$1\" '{label}' >> {ORDER_LOG}\n"
        )
        .map_err(|e| e.to_string())?;
        drop(hook);
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    fs::write(EXPECTED, serde_json::to_vec(&original_hashes).unwrap())
        .map_err(|e| e.to_string())?;
    for path in [REPORT, POST_REPORT] {
        fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    lock.validate().map_err(|e| e.to_string())?;
    drop(lock);
    // Exactly the already-installed and already-requested version: neither
    // package versions nor world intent may change, yet both hooks must run.
    no_change_command_for(None, "order-exact-noop", true, "elysiumd=0.1.0-r2")?;
    let trace = fs::read_to_string(ORDER_LOG).map_err(|e| e.to_string())?;
    let expected: Vec<_> = ["pre-commit", "post-commit"]
        .into_iter()
        .flat_map(|phase| {
            ["etc-first", "lib-next", "etc-shadow", "guard", "lib-last"]
                .map(|label| format!("{phase}:{label}"))
        })
        .collect();
    if trace.lines().collect::<Vec<_>>() != expected.iter().map(String::as_str).collect::<Vec<_>>()
        || super::candidate::hashes("/")? != original_hashes
        || !before.same_state(&CandidateState::capture(Path::new("/")).map_err(|e| e.to_string())?)
    {
        return Err(format!(
            "exact-noop hook ordering/state mismatch: {trace:?}"
        ));
    }
    for path in [REPORT, POST_REPORT] {
        let report = read_report(path)?;
        if report["nativeLockContended"] != true || report["preparedStateMatches"] != true {
            return Err(
                "exact-noop pre/post did not validate original state under native lock".into(),
            );
        }
    }
    let lock = NativeApkLock::acquire().map_err(|e| e.to_string())?;
    fs::write(EXPECTED, &saved_expected).map_err(|e| e.to_string())?;
    fs::write(ORDER_LOG, []).map_err(|e| e.to_string())?;
    for path in [REPORT, POST_REPORT] {
        fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    lock.validate().map_err(|e| e.to_string())?;
    drop(lock);
    no_change_command_for(None, "order-stale-noop", false, "elysiumd=0.1.0-r2")?;
    let stale_trace = fs::read_to_string(ORDER_LOG).map_err(|e| e.to_string())?;
    let stale_expected: Vec<_> = ["etc-first", "lib-next", "etc-shadow", "guard"]
        .map(|label| format!("pre-commit:{label}"))
        .into();
    let rejected = read_report(REPORT)?;
    if stale_trace.lines().collect::<Vec<_>>()
        != stale_expected
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
        || rejected["nativeLockContended"] != true
        || rejected["preparedStateMatches"] != false
        || Path::new(POST_REPORT).exists()
        || super::candidate::hashes("/")? != original_hashes
        || !before.same_state(&CandidateState::capture(Path::new("/")).map_err(|e| e.to_string())?)
    {
        return Err(format!(
            "stale exact-noop did not stop after earlier hook side effects: {stale_trace:?}"
        ));
    }
    let lock = NativeApkLock::acquire().map_err(|e| e.to_string())?;
    for (path, _) in hooks {
        fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    fs::remove_file(ORDER_LOG).map_err(|e| e.to_string())?;
    for (path, bytes) in [
        (EXPECTED, saved_expected),
        (REPORT, saved_pre),
        (POST_REPORT, saved_post),
    ] {
        fs::write(path, bytes).map_err(|e| e.to_string())?;
    }
    lock.validate().map_err(|e| e.to_string())?;
    Ok(
        json!({"scope":"fixedCandidateCommitHookOrderingOnly","freshPreAndPostOrder":expected,"stalePreOrder":stale_expected,
        "exactNoopStillRanHooks":true,"packageAndWorldStateUnchanged":true,"firstDirectoryShadowedDuplicate":true,"hiddenHookSkipped":true,
        "earlierHooksRanBeforeStaleRefusal":true,"laterAndPostHooksSkippedOnRefusal":true,"nativeLockHeldAtGuard":true,"canExecute":false}),
    )
}

pub fn finish() -> Result<Value, String> {
    let report: Value = serde_json::from_slice(&fs::read(REPORT).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    if report["nativeLockContended"] != true || report["preparedStateMatches"] != true {
        return Err("successful upgrade lacks native pre-commit validation".into());
    }
    let post: Value = serde_json::from_slice(&fs::read(POST_REPORT).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    if post["phase"] != "post-commit" || post["nativeLockContended"] != true {
        return Err("successful upgrade lacks post-commit lock evidence".into());
    }
    let no_change = observe_no_change()?;
    let hook_order = observe_ordering()?;
    for path in [HOOK, EXPECTED, REPORT, POST_REPORT] {
        fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    Ok(
        json!({"scope":"fixedCandidateNativePrecommitOnly","stalePreparationRejected":true,"rejectedPackageStateUnchanged":true,"nativeLockHeldAtGuard":true,"freshPreparationAccepted":true,"noChange":no_change,"hookOrder":hook_order,"canExecute":false}),
    )
}
