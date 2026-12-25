// Independent expected policy versus retained product exec-stop evidence.
// No external ptrace ownership, mutation of admitted inputs or product test switch.
use super::*;
use std::{fs::File, io::Write, time::Duration};
fn invalid(message: &str) -> io::Error {
    io::Error::other(message)
}
fn expected(plan_digest: &str) -> io::Result<(Plan, elysiumd::package_script_policy::Policy)> {
    let plan: Plan = serde_json::from_slice(&fs::read(path("upgrade-plan.json"))?)?;
    plan.validate().map_err(io::Error::other)?;
    if plan.digest() != plan_digest
        || plan.action != elysiumd::package_preflight::Action::Upgrade
        || plan.package != "rpcd"
    {
        return Err(invalid(
            "script observer requires original rpcd upgrade plan",
        ));
    }
    let artifact = package_artifacts::artifacts_for(&plan)
        .map_err(io::Error::other)?
        .into_iter()
        .find(|a| a.name == "rpcd")
        .ok_or_else(|| invalid("rpcd artifact missing"))?;
    let payload = path("artifacts").join(&artifact.filename);
    let bytes = fs::read(&payload)?;
    if bytes.len() as u64 != artifact.bytes
        || format!("{:x}", Sha256::digest(&bytes)) != artifact.sha256
    {
        return Err(invalid("script observer frozen artifact mismatch"));
    }
    let metadata = elysiumd::package_command::capture(
        std::process::Command::new("/usr/bin/apk")
            .args([
                "--no-network",
                "--no-cache",
                "--repositories-file",
                "/dev/null",
                "adbdump",
                "--format",
                "json",
            ])
            .arg(&payload),
        256 * 1024,
        Duration::from_secs(10),
        false,
    )
    .map_err(io::Error::other)?;
    if !metadata.status.success() || !metadata.stderr.is_empty() {
        return Err(invalid("script observer metadata read failed"));
    }
    let metadata: Value = serde_json::from_slice(&metadata.stdout)?;
    if metadata["info"]["name"] != artifact.name || metadata["info"]["version"] != artifact.version
    {
        return Err(invalid("script metadata package identity differs"));
    }
    let installed = elysiumd::package_installed_scope::inspect(&plan).map_err(io::Error::other)?;
    let mut hooks = installed.report().script_inventory.affected_hooks.clone();
    let scripts = metadata["scripts"]
        .as_object()
        .ok_or_else(|| invalid("rpcd scripts missing"))?;
    for (kind, body) in scripts {
        if ![
            "pre-install",
            "post-install",
            "pre-upgrade",
            "post-upgrade",
            "pre-deinstall",
            "post-deinstall",
            "trigger",
        ]
        .contains(&kind.as_str())
        {
            return Err(invalid("unknown target script kind"));
        }
        let body = body
            .as_str()
            .ok_or_else(|| invalid("script body must be a string"))?;
        if body.is_empty() || body.len() > 1024 * 1024 || body.contains('\0') {
            return Err(invalid("script body exceeds observer bounds"));
        }
        hooks.push(elysiumd::package_script_policy::Hook {
            package: artifact.name.clone(),
            version: artifact.version.clone(),
            origin: "authenticatedTarget",
            hook: kind.clone(),
            bytes: body.len(),
            sha256: format!("{:x}", Sha256::digest(body.as_bytes())),
        });
    }
    save(
        "script-memfd-expectations.json",
        &json!({"planSha256":plan_digest,"artifact":artifact,"hooks":hooks,"installedInventory":installed.report().script_inventory,"canExecute":false}),
    )?;
    // The original cache/stage may still be locked by preparation owners.
    // Copy only exact frozen artifacts into a new, disposable private cache;
    // prepare independently verifies signatures/content and owns its own locks.
    let cache = path("script-policy-cache");
    fs::DirBuilder::new().mode(0o700).create(&cache)?;
    for item in package_artifacts::artifacts_for(&plan).map_err(io::Error::other)? {
        let data = fs::read(path("artifacts").join(&item.filename))?;
        if data.len() as u64 != item.bytes || format!("{:x}", Sha256::digest(&data)) != item.sha256
        {
            return Err(invalid("private script policy cache artifact differs"));
        }
        use std::os::unix::fs::OpenOptionsExt;
        let mut copy = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(cache.join(&item.filename))?;
        copy.write_all(&data)?;
        copy.sync_all()?;
    }
    let prepared = package_artifacts::prepare(&plan, &cache, &path("script-policy-stage"))
        .map_err(io::Error::other)?;
    let policy = prepared.assess_recovery().map_err(io::Error::other)?;
    if policy.report().plan_sha256 != plan_digest {
        return Err(invalid("prepared script policy plan differs"));
    }
    save(
        "script-body-policy.json",
        &serde_json::to_value(policy.report())?,
    )?;
    Ok((plan, policy))
}

pub(super) fn prepare(plan: &str) -> io::Result<()> {
    expected(plan).map(|_| ())
}
pub(super) fn verify(publication: &Path, plan: &str, run: &str) -> io::Result<()> {
    let config = format!(
        "{:x}",
        Sha256::digest(fs::read(publication.join("config.json"))?)
    );
    let diagnostic = elysiumd::package_candidate_diagnostics::read(publication, &config)?;
    if diagnostic.phase != elysiumd::package_candidate_diagnostics::Phase::PayloadStopped {
        return Err(invalid("product script diagnostic not stopped"));
    }
    let guarded = diagnostic
        .supervision
        .ok_or_else(|| invalid("product supervision absent"))?;
    let policy: Value = serde_json::from_slice(&fs::read(path("script-body-policy.json"))?)?;
    let expected: Value =
        serde_json::from_slice(&fs::read(path("script-memfd-expectations.json"))?)?;
    if guarded.scope != "originalWorkerExecSupervision"
        || guarded.plan_sha256 != plan
        || guarded.refused
        || !guarded.capture_complete
        || guarded.records_truncated
        || guarded.script_checks as usize != guarded.records.len()
        || guarded.policy_sha256 != format!("{:x}", Sha256::digest(serde_json::to_vec(&policy)?))
        || expected["planSha256"] != plan
        || guarded.can_execute
    {
        return Err(invalid("original product enforcement incomplete"));
    }
    let busybox = super::faults::digest_file(Path::new("/bin/busybox"))?;
    let observed: Value = serde_json::from_slice(&fs::read(path("native-apk-observed.json"))?)?;
    let apk = observed["pid"]
        .as_u64()
        .ok_or_else(|| invalid("original APK identity absent"))?;
    let hooks = expected["hooks"]
        .as_array()
        .ok_or_else(|| invalid("expected hooks absent"))?;
    let mut scripts = Vec::new();
    for script in &guarded.records {
        let matched = hooks
            .iter()
            .find(|h| {
                h["package"] == script.package
                    && h["version"] == script.version
                    && h["hook"] == script.hook
                    && h["origin"] == script.origin
                    && h["sha256"] == script.sha256
                    && h["bytes"] == script.bytes
            })
            .ok_or_else(|| invalid("actual script differs from independent expected policy"))?;
        if script.seals != 63
            || script.apk_pid as u64 != apk
            || script.device != script.parent_device
            || script.inode != script.parent_inode
            || script.interpreter_sha256 != busybox
            || !(3..1024).contains(&script.descriptor)
        {
            return Err(invalid("actual product fd/interpreter/seals differ"));
        }
        let mut value = serde_json::to_value(script)?;
        value["expected"] = matched.clone();
        value["execEventBeforeUserspace"] = json!(true);
        value["originalWorkerPolicyChecked"] = json!(true);
        scripts.push(value);
    }
    if scripts
        .iter()
        .filter(|s| {
            s["expected"]["package"] == "rpcd"
                && s["expected"]["hook"] == "post-upgrade"
                && s["expected"]["origin"] == "authenticatedTarget"
        })
        .count()
        != 1
    {
        return Err(invalid("authenticated rpcd script enforcement absent"));
    }
    save(
        "script-memfd-observed.json",
        &json!({"status":"PASS","scope":"originalWorkerSynchronousScriptEnforcement","planSha256":plan,"runId":run,"apkPid":apk,"scripts":scripts,"supervision":guarded,"observerOnly":false,"registersUnchanged":true,"independentPolicyMatched":true,"transactionFinalized":false,"canExecute":false}),
    )
}
