//! Native procd service lifecycle inside the already isolated restored root.
//! Standalone non-PID1 procd uses only a private ubus and empty init directories.
use super::{app_health, services::Daemon};
use serde_json::{Value, json};
use std::{
    fs,
    net::TcpStream,
    process::Command,
    thread,
    time::{Duration, Instant},
};

const SOCKET: &str = "/tmp/recovered-procd.sock";
const NAME: &str = "elysium-recovery-test";

fn call(method: &str, request: Value) -> Result<Value, String> {
    let output = elysiumd::package_command::capture(
        Command::new("/bin/ubus").args([
            "-s",
            SOCKET,
            "-t",
            "2",
            "call",
            "service",
            method,
            &request.to_string(),
        ]),
        65536,
        Duration::from_secs(3),
        false,
    )
    .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "private procd {method}: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    if output.stdout.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())
}

fn wait_for<F: FnMut() -> Result<bool, String>>(mut condition: F) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut last = String::new();
    while Instant::now() < deadline {
        match condition() {
            Ok(true) => return Ok(()),
            Ok(false) => (),
            Err(e) => last = e,
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(format!("private procd lifecycle timeout: {last}"))
}

fn list() -> Result<Value, String> {
    call("list", json!({"name":NAME,"verbose":true}))
}
fn snapshot() -> Result<elysiumd::package_service_state::Snapshot, String> {
    // Fixed test identity; no product plan or authorization is inferred here.
    elysiumd::package_service_state::Snapshot::parse(
        &"a".repeat(64),
        &serde_json::to_vec(&call("list", json!({"verbose":true}))?).map_err(|e| e.to_string())?,
    )
    .map_err(str::to_owned)
}
fn pid(report: &Value) -> Result<u32, String> {
    let instance = &report[NAME]["instances"]["main"];
    if instance["running"] != true {
        return Err("managed service is not running".into());
    }
    instance["pid"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .filter(|v| *v > 1)
        .ok_or_else(|| "invalid managed service pid".into())
}
fn healthy(manager: u32, old: Option<u32>) -> Result<(u32, Value), String> {
    let mut outcome = None;
    wait_for(|| {
        let report = list()?;
        let process = pid(&report)?;
        if old == Some(process) {
            return Ok(false);
        }
        let status =
            fs::read_to_string(format!("/proc/{process}/status")).map_err(|e| e.to_string())?;
        if !status.lines().any(|line| {
            line.strip_prefix("PPid:")
                .is_some_and(|v| v.trim() == manager.to_string())
        }) {
            return Err("managed application not owned by private procd".into());
        }
        let health = app_health::health()?;
        app_health::verify_boundary(process)?;
        outcome = Some((process, health));
        Ok(true)
    })?;
    outcome.ok_or_else(|| "missing managed health outcome".into())
}
fn register() -> Result<(), String> {
    call(
        "set",
        json!({"name":NAME,"instances":{"main":{
            "command":["/usr/sbin/elysiumd"],
            "env":{"ELYSIUMD_SOURCE":"openwrt","ELYSIUMD_BIND":"127.0.0.1:9080"},
            "respawn":[60,1,3],"term_timeout":1,"stdout":false,"stderr":true
        }}}),
    )?;
    Ok(())
}
fn remove() -> Result<(), String> {
    call("delete", json!({"name":NAME}))?;
    wait_for(|| {
        let gone = list()?.get(NAME).is_none();
        let closed = TcpStream::connect_timeout(
            &"127.0.0.1:9080".parse().unwrap(),
            Duration::from_millis(100),
        )
        .is_err();
        Ok(gone && closed)
    })
}

fn failed_reconfiguration() -> Result<Value, String> {
    // Change only the single private test instance. The failed replacement has
    // no respawn policy; wait for native exit evidence, not a guessed delay.
    call(
        "set",
        json!({"name":NAME,"instances":{"main":{
            "command":["/bin/busybox","false"],"term_timeout":1,
            "stdout":false,"stderr":true
        }}}),
    )?;
    let mut failed = None;
    wait_for(|| {
        let report = list()?;
        let instance = &report[NAME]["instances"]["main"];
        if instance["command"] != json!(["/bin/busybox", "false"])
            || instance["running"] != false
            || instance["exit_code"] != 1
        {
            return Ok(false);
        }
        if TcpStream::connect_timeout(
            &"127.0.0.1:9080".parse().unwrap(),
            Duration::from_millis(100),
        )
        .is_ok()
        {
            return Err("failed service replacement retained the old listener".into());
        }
        failed = Some(instance.clone());
        Ok(true)
    })?;
    failed.ok_or_else(|| "missing failed service replacement evidence".into())
}

pub fn verify() -> Result<Value, String> {
    if !fs::read_to_string("/proc/self/status")
        .map_err(|e| e.to_string())?
        .contains("NoNewPrivs:\t1")
    {
        return Err("procd test requires the existing service sandbox".into());
    }
    fs::create_dir("/tmp/recovery-empty-init").map_err(|e| e.to_string())?;
    fs::create_dir("/tmp/recovery-empty-rc").map_err(|e| e.to_string())?;
    let mut bus = Daemon::start("/sbin/ubusd", &["-s", SOCKET])?;
    wait_for(|| {
        if bus.0.try_wait().map_err(|e| e.to_string())?.is_some() {
            return Err("private procd bus exited".into());
        }
        Ok(std::path::Path::new(SOCKET).exists())
    })?;
    let mut manager = Daemon::start(
        "/sbin/procd",
        &[
            "-S",
            "-s",
            SOCKET,
            "-I",
            "/tmp/recovery-empty-init",
            "-R",
            "/tmp/recovery-empty-rc",
        ],
    )?;
    if manager.0.id() <= 1 {
        return Err("standalone procd must not be PID1".into());
    }
    wait_for(|| {
        if let Some(exit) = manager.0.try_wait().map_err(|e| e.to_string())? {
            return Err(format!("private procd exited: {exit}"));
        }
        Ok(call("list", json!({}))?
            .as_object()
            .is_some_and(|v| v.is_empty()))
    })?;
    register()?;
    let (first_pid, before) = healthy(manager.0.id(), None)?;
    let baseline = snapshot()?;
    // Ask only the private manager to kill its one registered test instance.
    call("signal", json!({"name":NAME,"instance":"main","signal":9}))?;
    let (respawn_pid, after) = healthy(manager.0.id(), Some(first_pid))?;
    if before != after {
        return Err("respawn changed application health".into());
    }
    let respawn_state = baseline.compare(&snapshot()?).map_err(str::to_owned)?;
    if !respawn_state.matches_except_process_ids || respawn_state.restarted_instances != 1 {
        return Err("service snapshot failed to verify native respawn".into());
    }
    let failure = failed_reconfiguration()?;
    let failed_state = baseline.compare(&snapshot()?).map_err(str::to_owned)?;
    if failed_state.matches_except_process_ids || failed_state.changed_services != [NAME] {
        return Err("service snapshot failed to detect replacement failure".into());
    }
    register()?;
    let (recovered_pid, recovered) = healthy(manager.0.id(), Some(respawn_pid))?;
    if before != recovered {
        return Err("service configuration rollback changed health".into());
    }
    let restored_state = baseline.compare(&snapshot()?).map_err(str::to_owned)?;
    if !restored_state.matches_except_process_ids || restored_state.restarted_instances != 1 {
        return Err("service snapshot failed to verify restored configuration".into());
    }
    remove()?;
    register()?;
    let (restart_pid, restarted) = healthy(manager.0.id(), Some(recovered_pid))?;
    if before != restarted {
        return Err("managed restart changed application health".into());
    }
    remove()?;
    if !call("list", json!({}))?
        .as_object()
        .is_some_and(|v| v.is_empty())
    {
        return Err("private manager retained unexpected services".into());
    }
    manager.stop()?;
    bus.stop()?;
    Ok(
        json!({"managedStart":true,"crashRespawn":true,"managedRestart":true,
        "managedStop":true,"listenerClosed":true,"emptyRegistry":true,
        "failedReplacement":failure,"failedReplacementRejected":true,"configurationRestored":true,"recoveredPid":recovered_pid,
        "serviceObservation":baseline.receipt(),"respawnComparison":respawn_state,"failedComparison":failed_state,"restoredComparison":restored_state,
        "firstPid":first_pid,"respawnPid":respawn_pid,"restartPid":restart_pid,
        "health":before,"privateBus":true,"standaloneNonPid1":true,"canExecute":false}),
    )
}
