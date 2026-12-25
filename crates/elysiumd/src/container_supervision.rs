//! Observes the restart budget already enforced by OpenWrt procd.
use super::*;
use std::{process::Command, time::Duration};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Supervision {
    Unregistered,
    Running,
    Retrying,
    Isolated,
}
fn interpret(response: &serde_json::Value) -> io::Result<Supervision> {
    let value = response
        .as_object()
        .ok_or_else(|| refused("invalid container supervisor response"))?;
    let Some(service) = value.get("elysium-containers") else {
        return Ok(Supervision::Unregistered);
    };
    let Some(instances) = service.get("instances") else {
        return Ok(Supervision::Unregistered);
    };
    let instances = instances
        .as_object()
        .ok_or_else(|| refused("invalid container supervisor state"))?;
    if instances.is_empty() {
        return Ok(Supervision::Unregistered);
    }
    let Some(instance) = instances.get("instance1") else {
        return Err(refused("unexpected container supervisor instance"));
    };
    if instances.len() != 1
        || instance["command"]
            != serde_json::json!([
                "/usr/bin/dockerd",
                "--config-file=/tmp/elysium-containers/daemon.json"
            ])
    {
        return Err(refused("unexpected container supervisor command"));
    }
    match instance["running"].as_bool() {
        Some(true) => Ok(Supervision::Running),
        Some(false)
            if instance.get("respawn").is_none() && instance["exit_code"].as_u64().is_some() =>
        {
            Ok(Supervision::Isolated)
        }
        Some(false)
            if instance["respawn"]["threshold"] == 3600
                && instance["respawn"]["timeout"] == 5
                && instance["respawn"]["retry"] == 3 =>
        {
            Ok(Supervision::Retrying)
        }
        _ => Err(refused("unrecognized container supervisor state")),
    }
}
pub(super) fn snapshot() -> io::Result<Supervision> {
    let mut command = Command::new("/bin/ubus");
    command
        .args([
            "-t",
            "1",
            "call",
            "service",
            "list",
            r#"{"name":"elysium-containers"}"#,
        ])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    let output =
        crate::package_command::capture(&mut command, 16 * 1024, Duration::from_secs(2), false)
            .map_err(io::Error::other)?;
    if !output.status.success() {
        return Err(refused("container supervisor is unavailable"));
    }
    interpret(&serde_json::from_slice(&output.stdout)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn observed_restart_policy_distinguishes_retries_from_terminal_isolation() {
        let command = serde_json::json!([
            "/usr/bin/dockerd",
            "--config-file=/tmp/elysium-containers/daemon.json"
        ]);
        let mut state = serde_json::json!({"elysium-containers":{"instances":{"instance1":{"command":command,"running":false,"exit_code":1,"respawn":{"threshold":3600,"timeout":5,"retry":3}}}}});
        assert_eq!(interpret(&state).unwrap(), Supervision::Retrying);
        state["elysium-containers"]["instances"]["instance1"]
            .as_object_mut()
            .unwrap()
            .remove("respawn");
        assert_eq!(interpret(&state).unwrap(), Supervision::Isolated);
        state["elysium-containers"]["instances"]["instance1"]["running"] = serde_json::json!(true);
        assert_eq!(interpret(&state).unwrap(), Supervision::Running);
        state["elysium-containers"]["instances"]["instance1"]["command"] =
            serde_json::json!(["/bin/false"]);
        assert!(interpret(&state).is_err());
        assert_eq!(
            interpret(&serde_json::json!({})).unwrap(),
            Supervision::Unregistered
        );
    }
}
