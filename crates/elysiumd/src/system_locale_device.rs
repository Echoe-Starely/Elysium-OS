//! Stage an isolated UCI system package, then atomically install and read it back.
use super::*;
use crate::openwrt_uci::IsolatedUciConfig;
use crate::system_locale::{Change, zone_name};
use std::process::Command;
use std::time::Duration;

const CONFIG: &str = "/etc/config/system";
const INIT: &str = "/etc/init.d/system";
const SECTION: &str = "system.@system[0]";
const LIMIT: u64 = 64 * 1024;

fn ensure_committed() -> io::Result<()> {
    match fs::symlink_metadata("/tmp/.uci/system") {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(m) if m.is_file() && m.len() == 0 => Ok(()),
        Err(e) => Err(e),
        _ => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "pending system changes",
        )),
    }
}

fn run(mut command: Command, optional: bool) -> io::Result<Option<String>> {
    command
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    let out = crate::package_command::capture(&mut command, 4096, Duration::from_secs(3), false)
        .map_err(io::Error::other)?;
    if optional && out.status.code() == Some(1) {
        return Ok(None);
    }
    if !out.status.success() {
        return Err(refused("system locale command failed"));
    }
    let value = String::from_utf8(out.stdout).map_err(io::Error::other)?;
    Ok(Some(value.trim_end_matches(['\r', '\n']).to_owned()))
}

fn uci(config: &IsolatedUciConfig, operation: &str, argument: &str) -> io::Result<Option<String>> {
    let mut command = config.command(Path::new("/sbin/uci"));
    command
        .arg("-q")
        .arg(operation)
        .arg(config.argument(argument)?);
    run(command, operation == "get")
}

fn reload() -> io::Result<()> {
    let _ = trusted_file(Path::new(INIT), LIMIT)?;
    let mut command = Command::new(INIT);
    command.arg("reload");
    run(command, false).map(|_| ())
}

#[derive(Debug, Default, PartialEq)]
struct State {
    language: Option<String>,
    zone: Option<String>,
    rule: Option<String>,
}

impl State {
    fn read(config: &IsolatedUciConfig) -> io::Result<Self> {
        if uci(config, "get", SECTION)?.as_deref() != Some("system")
            || uci(config, "get", "system.@system[1]")?.is_some()
        {
            return Err(refused("expected one OpenWrt system section"));
        }
        let get = |key| uci(config, "get", &format!("{SECTION}.{key}"));
        Ok(Self {
            language: get("elysium_language")?,
            zone: get("zonename")?,
            rule: get("timezone")?,
        })
    }

    fn response(&self, active: Option<&str>) -> serde_json::Value {
        let language = if self.language.as_deref() == Some("en-US") {
            "en-US"
        } else {
            "zh-CN"
        };
        serde_json::json!({"language":language, "timeZone":zone_name(active, self.zone.as_deref())})
    }

    fn apply(&mut self, patch: Change) -> Vec<(&'static str, &'static str)> {
        let mut changes = Vec::new();
        if let Some(language) = patch.language {
            self.language = Some(language.into());
            changes.push(("elysium_language", language));
        }
        if let Some((zone, rule)) = patch.zone {
            self.zone = Some(zone.into());
            self.rule = Some(rule.into());
            changes.push(("zonename", zone));
            changes.push(("timezone", rule));
        }
        changes
    }
}

fn active() -> Option<String> {
    crate::provider::active_time_zone(Path::new("/etc"), Path::new("/usr/share/zoneinfo"))
}

fn current() -> io::Result<Vec<u8>> {
    ensure_committed()?;
    trusted_file(Path::new(CONFIG), LIMIT)
}

pub(crate) fn service(change: Option<Change>) -> io::Result<serde_json::Value> {
    let Some(patch) = change else {
        let _guard = crate::system_mutation::Shared::acquire()?;
        let config = IsolatedUciConfig::new(&[("system", &current()?)])?;
        return Ok(State::read(&config)?.response(active().as_deref()));
    };
    let guard = access_policy::settings_guard()?;
    let path = Path::new(CONFIG);
    let original = current()?;
    let mode = fs::symlink_metadata(path)?.mode() & 0o777;
    let private = IsolatedUciConfig::new(&[("system", &original)])?;
    let mut expected = State::read(&private)?;
    for (key, value) in expected.apply(patch) {
        uci(&private, "set", &format!("{SECTION}.{key}={value}"))?;
    }
    uci(&private, "commit", "system")?;
    let candidate = private.read("system")?;
    if candidate.len() as u64 > LIMIT || State::read(&private)? != expected {
        return Err(refused("UCI changed a locale setting"));
    }
    guard.validate()?;
    if current()? != original {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "system configuration changed",
        ));
    }

    // Never reload the clock for a language-only edit, including during rollback.
    let apply = || {
        if candidate != original {
            replace_file(path, &candidate, mode)?;
        }
        if patch.zone.is_some() {
            reload()?;
        }
        guard.validate()?;
        if current()? != candidate {
            return Err(refused("configuration changed during reload"));
        }
        let live = active();
        if let Some((name, rule)) = patch.zone {
            if live.as_deref() != Some(rule) && live.as_deref() != Some(name) {
                return Err(refused("system did not apply the requested time zone"));
            }
        }
        Ok(expected.response(live.as_deref()))
    };
    let result = apply();
    if result.is_err() && candidate != original && current()? == candidate {
        guard.validate()?;
        replace_file(path, &original, mode)?;
        if patch.zone.is_some() {
            reload()?;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_only_preserves_unrecognized_clock_and_custom_rule() {
        let mut state = State {
            zone: Some("Local/Custom".into()),
            rule: Some("XXX-3:15".into()),
            ..Default::default()
        };
        assert_eq!(
            state.apply(Change::parse(br#"{"language":"en-US"}"#).unwrap()),
            [("elysium_language", "en-US")]
        );
        assert_eq!(state.zone.as_deref(), Some("Local/Custom"));
        assert_eq!(state.rule.as_deref(), Some("XXX-3:15"));
        assert_eq!(
            state.response(Some("XXX-3:15")),
            serde_json::json!({"language":"en-US","timeZone":null})
        );
    }

    #[test]
    fn dst_rule_and_city_are_written_together_without_overriding_language() {
        let mut state = State {
            language: Some("en-US".into()),
            ..Default::default()
        };
        let fields = state.apply(Change::parse(br#"{"timeZone":"America/New_York"}"#).unwrap());
        assert_eq!(
            fields,
            [
                ("zonename", "America/New_York"),
                ("timezone", "EST5EDT,M3.2.0,M11.1.0")
            ]
        );
        assert_eq!(
            state.response(state.rule.as_deref()),
            serde_json::json!({"language":"en-US","timeZone":"America/New_York"})
        );
    }
}
