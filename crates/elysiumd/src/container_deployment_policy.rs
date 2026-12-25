use serde::Deserialize;
use std::collections::BTreeSet;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Environment {
    pub(crate) name: String,
    pub(crate) value: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Create {
    pub(crate) name: String,
    pub(crate) image_id: String,
    #[serde(default = "default_network")]
    pub(crate) network_mode: String,
    #[serde(default)]
    pub(crate) environment: Vec<Environment>,
    #[serde(default)]
    pub(crate) command: Vec<String>,
    #[serde(default)]
    pub(crate) data_target: Option<String>,
    #[serde(default = "default_memory")]
    pub(crate) memory_bytes: u64,
    #[serde(default = "default_cpu")]
    pub(crate) cpu_milli: u16,
}
fn default_network() -> String {
    "none".into()
}
fn default_memory() -> u64 {
    256 * 1024 * 1024
}
fn default_cpu() -> u16 {
    1000
}
pub(crate) fn image_id(id: &str) -> bool {
    id.strip_prefix("sha256:").is_some_and(|raw| {
        raw.len() == 64
            && raw
                .bytes()
                .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
    })
}
pub(crate) fn target(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 512
        && path.split('/').skip(1).all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part.len() <= 255
                && part
                    .bytes()
                    .all(|v| v.is_ascii_alphanumeric() || b"_.-".contains(&v))
        })
        && !["/proc", "/sys", "/dev"].iter().any(|base| {
            path == *base
                || path
                    .strip_prefix(base)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
}
impl Create {
    pub(crate) fn valid(&self) -> bool {
        let mut keys = BTreeSet::new();
        self.name.len() <= 63
            && self
                .name
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && self
                .name
                .bytes()
                .all(|v| v.is_ascii_alphanumeric() || b"_.-".contains(&v))
            && image_id(&self.image_id)
            && ["none", "host"].contains(&self.network_mode.as_str())
            && (32 * 1024 * 1024..=4 * 1024u64.pow(3)).contains(&self.memory_bytes)
            && (100..=2000).contains(&self.cpu_milli)
            && self.environment.len() <= 32
            && self.environment.iter().all(|pair| {
                pair.name.len() <= 128
                    && pair
                        .name
                        .as_bytes()
                        .first()
                        .is_some_and(|v| v.is_ascii_alphabetic() || *v == b'_')
                    && pair
                        .name
                        .bytes()
                        .all(|v| v.is_ascii_alphanumeric() || v == b'_')
                    && keys.insert(&pair.name)
                    && pair.value.len() <= 4096
                    && !pair.value.contains('\0')
            })
            && self.command.first().is_none_or(|part| !part.is_empty())
            && self.command.len() <= 32
            && self
                .command
                .iter()
                .all(|part| part.len() <= 1024 && !part.contains('\0'))
            && self
                .environment
                .iter()
                .map(|pair| pair.name.len() + pair.value.len() + 1)
                .sum::<usize>()
                + self.command.iter().map(String::len).sum::<usize>()
                <= 24576
            && self.data_target.as_deref().is_none_or(target)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn creation_policy_bounds_resources_and_keeps_secrets_inside_arguments() {
        let valid = serde_json::json!({"name":"sample","imageId":format!("sha256:{}","a".repeat(64)),"environment":[{"name":"TOKEN","value":"line one\nline two"}],"command":["/bin/application","--port","8080"],"dataTarget":"/app/data"});
        assert!(
            serde_json::from_value::<Create>(valid.clone())
                .unwrap()
                .valid()
        );
        for (key, value) in [
            ("name", serde_json::json!("--privileged")),
            ("imageId", serde_json::json!("sample:latest")),
            ("networkMode", serde_json::json!("container:foreign")),
            ("memoryBytes", serde_json::json!(1)),
            ("cpuMilli", serde_json::json!(2001)),
            ("dataTarget", serde_json::json!("/data,readonly=false")),
            (
                "environment",
                serde_json::json!([{"name":"KEY","value":"one"},{"name":"KEY","value":"two"}]),
            ),
            ("command", serde_json::json!(["bad\u{0000}argument"])),
        ] {
            let mut bad = valid.clone();
            bad[key] = value;
            assert!(
                !serde_json::from_value::<Create>(bad).unwrap().valid(),
                "{key}"
            );
        }
        let mut extra = valid;
        extra["privileged"] = serde_json::json!(true);
        assert!(serde_json::from_value::<Create>(extra).is_err());
    }
    #[test]
    fn volume_targets_are_container_paths_without_option_or_parent_traversal() {
        for path in ["/data", "/app/data", "/var/lib/service"] {
            assert!(target(path));
        }
        for path in [
            "/",
            "relative",
            "/data/../etc",
            "/data//cache",
            "/data/",
            "/dev/host",
            "/proc",
            "/sys/fs",
            "/data,source=/etc",
            "/data\nother",
        ] {
            assert!(!target(path), "{path}");
        }
    }
}
