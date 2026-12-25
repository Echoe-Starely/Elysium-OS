//! Bounded procd observations for recovery comparison, never replay definitions.
//! procd's verbose list is not a lossless registration/configuration backup.
use crate::{package_metadata::valid_service_name, package_transaction::fingerprint};
use serde::{
    Deserialize, Serialize,
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

const MAX_BYTES: usize = 1024 * 1024;
const MAX_SERVICES: usize = 256;
const MAX_INSTANCES: usize = 1024;
const MAX_STATE_NODES: usize = 32768;
const MAX_STATE_DEPTH: usize = 32;

fn valid_state_key(key: &str) -> bool {
    key.len() <= 1024 && !key.chars().any(char::is_control)
}

fn valid_state_string(value: &str) -> bool {
    value.len() <= 65536 && !value.contains('\0')
}

#[cfg(target_os = "linux")]
#[path = "package_service_state_store.rs"]
pub mod store;

// Reject duplicate keys before Value can silently overwrite them. Sort object
// keys recursively so formatting/order changes cannot change the identity.
#[cfg(target_os = "linux")]
struct Unique(Value);

#[cfg(target_os = "linux")]
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: de::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        ValueBudget(None).deserialize(de).map(Unique)
    }
}

struct ValueBudget(Option<usize>);

impl<'de> de::DeserializeSeed<'de> for &mut ValueBudget {
    type Value = Value;

    fn deserialize<D: de::Deserializer<'de>>(self, de: D) -> Result<Value, D::Error> {
        if let Some(remaining) = &mut self.0 {
            *remaining = remaining
                .checked_sub(1)
                .ok_or_else(|| de::Error::custom("service node budget exhausted"))?;
        }
        de.deserialize_any(Json(self))
    }
}

struct Json<'a>(&'a mut ValueBudget);

impl<'de> Visitor<'de> for Json<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unique JSON object keys")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("invalid number"))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(&mut *self.0)? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut values = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value_seed(&mut *self.0)?;
            if values.insert(key, value).is_some() {
                return Err(de::Error::custom("duplicate object key"));
            }
        }
        values.sort_keys();
        Ok(Value::Object(values))
    }
}

fn parse_snapshot_value(bytes: &[u8]) -> Result<Value, &'static str> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let mut budget = ValueBudget(Some(MAX_STATE_NODES));
    match (&mut budget).deserialize(&mut de).and_then(|value| {
        de.end()?;
        Ok(value)
    }) {
        Ok(value) => Ok(value),
        // The prefix has been dropped. Revisit only its shape, so late JSON
        // errors still take precedence and object order is canonical.
        Err(_) if budget.0 == Some(0) => Err(overflow_reason(bytes)),
        Err(_) => Err("invalidServiceStateJson"),
    }
}

// On aggregate overflow the Value prefix is dropped before this pass. A
// summary counts nodes up to the first ordered semantic failure, if any.
// Keeping the failure's position preserves key-before-child checks even if
// an earlier subtree exhausts the remaining node budget exactly.
#[derive(Clone, Copy)]
enum ShapeError {
    TooComplex,
    InvalidKey,
    InvalidValue,
}

impl ShapeError {
    fn reason(self) -> &'static str {
        match self {
            Self::TooComplex => "serviceStateTooComplex",
            Self::InvalidKey => "invalidServiceStateKey",
            Self::InvalidValue => "invalidServiceStateValue",
        }
    }
}

#[derive(Clone, Copy)]
struct Shape {
    nodes: u32,
    error: Option<ShapeError>,
}

impl Shape {
    fn at(depth: usize) -> Self {
        if depth > MAX_STATE_DEPTH {
            Self {
                nodes: 0,
                error: Some(ShapeError::TooComplex),
            }
        } else {
            Self {
                nodes: 1,
                error: None,
            }
        }
    }

    fn append(&mut self, child: Self) {
        if self.error.is_none() {
            self.nodes += child.nodes;
            if self.nodes > MAX_STATE_NODES as u32 {
                self.nodes = MAX_STATE_NODES as u32;
                self.error = Some(ShapeError::TooComplex);
            } else {
                self.error = child.error;
            }
        }
    }

    fn append_entry(&mut self, key: &str, child: Self) {
        if self.error.is_none() {
            if !valid_state_key(key) {
                self.error = Some(ShapeError::InvalidKey);
            } else {
                self.append(child);
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(transparent)]
struct ShapeKey<'a>(#[serde(borrow)] std::borrow::Cow<'a, str>);

#[derive(Clone, Copy)]
struct ShapeAt(usize);

impl<'de> de::DeserializeSeed<'de> for ShapeAt {
    type Value = Shape;

    fn deserialize<D: de::Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
        de.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ShapeAt {
    type Value = Shape;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unique JSON object keys")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Shape, E> {
        self.visit_unit()
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Shape, E> {
        self.visit_unit()
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Shape, E> {
        self.visit_unit()
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Shape, E> {
        if !v.is_finite() {
            return Err(E::custom("invalid number"));
        }
        self.visit_unit()
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Shape, E> {
        let mut shape = Shape::at(self.0);
        if shape.error.is_none() && !valid_state_string(v) {
            shape.error = Some(ShapeError::InvalidValue);
        }
        Ok(shape)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Shape, E> {
        Ok(Shape::at(self.0))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Shape, A::Error> {
        let mut shape = Shape::at(self.0);
        while let Some(child) = seq.next_element_seed(ShapeAt(self.0 + 1))? {
            shape.append(child);
        }
        Ok(shape)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Shape, A::Error> {
        let mut entries = Vec::new();
        while let Some(ShapeKey(key)) = map.next_key::<ShapeKey<'de>>()? {
            let child = map.next_value_seed(ShapeAt(self.0 + 1))?;
            entries.push((key, child));
        }
        entries.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));

        let mut shape = Shape::at(self.0);
        let mut previous = None;
        for (key, child) in &entries {
            if previous == Some(key) {
                return Err(de::Error::custom("duplicate object key"));
            }
            shape.append_entry(key, *child);
            previous = Some(key);
        }
        Ok(shape)
    }
}

fn overflow_reason(bytes: &[u8]) -> &'static str {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    match ShapeAt(0).deserialize(&mut de).and_then(|shape| {
        de.end()?;
        Ok(shape)
    }) {
        Ok(shape) => shape.error.unwrap_or(ShapeError::TooComplex).reason(),
        Err(_) => "invalidServiceStateJson",
    }
}

fn bounded(value: &Value, depth: usize, remaining: &mut usize) -> Result<(), &'static str> {
    if depth > MAX_STATE_DEPTH || *remaining == 0 {
        return Err("serviceStateTooComplex");
    }
    *remaining -= 1;
    match value {
        Value::String(s) if !valid_state_string(s) => Err("invalidServiceStateValue"),
        Value::Array(a) => a.iter().try_for_each(|v| bounded(v, depth + 1, remaining)),
        Value::Object(m) => {
            for (k, v) in m {
                if !valid_state_key(k) {
                    return Err("invalidServiceStateKey");
                }
                bounded(v, depth + 1, remaining)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Raw command/environment values stay private and have no Debug/Serialize
/// implementation. Public receipts contain counts and hashes only.
pub struct Snapshot {
    plan: String,
    registry: Map<String, Value>,
    instances: usize,
    running: usize,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Receipt {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub observation_sha256: String,
    pub services: usize,
    pub instances: usize,
    pub running: usize,
    pub can_execute: bool,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Comparison {
    pub scope: &'static str,
    pub matches_except_process_ids: bool,
    pub changed_services: Vec<String>,
    pub changed_components: BTreeMap<String, Vec<String>>,
    pub restarted_instances: usize,
    pub health_verified: bool,
    pub can_execute: bool,
}

/// Sanitized procd counters. Running is an observation, not application health.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ServiceRuntime {
    name: String,
    registered: bool,
    instances: usize,
    running_instances: usize,
}
impl Snapshot {
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn service_runtime(&self, names: &[String]) -> Vec<ServiceRuntime> {
        names
            .iter()
            .map(|name| {
                let service = self.registry.get(name);
                let instances = service
                    .and_then(|service| service.get("instances"))
                    .and_then(Value::as_object);
                ServiceRuntime {
                    name: name.clone(),
                    registered: service.is_some(),
                    instances: instances.map_or(0, Map::len),
                    running_instances: instances.map_or(0, |instances| {
                        instances
                            .values()
                            .filter(|instance| instance["running"] == true)
                            .count()
                    }),
                }
            })
            .collect()
    }
    /// The caller must supply an actual unfiltered verbose service listing.
    /// Parsing input never proves provenance, health or recovery authorization.
    pub fn parse(plan: &str, bytes: &[u8]) -> Result<Self, &'static str> {
        if !fingerprint(plan) {
            return Err("invalidServicePlan");
        }
        if bytes.len() > MAX_BYTES {
            return Err("serviceStateTooLarge");
        }
        let value = parse_snapshot_value(bytes)?;
        let mut remaining = MAX_STATE_NODES;
        bounded(&value, 0, &mut remaining)?;
        let Value::Object(registry) = value else {
            return Err("invalidServiceRegistry");
        };
        if registry.len() > MAX_SERVICES {
            return Err("tooManyServices");
        }
        let mut instances = 0;
        let mut running = 0;
        for (name, service) in &registry {
            if !valid_service_name(name) {
                return Err("invalidServiceName");
            }
            let service = service.as_object().ok_or("invalidServiceRegistry")?;
            if let Some(all) = service.get("instances") {
                for (name, instance) in all.as_object().ok_or("invalidServiceInstances")? {
                    if !valid_service_name(name) {
                        return Err("invalidServiceInstanceName");
                    }
                    instances += 1;
                    if instances > MAX_INSTANCES {
                        return Err("tooManyServiceInstances");
                    }
                    let instance = instance.as_object().ok_or("invalidServiceInstance")?;
                    let active = instance
                        .get("running")
                        .and_then(Value::as_bool)
                        .ok_or("unknownServiceRunningState")?;
                    if active {
                        let pid = instance
                            .get("pid")
                            .and_then(Value::as_u64)
                            .ok_or("invalidServicePid")?;
                        if pid <= 1 || pid > i32::MAX as u64 || instance.contains_key("exit_code") {
                            return Err("invalidServicePid");
                        }
                        running += 1;
                    } else {
                        if instance.contains_key("pid") {
                            return Err("stoppedServiceHasPid");
                        }
                        if let Some(exit) = instance.get("exit_code")
                            && exit.as_u64().is_none_or(|v| v > u32::MAX as u64)
                        {
                            return Err("invalidServiceExitCode");
                        }
                    }
                }
            }
        }
        Ok(Self {
            plan: plan.into(),
            registry,
            instances,
            running,
        })
    }
    pub fn receipt(&self) -> Receipt {
        Receipt {
            scope: "procdRuntimeObservationOnly",
            plan_sha256: self.plan.clone(),
            observation_sha256: format!(
                "{:x}",
                Sha256::digest(serde_json::to_vec(&self.registry).expect("JSON registry"))
            ),
            services: self.registry.len(),
            instances: self.instances,
            running: self.running,
            can_execute: false,
        }
    }
    pub fn compare(&self, after: &Self) -> Result<Comparison, &'static str> {
        if self.plan != after.plan {
            return Err("servicePlanMismatch");
        }
        let names: BTreeSet<_> = self.registry.keys().chain(after.registry.keys()).collect();
        let mut changed = vec![];
        let mut restarted = 0;
        let mut components = BTreeMap::new();
        for name in names {
            let before = self.registry.get(name);
            let next = after.registry.get(name);
            if !same_service(before, next) {
                changed.push(name.clone());
                components.insert(name.clone(), changed_components(before, next));
            } else if let (Some(old), Some(new)) = (before, next)
                && let Some(all) = old.get("instances").and_then(Value::as_object)
            {
                for (instance, value) in all {
                    if value["running"] == true && value["pid"] != new["instances"][instance]["pid"]
                    {
                        restarted += 1;
                    }
                }
            }
        }
        Ok(Comparison {
            scope: "procdRuntimeObservationOnly",
            matches_except_process_ids: changed.is_empty(),
            changed_services: changed,
            changed_components: components,
            restarted_instances: restarted,
            health_verified: false,
            can_execute: false,
        })
    }
}
fn changed_components(before: Option<&Value>, after: Option<&Value>) -> Vec<String> {
    let (Some(before), Some(after)) = (before, after) else {
        return vec!["presence".into()];
    };
    let mut changed = BTreeSet::new();
    for field in ["autostart", "data", "triggers", "validate"] {
        if before.get(field) != after.get(field) {
            changed.insert(field.to_owned());
        }
    }
    let old = before.get("instances").and_then(Value::as_object);
    let new = after.get("instances").and_then(Value::as_object);
    if let (Some(old), Some(new)) = (old, new) {
        for name in old.keys().chain(new.keys()) {
            let (Some(old), Some(new)) = (old.get(name), new.get(name)) else {
                changed.insert("instancePresence".into());
                continue;
            };
            for field in [
                "running",
                "exit_code",
                "command",
                "env",
                "data",
                "limits",
                "netdev",
                "respawn",
                "term_timeout",
                "reload_signal",
                "jail",
                "mount",
                "setns",
                "triggers",
                "watchdog",
                "errors",
                "user",
                "group",
                "seccomp",
                "capabilities",
                "pidfile",
                "no_new_privs",
            ] {
                if old.get(field) != new.get(field) {
                    changed.insert(format!("instance.{field}"));
                }
            }
        }
    } else if old != new {
        changed.insert("instances".into());
    }
    // Unknown fields still make comparison fail; do not disclose arbitrary keys.
    if changed.is_empty() {
        changed.insert("otherFields".into());
    }
    changed.into_iter().collect()
}
// Parsed observations contain a service object and, when present, object-valued
// instances. Compare in place and ignore only the PID field of each instance.
fn same_service(before: Option<&Value>, after: Option<&Value>) -> bool {
    let (Some(before), Some(after)) = (before, after) else {
        return before.is_none() && after.is_none();
    };
    let before = before.as_object().expect("validated service");
    let after = after.as_object().expect("validated service");
    if !same_fields_except(before, after, "instances") {
        return false;
    }
    match (before.get("instances"), after.get("instances")) {
        (None, None) => true,
        (Some(before), Some(after)) => {
            let before = before.as_object().expect("validated instances");
            let after = after.as_object().expect("validated instances");
            before.len() == after.len()
                && before.iter().all(|(name, value)| {
                    after.get(name).is_some_and(|other| {
                        same_fields_except(
                            value.as_object().expect("validated instance"),
                            other.as_object().expect("validated instance"),
                            "pid",
                        )
                    })
                })
        }
        _ => false,
    }
}

fn same_fields_except(
    before: &Map<String, Value>,
    after: &Map<String, Value>,
    excluded: &str,
) -> bool {
    let size =
        |fields: &Map<String, Value>| fields.len() - usize::from(fields.contains_key(excluded));
    size(before) == size(after)
        && before
            .iter()
            .all(|(key, value)| key == excluded || after.get(key) == Some(value))
}

/// Fixed local source only. No arbitrary socket, shell command or caller path.
#[cfg(target_os = "linux")]
pub fn capture(plan: &str) -> Result<Snapshot, &'static str> {
    if !fingerprint(plan) {
        return Err("invalidServicePlan");
    }
    let result = crate::package_command::capture(
        std::process::Command::new("/bin/ubus")
            .env_clear()
            .env("LC_ALL", "C")
            .args(["-t", "3", "call", "service", "list", "{\"verbose\":true}"]),
        MAX_BYTES,
        std::time::Duration::from_secs(5),
        false,
    )
    .map_err(|_| "serviceStateUnavailable")?;
    if !result.status.success() || !result.stderr.is_empty() {
        return Err("serviceStateUnavailable");
    }
    Snapshot::parse(plan, &result.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn data(pid: u32) -> Value {
        json!({"demo":{"instances":{"main":{"running":true,"pid":pid,
        "command":["/usr/sbin/demo","secret-argument"],"env":{"TOKEN":"private-value"},"respawn":{"threshold":60,"timeout":1,"retry":3}}}}})
    }
    fn parse(value: Value) -> Snapshot {
        Snapshot::parse(&"a".repeat(64), &serde_json::to_vec(&value).unwrap()).unwrap()
    }
    #[test]
    fn restart_ignores_only_instance_pid_and_never_proves_health() {
        let before = parse(data(20));
        let after = parse(data(30));
        let result = before.compare(&after).unwrap();
        assert!(result.matches_except_process_ids);
        assert_eq!(result.restarted_instances, 1);
        assert!(!result.health_verified);
        assert!(!result.can_execute);
        assert_ne!(
            before.receipt().observation_sha256,
            after.receipt().observation_sha256
        );
        let mut changed = data(30);
        changed["demo"]["data"] = json!({"pid":30});
        assert!(
            !before
                .compare(&parse(changed))
                .unwrap()
                .matches_except_process_ids
        );
    }
    #[test]
    fn config_environment_unknown_fields_and_process_failure_are_detected() {
        let before = parse(data(20));
        for field in ["command", "env", "respawn", "futureField"] {
            let mut changed = data(30);
            changed["demo"]["instances"]["main"][field] = json!({"changed":true});
            assert_eq!(
                before.compare(&parse(changed)).unwrap().changed_services,
                vec!["demo"]
            );
        }
        let mut failed = data(20);
        let instance = failed["demo"]["instances"]["main"].as_object_mut().unwrap();
        instance.remove("pid");
        instance.insert("running".into(), json!(false));
        instance.insert("exit_code".into(), json!(1));
        assert!(
            !before
                .compare(&parse(failed))
                .unwrap()
                .matches_except_process_ids
        );
        assert!(
            !before
                .compare(&parse(json!({})))
                .unwrap()
                .matches_except_process_ids
        );
        let mut added = data(20);
        added["other"] = json!({});
        assert_eq!(
            before.compare(&parse(added)).unwrap().changed_services,
            vec!["other"]
        );
    }
    #[test]
    fn rejects_duplicates_shapes_pids_and_plan_mismatch() {
        for text in [
            r#"{"demo":{},"demo":{}}"#,
            r#"{"demo":{"env":{"TOKEN":"a","TOKEN":"b"}}}"#,
            r#"[]"#,
            r#"{"demo":{"instances":{"main":{"running":true,"pid":1}}}}"#,
            r#"{"demo":{"instances":{"main":{"running":false,"pid":20}}}}"#,
            r#"{"demo":{"instances":{"main":{"pid":20}}}}"#,
            r#"{"../demo":{}}"#,
            r#"{"demo":{"instances":[]}}"#,
        ] {
            assert!(
                Snapshot::parse(&"a".repeat(64), text.as_bytes()).is_err(),
                "{text}"
            );
        }
        let plan = "a".repeat(64);
        let prefix = format!(r#"{{"demo":{{"data":[{}0"#, "0,".repeat(MAX_STATE_NODES));
        let over = format!("{prefix}]}}}}");
        assert_eq!(
            Snapshot::parse(&plan, over.as_bytes()).err(),
            Some("serviceStateTooComplex")
        );
        let duplicate = format!(r#"{prefix},{{"dup":1,"dup":2}}]}}}}"#);
        assert_eq!(
            Snapshot::parse(&plan, duplicate.as_bytes()).err(),
            Some("invalidServiceStateJson")
        );
        let group = format!("{}0", "0,".repeat(MAX_STATE_NODES / 2 - 3));
        let split = format!(r#"{{"demo":{{"data":{{"b":[{group}],"a":[{group}]}}}}}}"#);
        assert_eq!(
            Snapshot::parse(&plan, split.as_bytes()).err(),
            Some("serviceStateTooComplex")
        );
        let shorter = group.strip_suffix(",0").unwrap();
        let key_before_value =
            format!(r#"{{"demo":{{"data":{{"z\u0000":0,"b":[{group}],"a":[{shorter}]}}}}}}"#);
        assert_eq!(
            Snapshot::parse(&plan, key_before_value.as_bytes()).err(),
            Some("invalidServiceStateKey")
        );
        let other = Snapshot::parse(&"b".repeat(64), b"{}").unwrap();
        assert!(parse(json!({})).compare(&other).is_err());
        assert!(Snapshot::parse("bad", b"{}").is_err());
    }
    #[test]
    fn canonical_identity_and_receipts_do_not_export_secrets() {
        let a = Snapshot::parse(&"a".repeat(64), br#"{"demo":{"b":2,"a":1}}"#).unwrap();
        let b = Snapshot::parse(&"a".repeat(64), br#"{ "demo": {"a":1,"b":2} }"#).unwrap();
        assert_eq!(
            a.receipt().observation_sha256,
            b.receipt().observation_sha256
        );
        let secret = parse(data(20));
        let text = serde_json::to_string(&secret.receipt()).unwrap()
            + &serde_json::to_string(&secret.compare(&secret).unwrap()).unwrap();
        for word in ["secret-argument", "private-value", "TOKEN", "command"] {
            assert!(!text.contains(word));
        }
    }
    #[test]
    fn bounds_whole_registry_instances_and_structure() {
        assert!(Snapshot::parse(&"a".repeat(64), &vec![b' '; MAX_BYTES + 1]).is_err());
        let too_many: Map<_, _> = (0..257)
            .map(|i| (format!("service{i}"), json!({})))
            .collect();
        assert!(Snapshot::parse(&"a".repeat(64), &serde_json::to_vec(&too_many).unwrap()).is_err());
        let instances: Map<_, _> = (0..1025)
            .map(|i| (format!("instance{i}"), json!({"running":false})))
            .collect();
        assert!(
            Snapshot::parse(
                &"a".repeat(64),
                &serde_json::to_vec(&json!({"demo":{"instances":instances}})).unwrap()
            )
            .is_err()
        );
        let mut deep = json!(0);
        for _ in 0..34 {
            deep = json!([deep]);
        }
        assert!(
            Snapshot::parse(
                &"a".repeat(64),
                &serde_json::to_vec(&json!({"demo":{"data":deep}})).unwrap()
            )
            .is_err()
        );
    }
}
