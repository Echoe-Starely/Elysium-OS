use crate::contract::PortRole;
use crate::network_ports::{PlannedPortRole, RoleSelection};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingNetworkRolePlan {
    pub transaction_id: String,
    pub configuration_kind: NetworkConfigurationKind,
    pub roles: Vec<RoleSelection>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NetworkConfigurationKind {
    NetworkOnly,
    SingleWanBundle,
    MultiUplinkBundle,
    HomeNetworkBundle,
    NetworkAccessBundle,
}

#[derive(Debug)]
pub enum PendingNetworkRolePlanStoreError {
    Io(io::Error),
    Invalid(String),
    AlreadyExists,
}

impl fmt::Display for PendingNetworkRolePlanStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "pending network role plan I/O failed: {error}"),
            Self::Invalid(message) => {
                write!(formatter, "pending network role plan is invalid: {message}")
            }
            Self::AlreadyExists => {
                formatter.write_str("a pending network role plan already exists")
            }
        }
    }
}

impl std::error::Error for PendingNetworkRolePlanStoreError {}

impl From<io::Error> for PendingNetworkRolePlanStoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Debug, Clone)]
pub struct PendingNetworkRolePlanStore {
    path: PathBuf,
}

impl PendingNetworkRolePlanStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn load(&self) -> Result<Option<PendingNetworkRolePlan>, PendingNetworkRolePlanStoreError> {
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let persisted: PersistedPendingPlan = serde_json::from_slice(&bytes)
            .map_err(|error| PendingNetworkRolePlanStoreError::Invalid(error.to_string()))?;
        if !matches!(persisted.schema_version, 1 | 2)
            || (persisted.schema_version == 1 && persisted.configuration_kind.is_some())
            || (persisted.schema_version == 2 && persisted.configuration_kind.is_none())
            || persisted.transaction_id.trim().is_empty()
            || persisted.assignments.is_empty()
        {
            return Err(PendingNetworkRolePlanStoreError::Invalid(
                "invalid schema, transaction ID, or empty assignments".to_owned(),
            ));
        }
        Ok(Some(PendingNetworkRolePlan {
            transaction_id: persisted.transaction_id,
            configuration_kind: persisted
                .configuration_kind
                .unwrap_or(NetworkConfigurationKind::NetworkOnly),
            roles: persisted
                .assignments
                .into_iter()
                .map(|role| RoleSelection {
                    stable_hardware_id: role.stable_hardware_id,
                    role: role.role,
                })
                .collect(),
        }))
    }

    pub fn create(
        &self,
        transaction_id: &str,
        configuration_kind: NetworkConfigurationKind,
        roles: &[PlannedPortRole],
    ) -> Result<(), PendingNetworkRolePlanStoreError> {
        if transaction_id.trim().is_empty() || roles.is_empty() {
            return Err(PendingNetworkRolePlanStoreError::Invalid(
                "transaction ID and roles are required".to_owned(),
            ));
        }
        if self.path.exists() {
            return Err(PendingNetworkRolePlanStoreError::AlreadyExists);
        }
        let parent = self.path.parent().ok_or_else(|| {
            PendingNetworkRolePlanStoreError::Invalid("pending path has no parent".to_owned())
        })?;
        fs::create_dir_all(parent)?;
        let persisted = PersistedPendingPlan {
            schema_version: 2,
            transaction_id: transaction_id.to_owned(),
            configuration_kind: Some(configuration_kind),
            assignments: roles
                .iter()
                .map(|role| PersistedAssignment {
                    stable_hardware_id: role.stable_hardware_id.clone(),
                    role: role.role,
                })
                .collect(),
        };
        let mut bytes = serde_json::to_vec_pretty(&persisted)
            .map_err(|error| PendingNetworkRolePlanStoreError::Invalid(error.to_string()))?;
        bytes.push(b'\n');
        let temporary = self
            .path
            .with_extension(format!("tmp-{}", std::process::id()));
        let result = write_new(&temporary, &self.path, &bytes);
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result?;
        sync_directory(parent)?;
        Ok(())
    }

    pub fn clear(&self) -> Result<(), PendingNetworkRolePlanStoreError> {
        match fs::remove_file(&self.path) {
            Ok(()) => {
                if let Some(parent) = self.path.parent() {
                    sync_directory(parent)?;
                }
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PersistedPendingPlan {
    schema_version: u8,
    transaction_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    configuration_kind: Option<NetworkConfigurationKind>,
    assignments: Vec<PersistedAssignment>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PersistedAssignment {
    stable_hardware_id: String,
    role: PortRole,
}

fn write_new(temporary: &Path, final_path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::hard_link(temporary, final_path)?;
    fs::remove_file(temporary)
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> io::Result<()> {
    fs::File::open(path)?.sync_all()
}
#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "elysium-pending-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }
    fn roles() -> Vec<PlannedPortRole> {
        vec![PlannedPortRole {
            kernel_name: "eth0".into(),
            stable_hardware_id: "pci:0".into(),
            role: PortRole::Wan,
        }]
    }

    #[test]
    fn pending_plan_is_create_once_loadable_and_clearable() {
        let root = path("lifecycle");
        let store = PendingNetworkRolePlanStore::new(root.join("pending.json"));
        store
            .create(
                "tx-1",
                NetworkConfigurationKind::MultiUplinkBundle,
                &roles(),
            )
            .unwrap();
        let pending = store.load().unwrap().unwrap();
        assert_eq!(pending.transaction_id, "tx-1");
        assert_eq!(
            pending.configuration_kind,
            NetworkConfigurationKind::MultiUplinkBundle
        );
        assert!(matches!(
            store.create("tx-2", NetworkConfigurationKind::NetworkOnly, &roles()),
            Err(PendingNetworkRolePlanStoreError::AlreadyExists)
        ));
        store.clear().unwrap();
        assert!(store.load().unwrap().is_none());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn version_one_pending_plan_loads_as_network_only() {
        let root = path("version-one");
        fs::create_dir_all(&root).unwrap();
        let path = root.join("pending.json");
        fs::write(
            &path,
            br#"{
  "schemaVersion": 1,
  "transactionId": "legacy",
  "assignments": [{"stableHardwareId":"pci:0","role":"WAN"}]
}"#,
        )
        .unwrap();

        let pending = PendingNetworkRolePlanStore::new(&path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(
            pending.configuration_kind,
            NetworkConfigurationKind::NetworkOnly
        );
        let _ = fs::remove_dir_all(root);
    }
}
