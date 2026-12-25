use crate::contract::PortRole;
use crate::network_ports::{
    DetectedPhysicalPort, PlannedPortRole, PortPlanError, RoleSelection, validate_user_role_plan,
};
use serde::{Deserialize, Serialize};
use std::fmt;
#[cfg(unix)]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const ROLE_STATE_SCHEMA_VERSION: u8 = 1;
const FILE_PREFIX: &str = "role-plan-";
const FILE_SUFFIX: &str = ".json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRolePlan {
    pub revision: u64,
    pub roles: Vec<PlannedPortRole>,
}

#[derive(Debug)]
pub enum RoleStoreError {
    Io(io::Error),
    InvalidPlan(PortPlanError),
    InvalidState(String),
}

impl fmt::Display for RoleStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "network role state I/O failed: {error}"),
            Self::InvalidPlan(error) => write!(formatter, "network role plan is invalid: {error}"),
            Self::InvalidState(message) => {
                write!(formatter, "stored network role state is invalid: {message}")
            }
        }
    }
}

impl std::error::Error for RoleStoreError {}

impl From<io::Error> for RoleStoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<PortPlanError> for RoleStoreError {
    fn from(error: PortPlanError) -> Self {
        Self::InvalidPlan(error)
    }
}

#[derive(Debug, Clone)]
pub struct NetworkRoleStore {
    directory: PathBuf,
}

impl NetworkRoleStore {
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
        }
    }

    pub fn load(
        &self,
        detected: &[DetectedPhysicalPort],
    ) -> Result<Option<StoredRolePlan>, RoleStoreError> {
        let Some((revision, path)) = self.latest_generation()? else {
            return Ok(None);
        };
        let bytes = fs::read(&path)?;
        let roles = decode_saved_plan(revision, &bytes, detected)?;
        Ok(Some(StoredRolePlan { revision, roles }))
    }

    pub fn save(
        &self,
        detected: &[DetectedPhysicalPort],
        selections: &[RoleSelection],
    ) -> Result<StoredRolePlan, RoleStoreError> {
        let roles = validate_user_role_plan(detected, selections)?;
        fs::create_dir_all(&self.directory)?;
        let revision = self
            .latest_generation()?
            .map_or(1, |(current, _)| current.saturating_add(1));
        if revision == u64::MAX {
            return Err(RoleStoreError::InvalidState(
                "role state revision limit reached".to_owned(),
            ));
        }

        let persisted = PersistedRolePlan {
            schema_version: ROLE_STATE_SCHEMA_VERSION,
            revision,
            assignments: roles
                .iter()
                .map(|role| PersistedRoleAssignment {
                    stable_hardware_id: role.stable_hardware_id.clone(),
                    role: role.role,
                })
                .collect(),
        };
        let mut bytes = serde_json::to_vec_pretty(&persisted).map_err(|error| {
            RoleStoreError::InvalidState(format!("cannot serialize role state: {error}"))
        })?;
        bytes.push(b'\n');

        let final_path = self.directory.join(generation_filename(revision));
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let temporary_path = self.directory.join(format!(
            ".role-plan-{revision:020}-{}-{nonce}.tmp",
            std::process::id()
        ));
        let write_result = write_generation(&temporary_path, &final_path, &bytes);
        if write_result.is_err() {
            let _ = fs::remove_file(&temporary_path);
        }
        write_result?;
        sync_directory(&self.directory)?;

        Ok(StoredRolePlan { revision, roles })
    }

    fn latest_generation(&self) -> Result<Option<(u64, PathBuf)>, RoleStoreError> {
        let entries = match fs::read_dir(&self.directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let mut latest: Option<(u64, PathBuf)> = None;
        for entry in entries {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(revision) = parse_generation_filename(&name) else {
                continue;
            };
            if latest
                .as_ref()
                .is_none_or(|(current, _)| revision > *current)
            {
                latest = Some((revision, entry.path()));
            }
        }
        Ok(latest)
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_saved_plan(
    filename: &str,
    bytes: &[u8],
    detected: &[DetectedPhysicalPort],
) -> Result<(), RoleStoreError> {
    let revision = parse_generation_filename(filename)
        .ok_or_else(|| RoleStoreError::InvalidState("invalid role plan filename".to_owned()))?;
    decode_saved_plan(revision, bytes, detected).map(|_| ())
}

fn decode_saved_plan(
    revision: u64,
    bytes: &[u8],
    detected: &[DetectedPhysicalPort],
) -> Result<Vec<PlannedPortRole>, RoleStoreError> {
    let persisted: PersistedRolePlan = serde_json::from_slice(bytes)
        .map_err(|error| RoleStoreError::InvalidState(error.to_string()))?;
    if persisted.schema_version != ROLE_STATE_SCHEMA_VERSION {
        return Err(RoleStoreError::InvalidState(format!(
            "unsupported schema version {}",
            persisted.schema_version
        )));
    }
    if persisted.revision != revision {
        return Err(RoleStoreError::InvalidState(format!(
            "revision {} does not match filename revision {revision}",
            persisted.revision
        )));
    }
    let selections = persisted
        .assignments
        .into_iter()
        .map(|assignment| RoleSelection {
            stable_hardware_id: assignment.stable_hardware_id,
            role: assignment.role,
        })
        .collect::<Vec<_>>();
    Ok(validate_user_role_plan(detected, &selections)?)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PersistedRolePlan {
    schema_version: u8,
    revision: u64,
    assignments: Vec<PersistedRoleAssignment>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PersistedRoleAssignment {
    stable_hardware_id: String,
    role: PortRole,
}

fn generation_filename(revision: u64) -> String {
    format!("{FILE_PREFIX}{revision:020}{FILE_SUFFIX}")
}

fn parse_generation_filename(name: &str) -> Option<u64> {
    name.strip_prefix(FILE_PREFIX)?
        .strip_suffix(FILE_SUFFIX)?
        .parse()
        .ok()
}

fn write_generation(temporary_path: &Path, final_path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut temporary = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temporary_path)?;
    temporary.write_all(bytes)?;
    temporary.sync_all()?;
    fs::hard_link(temporary_path, final_path)?;
    fs::remove_file(temporary_path)?;
    Ok(())
}

#[cfg(unix)]
fn sync_directory(directory: &Path) -> io::Result<()> {
    File::open(directory)?.sync_all()
}

#[cfg(not(unix))]
fn sync_directory(_directory: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(label: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "elysium-role-store-{label}-{}-{nonce}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create test directory");
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn detected_ports(count: usize) -> Vec<DetectedPhysicalPort> {
        (0..count)
            .map(|index| {
                DetectedPhysicalPort::new(
                    format!("eth{index}"),
                    format!("pci:0000:{:02}:00.0", index + 2),
                )
            })
            .collect()
    }

    fn select_last_as_wan(detected: &[DetectedPhysicalPort]) -> Vec<RoleSelection> {
        let last = detected
            .last()
            .expect("at least one port")
            .stable_hardware_id
            .clone();
        detected
            .iter()
            .map(|port| RoleSelection {
                stable_hardware_id: port.stable_hardware_id.clone(),
                role: if port.stable_hardware_id == last {
                    PortRole::Wan
                } else {
                    PortRole::Lan
                },
            })
            .collect()
    }

    #[test]
    fn saves_and_reloads_every_count_from_one_through_ten() {
        for count in 1..=10 {
            let directory = TestDirectory::new(&format!("count-{count}"));
            let detected = detected_ports(count);
            let selections = select_last_as_wan(&detected);
            let saved = NetworkRoleStore::new(&directory.0)
                .save(&detected, &selections)
                .expect("save role plan");
            let reloaded = NetworkRoleStore::new(&directory.0)
                .load(&detected)
                .expect("load role plan")
                .expect("stored role plan");

            assert_eq!(saved, reloaded);
            assert_eq!(reloaded.revision, 1);
            assert_eq!(reloaded.roles.len(), count);
            assert_eq!(
                reloaded
                    .roles
                    .iter()
                    .filter(|port| port.role == PortRole::Wan)
                    .count(),
                1
            );
            assert_eq!(
                reloaded
                    .roles
                    .iter()
                    .find(|port| port.role == PortRole::Wan)
                    .unwrap()
                    .kernel_name,
                format!("eth{}", count - 1)
            );
        }
    }

    #[test]
    fn product_role_state_can_preserve_multiple_wan_ports() {
        let directory = TestDirectory::new("multiple-wan");
        let detected = detected_ports(3);
        let selections = detected
            .iter()
            .enumerate()
            .map(|(index, port)| RoleSelection {
                stable_hardware_id: port.stable_hardware_id.clone(),
                role: if index < 2 {
                    PortRole::Wan
                } else {
                    PortRole::Lan
                },
            })
            .collect::<Vec<_>>();
        let store = NetworkRoleStore::new(&directory.0);

        store
            .save(&detected, &selections)
            .expect("save product plan");
        let loaded = store
            .load(&detected)
            .expect("load product plan")
            .expect("stored plan");

        assert_eq!(
            loaded
                .roles
                .iter()
                .filter(|port| port.role == PortRole::Wan)
                .count(),
            2
        );
    }

    #[test]
    fn stable_identity_keeps_roles_when_kernel_names_change() {
        let directory = TestDirectory::new("rename");
        let detected = detected_ports(2);
        let selections = select_last_as_wan(&detected);
        NetworkRoleStore::new(&directory.0)
            .save(&detected, &selections)
            .expect("save role plan");

        let renamed = vec![
            DetectedPhysicalPort::new("eth7", detected[0].stable_hardware_id.clone()),
            DetectedPhysicalPort::new("eth3", detected[1].stable_hardware_id.clone()),
        ];
        let reloaded = NetworkRoleStore::new(&directory.0)
            .load(&renamed)
            .expect("load renamed plan")
            .expect("stored role plan");

        assert_eq!(
            reloaded
                .roles
                .iter()
                .find(|port| port.role == PortRole::Wan)
                .unwrap()
                .kernel_name,
            "eth3"
        );
    }

    #[test]
    fn a_new_port_requires_confirmation_instead_of_joining_lan() {
        let directory = TestDirectory::new("new-port");
        let detected = detected_ports(2);
        NetworkRoleStore::new(&directory.0)
            .save(&detected, &select_last_as_wan(&detected))
            .expect("save role plan");

        let expanded = detected_ports(3);
        assert!(matches!(
            NetworkRoleStore::new(&directory.0).load(&expanded),
            Err(RoleStoreError::InvalidPlan(
                PortPlanError::MissingRoleSelection(_)
            ))
        ));
    }

    #[test]
    fn invalid_plan_is_rejected_before_a_generation_is_created() {
        let directory = TestDirectory::new("invalid");
        let detected = detected_ports(2);
        let selections = detected
            .iter()
            .map(|port| RoleSelection {
                stable_hardware_id: port.stable_hardware_id.clone(),
                role: PortRole::Lan,
            })
            .collect::<Vec<_>>();

        assert!(matches!(
            NetworkRoleStore::new(&directory.0).save(&detected, &selections),
            Err(RoleStoreError::InvalidPlan(PortPlanError::NoWanSelected))
        ));
        assert_eq!(
            fs::read_dir(&directory.0).expect("read directory").count(),
            0
        );
    }

    #[test]
    fn incomplete_temporary_file_is_ignored() {
        let directory = TestDirectory::new("interrupted");
        fs::write(directory.0.join(".role-plan-interrupted.tmp"), b"{")
            .expect("write interrupted file");
        let detected = detected_ports(1);

        assert!(
            NetworkRoleStore::new(&directory.0)
                .load(&detected)
                .expect("load without completed generation")
                .is_none()
        );
    }

    #[test]
    fn corrupted_latest_generation_fails_closed() {
        let directory = TestDirectory::new("corrupt");
        let detected = detected_ports(1);
        let store = NetworkRoleStore::new(&directory.0);
        store
            .save(&detected, &select_last_as_wan(&detected))
            .expect("save role plan");
        fs::write(directory.0.join(generation_filename(2)), b"{")
            .expect("write corrupt generation");

        assert!(matches!(
            store.load(&detected),
            Err(RoleStoreError::InvalidState(_))
        ));
    }
}
