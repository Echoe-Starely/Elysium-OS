use crate::network_role_executor::{MAX_NETWORK_CONFIG_BYTES, NetworkRoleSystemAdapter};
use crate::network_role_recovery::{AtomicNetworkConfigFile, NetworkConfigTarget};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MAGIC: &[u8; 8] = b"ELYWAN01";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenWrtSingleWanConfigBundle {
    pub network: Vec<u8>,
    pub firewall: Vec<u8>,
}

impl OpenWrtSingleWanConfigBundle {
    pub fn new(network: Vec<u8>, firewall: Vec<u8>) -> io::Result<Self> {
        if network.is_empty()
            || firewall.is_empty()
            || network
                .len()
                .saturating_add(firewall.len())
                .saturating_add(16)
                > MAX_NETWORK_CONFIG_BYTES
        {
            return Err(io::Error::other("single WAN configuration size is invalid"));
        }
        Ok(Self { network, firewall })
    }

    pub fn read(directory: &Path) -> io::Result<Self> {
        for name in ["network", "firewall"] {
            if !fs::symlink_metadata(directory.join(name))?
                .file_type()
                .is_file()
            {
                return Err(io::Error::other(
                    "single WAN configuration must use regular files",
                ));
            }
        }
        Self::new(
            fs::read(directory.join("network"))?,
            fs::read(directory.join("firewall"))?,
        )
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(16 + self.network.len() + self.firewall.len());
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&(self.network.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&(self.firewall.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&self.network);
        bytes.extend_from_slice(&self.firewall);
        bytes
    }

    fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < 16 || &bytes[..8] != MAGIC || bytes.len() > MAX_NETWORK_CONFIG_BYTES {
            return Err(io::Error::other("invalid single WAN configuration bundle"));
        }
        let network_len = u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let firewall_len = u32::from_be_bytes(bytes[12..16].try_into().unwrap()) as usize;
        if network_len
            .checked_add(firewall_len)
            .and_then(|n| n.checked_add(16))
            != Some(bytes.len())
        {
            return Err(io::Error::other(
                "incomplete single WAN configuration bundle",
            ));
        }
        Self::new(
            bytes[16..16 + network_len].to_vec(),
            bytes[16 + network_len..].to_vec(),
        )
    }
}

#[derive(Debug, Clone)]
pub struct OpenWrtSingleWanSystemAdapter {
    directory: PathBuf,
    firewall_check: PathBuf,
    firewall_service: PathBuf,
    network_service: PathBuf,
    reload_services: bool,
    reload_network_service: bool,
}

impl OpenWrtSingleWanSystemAdapter {
    pub fn production() -> Self {
        Self {
            directory: PathBuf::from("/etc/config"),
            firewall_check: PathBuf::from("/sbin/fw4"),
            firewall_service: PathBuf::from("/etc/init.d/firewall"),
            network_service: PathBuf::from("/etc/init.d/network"),
            reload_services: true,
            reload_network_service: true,
        }
    }

    pub fn startup_recovery() -> Self {
        Self {
            reload_services: false,
            ..Self::production()
        }
    }

    pub fn for_reconnect() -> Self {
        Self {
            reload_network_service: false,
            ..Self::production()
        }
    }

    fn run(program: &Path, argument: &str) -> io::Result<()> {
        let status = Command::new(program)
            .arg(argument)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !status.success() {
            return Err(io::Error::other(format!(
                "{} {argument} exited with {status}",
                program.display()
            )));
        }
        Ok(())
    }
}

impl NetworkRoleSystemAdapter for OpenWrtSingleWanSystemAdapter {
    fn check_mutation_ready(&self) -> io::Result<()> {
        crate::openwrt_uci::require_committed_network(&self.directory)
    }
    fn read_network_config(&self) -> io::Result<Vec<u8>> {
        Ok(OpenWrtSingleWanConfigBundle::read(&self.directory)?.encode())
    }

    fn replace_network_config(&mut self, bytes: &[u8]) -> io::Result<()> {
        let bundle = OpenWrtSingleWanConfigBundle::decode(bytes)?;
        // Validate both targets before the first write. The common executor
        // journals the pair and restores it after a partial write or restart.
        let previous = OpenWrtSingleWanConfigBundle::read(&self.directory)?;
        if self.reload_network_service {
            AtomicNetworkConfigFile::new(self.directory.join("network"))
                .replace(&bundle.network)?;
        } else if previous.network != bundle.network {
            return Err(io::Error::other(
                "reconnect must preserve the existing network configuration",
            ));
        }
        AtomicNetworkConfigFile::new(self.directory.join("firewall")).replace(&bundle.firewall)
    }

    fn reload_network(&mut self) -> io::Result<()> {
        if self.reload_services {
            Self::run(&self.firewall_check, "check")?;
            Self::run(&self.firewall_service, "reload")?;
            if self.reload_network_service {
                Self::run(&self.network_service, "reload")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_role_executor::{ApplyNetworkRoleCandidate, NetworkRoleExecutor};
    use crate::network_role_transaction::NetworkRoleTransactionState;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestDirectory(PathBuf);
    impl TestDirectory {
        fn new() -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("elysium-single-wan-{}-{nonce}", std::process::id()));
            fs::create_dir(&path).unwrap();
            fs::create_dir(path.join("config")).unwrap();
            fs::write(path.join("config/network"), b"old network\n").unwrap();
            fs::write(path.join("config/firewall"), b"old firewall\n").unwrap();
            Self(path)
        }
        fn adapter(&self) -> OpenWrtSingleWanSystemAdapter {
            OpenWrtSingleWanSystemAdapter {
                directory: self.0.join("config"),
                reload_services: false,
                ..OpenWrtSingleWanSystemAdapter::production()
            }
        }
        fn executor(&self) -> NetworkRoleExecutor<OpenWrtSingleWanSystemAdapter> {
            NetworkRoleExecutor::new(
                self.0.join("journal"),
                self.0.join("snapshots"),
                self.adapter(),
            )
        }
    }
    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn restart_recovers_both_files_from_a_partially_written_single_wan_pair() {
        let directory = TestDirectory::new();
        let original = directory.adapter().read_network_config().unwrap();
        let candidate = OpenWrtSingleWanConfigBundle::new(
            b"new network\n".to_vec(),
            b"new firewall\n".to_vec(),
        )
        .unwrap()
        .encode();
        let transaction = directory
            .executor()
            .apply_candidate(ApplyNetworkRoleCandidate {
                transaction_id: "single-wan-restart",
                candidate_config: &candidate,
                confirmation_window_seconds: 60,
                now_epoch_seconds: 100,
            })
            .unwrap();
        assert_eq!(
            transaction.state,
            NetworkRoleTransactionState::AwaitingConfirmation
        );
        fs::write(directory.0.join("config/firewall"), b"old firewall\n").unwrap();
        let recovered = directory.executor().recover_incomplete().unwrap();
        assert_eq!(recovered.state, NetworkRoleTransactionState::RolledBack);
        assert_eq!(directory.adapter().read_network_config().unwrap(), original);
        assert_eq!(
            directory.executor().recover_incomplete().unwrap().state,
            NetworkRoleTransactionState::RolledBack
        );
    }

    #[test]
    fn malformed_bundle_never_partially_changes_network_or_firewall() {
        let directory = TestDirectory::new();
        let mut adapter = directory.adapter();
        let original = adapter.read_network_config().unwrap();
        let mut truncated = original.clone();
        truncated.pop();
        assert!(adapter.replace_network_config(&truncated).is_err());
        assert!(
            adapter
                .replace_network_config(b"legacy plain network")
                .is_err()
        );
        assert_eq!(adapter.read_network_config().unwrap(), original);
    }

    #[cfg(unix)]
    #[test]
    fn reconnect_association_preserves_network_bytes_and_skips_network_reload() {
        use std::os::unix::fs::PermissionsExt;
        let directory = TestDirectory::new();
        let marker = directory.0.join("reconnect-operations");
        let program = directory.0.join("firewall-command");
        fs::write(
            &program,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$1\" >> '{}'\n",
                marker.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
        let mut adapter = OpenWrtSingleWanSystemAdapter {
            directory: directory.0.join("config"),
            firewall_check: program.clone(),
            firewall_service: program,
            network_service: directory.0.join("network-must-not-run"),
            ..OpenWrtSingleWanSystemAdapter::for_reconnect()
        };
        let before = adapter.read_network_config().unwrap();
        let wrong_network = OpenWrtSingleWanConfigBundle::new(
            b"changed account\n".to_vec(),
            b"new firewall\n".to_vec(),
        )
        .unwrap();
        assert!(
            adapter
                .replace_network_config(&wrong_network.encode())
                .is_err()
        );
        assert_eq!(adapter.read_network_config().unwrap(), before);
        let candidate = OpenWrtSingleWanConfigBundle::new(
            b"old network\n".to_vec(),
            b"new firewall\n".to_vec(),
        )
        .unwrap();
        adapter.replace_network_config(&candidate.encode()).unwrap();
        adapter.reload_network().unwrap();
        assert_eq!(
            fs::read(directory.0.join("config/network")).unwrap(),
            b"old network\n"
        );
        assert_eq!(fs::read_to_string(marker).unwrap(), "check\nreload\n");
    }

    #[cfg(unix)]
    #[test]
    fn firewall_reload_precedes_network_reload_and_failed_check_preserves_files() {
        use std::os::unix::fs::PermissionsExt;
        let directory = TestDirectory::new();
        let mut adapter = directory.adapter();
        let marker = directory.0.join("operations");
        let programs = ["fw4", "firewall", "network"].map(|name| directory.0.join(name));
        for (name, program) in ["fw4", "firewall", "network"].into_iter().zip(&programs) {
            fs::write(
                program,
                format!(
                    "#!/bin/sh\nprintf '%s:%s\\n' '{name}' \"$1\" >> '{}'\n",
                    marker.display()
                ),
            )
            .unwrap();
            fs::set_permissions(program, fs::Permissions::from_mode(0o700)).unwrap();
        }
        adapter.firewall_check = programs[0].clone();
        adapter.firewall_service = programs[1].clone();
        adapter.network_service = programs[2].clone();
        adapter.reload_services = true;
        adapter.reload_network().unwrap();
        assert_eq!(
            fs::read_to_string(&marker).unwrap(),
            "fw4:check\nfirewall:reload\nnetwork:reload\n"
        );
        fs::write(&programs[0], format!(
            "#!/bin/sh\nprintf 'fw4:check\\n' >> '{}'\nif grep -q 'new firewall' '{}'; then exit 1; fi\n",
            marker.display(), directory.0.join("config/firewall").display()
        )).unwrap();
        let original = adapter.read_network_config().unwrap();
        let mut executor = NetworkRoleExecutor::new(
            directory.0.join("journal"),
            directory.0.join("snapshots"),
            adapter,
        );
        let candidate = OpenWrtSingleWanConfigBundle::new(
            b"new network\n".to_vec(),
            b"new firewall\n".to_vec(),
        )
        .unwrap()
        .encode();
        assert!(
            executor
                .apply_candidate(ApplyNetworkRoleCandidate {
                    transaction_id: "single-wan-failed-check",
                    candidate_config: &candidate,
                    confirmation_window_seconds: 60,
                    now_epoch_seconds: 100,
                })
                .is_err()
        );
        assert_eq!(directory.adapter().read_network_config().unwrap(), original);
        assert_eq!(
            executor.load_current().unwrap().state,
            NetworkRoleTransactionState::RolledBack
        );
        assert_eq!(
            fs::read_to_string(&marker).unwrap(),
            "fw4:check\nfirewall:reload\nnetwork:reload\nfw4:check\nfw4:check\nfirewall:reload\nnetwork:reload\n"
        );
    }
}
