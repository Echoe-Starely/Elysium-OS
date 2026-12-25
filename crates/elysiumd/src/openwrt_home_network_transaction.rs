use crate::network_role_recovery::{AtomicNetworkConfigFile, NetworkConfigTarget};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"ELYHOM01";
const MAX_FILE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenWrtHomeNetworkConfigBundle {
    pub network: Vec<u8>,
    pub dhcp: Vec<u8>,
}

impl OpenWrtHomeNetworkConfigBundle {
    pub fn new(network: Vec<u8>, dhcp: Vec<u8>) -> io::Result<Self> {
        validate_file("network", &network)?;
        validate_file("dhcp", &dhcp)?;
        Ok(Self { network, dhcp })
    }

    pub fn read_from_directory(directory: &Path) -> io::Result<Self> {
        Self::new(
            fs::read(directory.join("network"))?,
            fs::read(directory.join("dhcp"))?,
        )
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(16 + self.network.len() + self.dhcp.len());
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&(self.network.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&(self.dhcp.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&self.network);
        bytes.extend_from_slice(&self.dhcp);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < 16 || &bytes[..8] != MAGIC {
            return Err(invalid_data(
                "invalid home network configuration bundle header",
            ));
        }
        let network_len = u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let dhcp_len = u32::from_be_bytes(bytes[12..16].try_into().unwrap()) as usize;
        let expected = 16usize
            .checked_add(network_len)
            .and_then(|value| value.checked_add(dhcp_len))
            .ok_or_else(|| invalid_data("home network bundle length overflow"))?;
        if expected != bytes.len() {
            return Err(invalid_data(
                "home network configuration bundle is incomplete",
            ));
        }
        Self::new(
            bytes[16..16 + network_len].to_vec(),
            bytes[16 + network_len..].to_vec(),
        )
    }
}

#[derive(Debug, Clone)]
pub struct AtomicOpenWrtHomeNetworkConfig {
    directory: PathBuf,
}

impl AtomicOpenWrtHomeNetworkConfig {
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
        }
    }
}

impl NetworkConfigTarget for AtomicOpenWrtHomeNetworkConfig {
    fn replace(&mut self, bytes: &[u8]) -> io::Result<()> {
        let bundle = OpenWrtHomeNetworkConfigBundle::decode(bytes)?;
        for name in ["network", "dhcp"] {
            let metadata = fs::symlink_metadata(self.directory.join(name))?;
            if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
                return Err(invalid_data(format!(
                    "{name} target must be a regular file"
                )));
            }
        }
        AtomicNetworkConfigFile::new(self.directory.join("network")).replace(&bundle.network)?;
        AtomicNetworkConfigFile::new(self.directory.join("dhcp")).replace(&bundle.dhcp)
    }

    fn read(&self) -> io::Result<Vec<u8>> {
        Ok(OpenWrtHomeNetworkConfigBundle::read_from_directory(&self.directory)?.encode())
    }
}

fn validate_file(name: &str, bytes: &[u8]) -> io::Result<()> {
    if (1..=MAX_FILE_BYTES).contains(&bytes.len()) {
        Ok(())
    } else {
        Err(invalid_data(format!(
            "{name} configuration size {} is outside 1..={MAX_FILE_BYTES} bytes",
            bytes.len()
        )))
    }
}

fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_round_trip_is_exact_and_trailing_data_is_rejected() {
        let value =
            OpenWrtHomeNetworkConfigBundle::new(b"network\n".to_vec(), b"dhcp\n".to_vec()).unwrap();
        assert_eq!(
            OpenWrtHomeNetworkConfigBundle::decode(&value.encode()).unwrap(),
            value
        );
        let mut trailing = value.encode();
        trailing.push(0);
        assert!(OpenWrtHomeNetworkConfigBundle::decode(&trailing).is_err());
    }
}
