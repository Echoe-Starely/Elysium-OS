use crate::network_role_recovery::{AtomicNetworkConfigFile, NetworkConfigTarget};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"ELYACC01";
const MAX_FILE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenWrtNetworkAccessConfigBundle {
    pub network: Vec<u8>,
    pub firewall: Vec<u8>,
    pub ddns: Vec<u8>,
}

impl OpenWrtNetworkAccessConfigBundle {
    pub fn new(network: Vec<u8>, firewall: Vec<u8>, ddns: Vec<u8>) -> io::Result<Self> {
        validate_file("network", &network)?;
        validate_file("firewall", &firewall)?;
        validate_file("ddns", &ddns)?;
        Ok(Self {
            network,
            firewall,
            ddns,
        })
    }

    pub fn read_from_directory(directory: &Path) -> io::Result<Self> {
        let ddns = match fs::read(directory.join("ddns")) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                b"config ddns 'global'\n".to_vec()
            }
            Err(error) => return Err(error),
        };
        Self::new(
            fs::read(directory.join("network"))?,
            fs::read(directory.join("firewall"))?,
            ddns,
        )
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes =
            Vec::with_capacity(20 + self.network.len() + self.firewall.len() + self.ddns.len());
        bytes.extend_from_slice(MAGIC);
        for length in [self.network.len(), self.firewall.len(), self.ddns.len()] {
            bytes.extend_from_slice(&(length as u32).to_be_bytes());
        }
        bytes.extend_from_slice(&self.network);
        bytes.extend_from_slice(&self.firewall);
        bytes.extend_from_slice(&self.ddns);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < 20 || &bytes[..8] != MAGIC {
            return Err(invalid_data(
                "invalid network access configuration bundle header",
            ));
        }
        let lengths = [
            u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize,
            u32::from_be_bytes(bytes[12..16].try_into().unwrap()) as usize,
            u32::from_be_bytes(bytes[16..20].try_into().unwrap()) as usize,
        ];
        let expected = lengths
            .iter()
            .try_fold(20usize, |sum, length| sum.checked_add(*length))
            .ok_or_else(|| invalid_data("network access bundle length overflow"))?;
        if expected != bytes.len() {
            return Err(invalid_data(
                "network access configuration bundle is incomplete",
            ));
        }
        let network_end = 20 + lengths[0];
        let firewall_end = network_end + lengths[1];
        Self::new(
            bytes[20..network_end].to_vec(),
            bytes[network_end..firewall_end].to_vec(),
            bytes[firewall_end..].to_vec(),
        )
    }
}

#[derive(Debug, Clone)]
pub struct AtomicOpenWrtNetworkAccessConfig {
    directory: PathBuf,
}

impl AtomicOpenWrtNetworkAccessConfig {
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
        }
    }
}

impl NetworkConfigTarget for AtomicOpenWrtNetworkAccessConfig {
    fn replace(&mut self, bytes: &[u8]) -> io::Result<()> {
        let bundle = OpenWrtNetworkAccessConfigBundle::decode(bytes)?;
        for name in ["network", "firewall"] {
            require_regular_file(&self.directory.join(name), name)?;
        }
        let ddns_path = self.directory.join("ddns");
        if ddns_path.exists() {
            require_regular_file(&ddns_path, "ddns")?;
        }
        AtomicNetworkConfigFile::new(self.directory.join("network")).replace(&bundle.network)?;
        AtomicNetworkConfigFile::new(self.directory.join("firewall")).replace(&bundle.firewall)?;
        if !ddns_path.exists() {
            fs::write(&ddns_path, b"config ddns 'global'\n")?;
        }
        AtomicNetworkConfigFile::new(ddns_path).replace(&bundle.ddns)
    }

    fn read(&self) -> io::Result<Vec<u8>> {
        Ok(OpenWrtNetworkAccessConfigBundle::read_from_directory(&self.directory)?.encode())
    }
}

fn require_regular_file(path: &Path, name: &str) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_file() && !metadata.file_type().is_symlink() {
        Ok(())
    } else {
        Err(invalid_data(format!(
            "{name} target must be a regular file"
        )))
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
    fn three_file_bundle_round_trip_is_exact() {
        let value = OpenWrtNetworkAccessConfigBundle::new(
            b"network\n".to_vec(),
            b"firewall\n".to_vec(),
            b"ddns\n".to_vec(),
        )
        .unwrap();
        assert_eq!(
            OpenWrtNetworkAccessConfigBundle::decode(&value.encode()).unwrap(),
            value
        );
        let mut truncated = value.encode();
        truncated.pop();
        assert!(OpenWrtNetworkAccessConfigBundle::decode(&truncated).is_err());
    }
}
