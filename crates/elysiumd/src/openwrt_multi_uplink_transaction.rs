use crate::network_role_recovery::{AtomicNetworkConfigFile, NetworkConfigTarget};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const BUNDLE_MAGIC: &[u8; 8] = b"ELYCFG3\x01";
const CONFIG_NAMES: [&str; 3] = ["network", "firewall", "mwan3"];
pub const MAX_MULTI_UPLINK_CONFIG_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenWrtMultiUplinkConfigBundle {
    pub network: Vec<u8>,
    pub firewall: Vec<u8>,
    pub mwan3: Vec<u8>,
}

impl OpenWrtMultiUplinkConfigBundle {
    pub fn read_from_directory(directory: impl AsRef<Path>) -> io::Result<Self> {
        let directory = directory.as_ref();
        Self::new(
            fs::read(directory.join("network"))?,
            fs::read(directory.join("firewall"))?,
            fs::read(directory.join("mwan3"))?,
        )
    }

    pub fn new(network: Vec<u8>, firewall: Vec<u8>, mwan3: Vec<u8>) -> io::Result<Self> {
        validate_config("network", &network)?;
        validate_config("firewall", &firewall)?;
        validate_config("mwan3", &mwan3)?;
        Ok(Self {
            network,
            firewall,
            mwan3,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut encoded = Vec::with_capacity(
            BUNDLE_MAGIC.len() + 24 + self.network.len() + self.firewall.len() + self.mwan3.len(),
        );
        encoded.extend_from_slice(BUNDLE_MAGIC);
        for bytes in [&self.network, &self.firewall, &self.mwan3] {
            encoded.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            encoded.extend_from_slice(bytes);
        }
        encoded
    }

    pub fn decode(encoded: &[u8]) -> io::Result<Self> {
        if !encoded.starts_with(BUNDLE_MAGIC) {
            return Err(invalid_data(
                "multi-uplink configuration bundle has an invalid header",
            ));
        }
        let mut offset = BUNDLE_MAGIC.len();
        let mut configs = Vec::with_capacity(CONFIG_NAMES.len());
        for name in CONFIG_NAMES {
            let length_end = offset.checked_add(8).ok_or_else(|| {
                invalid_data("multi-uplink configuration bundle length overflowed")
            })?;
            let length_bytes: [u8; 8] = encoded
                .get(offset..length_end)
                .ok_or_else(|| invalid_data("multi-uplink configuration bundle is truncated"))?
                .try_into()
                .map_err(|_| invalid_data("multi-uplink configuration length is invalid"))?;
            let length = usize::try_from(u64::from_be_bytes(length_bytes))
                .map_err(|_| invalid_data("multi-uplink configuration is too large"))?;
            if !(1..=MAX_MULTI_UPLINK_CONFIG_BYTES).contains(&length) {
                return Err(invalid_data(format!(
                    "{name} configuration size {length} is outside 1..={MAX_MULTI_UPLINK_CONFIG_BYTES} bytes"
                )));
            }
            offset = length_end;
            let content_end = offset.checked_add(length).ok_or_else(|| {
                invalid_data("multi-uplink configuration bundle length overflowed")
            })?;
            let content = encoded
                .get(offset..content_end)
                .ok_or_else(|| invalid_data("multi-uplink configuration bundle is truncated"))?;
            configs.push(content.to_vec());
            offset = content_end;
        }
        if offset != encoded.len() {
            return Err(invalid_data(
                "multi-uplink configuration bundle contains trailing bytes",
            ));
        }
        Self::new(configs.remove(0), configs.remove(0), configs.remove(0))
    }
}

#[derive(Debug, Clone)]
pub struct AtomicOpenWrtMultiUplinkConfig {
    directory: PathBuf,
}

impl AtomicOpenWrtMultiUplinkConfig {
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
        }
    }

    pub fn production() -> Self {
        Self::new("/etc/config")
    }

    fn validate_targets(&self) -> io::Result<()> {
        for name in CONFIG_NAMES {
            let path = self.directory.join(name);
            if !fs::metadata(&path)?.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{} is not a regular configuration file", path.display()),
                ));
            }
        }
        Ok(())
    }
}

impl NetworkConfigTarget for AtomicOpenWrtMultiUplinkConfig {
    fn replace(&mut self, encoded: &[u8]) -> io::Result<()> {
        let bundle = OpenWrtMultiUplinkConfigBundle::decode(encoded)?;
        self.validate_targets()?;
        for (name, bytes) in [
            ("network", bundle.network.as_slice()),
            ("firewall", bundle.firewall.as_slice()),
            ("mwan3", bundle.mwan3.as_slice()),
        ] {
            NetworkConfigTarget::replace(
                &mut AtomicNetworkConfigFile::new(self.directory.join(name)),
                bytes,
            )?;
        }
        Ok(())
    }

    fn read(&self) -> io::Result<Vec<u8>> {
        Ok(OpenWrtMultiUplinkConfigBundle::read_from_directory(&self.directory)?.encode())
    }
}

fn validate_config(name: &str, bytes: &[u8]) -> io::Result<()> {
    if (1..=MAX_MULTI_UPLINK_CONFIG_BYTES).contains(&bytes.len()) {
        Ok(())
    } else {
        Err(invalid_data(format!(
            "{name} configuration size {} is outside 1..={MAX_MULTI_UPLINK_CONFIG_BYTES} bytes",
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
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(label: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "elysium-multi-uplink-transaction-{label}-{}-{nonce}",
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

    fn bundle(label: &str) -> OpenWrtMultiUplinkConfigBundle {
        OpenWrtMultiUplinkConfigBundle::new(
            format!("network-{label}\n").into_bytes(),
            format!("firewall-{label}\n").into_bytes(),
            format!("mwan3-{label}\n").into_bytes(),
        )
        .expect("bundle")
    }

    fn write_bundle(directory: &Path, bundle: &OpenWrtMultiUplinkConfigBundle) {
        fs::write(directory.join("network"), &bundle.network).expect("write network");
        fs::write(directory.join("firewall"), &bundle.firewall).expect("write firewall");
        fs::write(directory.join("mwan3"), &bundle.mwan3).expect("write mwan3");
    }

    #[test]
    fn bundle_round_trip_preserves_all_three_files_exactly() {
        let original = bundle("original");
        assert_eq!(
            OpenWrtMultiUplinkConfigBundle::decode(&original.encode()).expect("decode"),
            original
        );
    }

    #[test]
    fn malformed_or_incomplete_bundles_fail_closed() {
        let encoded = bundle("candidate").encode();
        assert!(OpenWrtMultiUplinkConfigBundle::decode(&encoded[1..]).is_err());
        assert!(OpenWrtMultiUplinkConfigBundle::decode(&encoded[..encoded.len() - 1]).is_err());
        let mut trailing = encoded;
        trailing.push(0);
        assert!(OpenWrtMultiUplinkConfigBundle::decode(&trailing).is_err());
    }

    #[test]
    fn target_replaces_and_reads_the_complete_bundle() {
        let directory = TestDirectory::new("replace");
        write_bundle(&directory.0, &bundle("original"));
        let candidate = bundle("candidate");
        let mut target = AtomicOpenWrtMultiUplinkConfig::new(&directory.0);

        target.replace(&candidate.encode()).expect("replace bundle");

        assert_eq!(target.read().expect("read bundle"), candidate.encode());
    }

    #[test]
    fn invalid_target_is_rejected_before_any_file_changes() {
        let directory = TestDirectory::new("preflight");
        let original = bundle("original");
        write_bundle(&directory.0, &original);
        fs::remove_file(directory.0.join("mwan3")).expect("remove target");
        fs::create_dir(directory.0.join("mwan3")).expect("create invalid target");
        let mut target = AtomicOpenWrtMultiUplinkConfig::new(&directory.0);

        assert!(target.replace(&bundle("candidate").encode()).is_err());

        assert_eq!(
            fs::read(directory.0.join("network")).expect("network"),
            original.network
        );
        assert_eq!(
            fs::read(directory.0.join("firewall")).expect("firewall"),
            original.firewall
        );
    }
}
