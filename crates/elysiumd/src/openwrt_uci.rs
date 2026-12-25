//! Private candidate packages keep UCI's default delta paths out of a transaction.
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn require_committed_network(config_directory: &Path) -> io::Result<()> {
    if config_directory != Path::new("/etc/config") {
        return Ok(());
    }
    require_empty_changes(Path::new("/tmp/.uci"))
}

fn require_empty_changes(directory: &Path) -> io::Result<()> {
    match fs::symlink_metadata(directory) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
        Ok(metadata) if !metadata.file_type().is_dir() => {
            return Err(io::Error::other("invalid shared UCI change directory"));
        }
        Ok(_) => {}
    }
    for package in ["network", "firewall", "dhcp", "mwan3", "ddns"] {
        match fs::symlink_metadata(directory.join(package)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
            Ok(metadata) if metadata.is_file() && metadata.len() == 0 => {}
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "finish or revert the pending OpenWrt network configuration first",
                ));
            }
        }
    }
    Ok(())
}

pub(crate) struct IsolatedUciConfig {
    path: PathBuf,
    changes: PathBuf,
    namespace: String,
    packages: Vec<String>,
}

impl IsolatedUciConfig {
    pub(crate) fn new(files: &[(&str, &[u8])]) -> io::Result<Self> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let namespace = format!("elysium_uci_{}_{nonce}", std::process::id());
        let base = std::env::temp_dir().canonicalize()?;
        let path = base.join(&namespace);
        fs::create_dir(&path)?;
        let value = Self {
            changes: path.join(".changes"),
            path,
            namespace,
            packages: files.iter().map(|(name, _)| (*name).to_owned()).collect(),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&value.path, fs::Permissions::from_mode(0o700))?;
        }
        fs::create_dir(&value.changes)?;
        for (index, (name, bytes)) in files.iter().enumerate() {
            if name.is_empty()
                || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                || value.packages[..index]
                    .iter()
                    .any(|previous| previous.as_str() == *name)
            {
                return Err(io::Error::other("invalid private UCI package name"));
            }
            fs::write(value.path.join(value.private_name(name)?), bytes)?;
        }
        Ok(value)
    }

    fn private_name(&self, package: &str) -> io::Result<String> {
        if !self.packages.iter().any(|name| name == package) {
            return Err(io::Error::other(
                "UCI operation references an unstaged package",
            ));
        }
        Ok(format!("{}_{package}", self.namespace))
    }

    pub(crate) fn argument(&self, argument: &str) -> io::Result<String> {
        match argument.split_once('.') {
            Some((package, rest)) => Ok(format!("{}.{rest}", self.private_name(package)?)),
            None => self.private_name(argument),
        }
    }

    pub(crate) fn batch(&self, batch: &str) -> io::Result<String> {
        let mut rendered = String::with_capacity(batch.len());
        for line in batch.lines() {
            if line.is_empty() {
                continue;
            }
            let (operation, argument) = line
                .split_once(' ')
                .ok_or_else(|| io::Error::other("invalid UCI candidate operation"))?;
            rendered.push_str(operation);
            rendered.push(' ');
            rendered.push_str(&self.argument(argument)?);
            rendered.push('\n');
        }
        Ok(rendered)
    }

    pub(crate) fn command(&self, program: &Path) -> Command {
        let mut command = Command::new(program);
        command
            .arg("-c")
            .arg(&self.path)
            .arg("-C")
            .arg(&self.path)
            .arg("-t")
            .arg(&self.changes);
        command
    }

    pub(crate) fn read(&self, package: &str) -> io::Result<Vec<u8>> {
        fs::read(self.path.join(self.private_name(package)?))
    }
}

impl Drop for IsolatedUciConfig {
    fn drop(&mut self) {
        // The owned directory must still resolve to the absolute target created
        // by this instance. remove_dir_all does not follow child symlinks.
        if self
            .path
            .canonicalize()
            .is_ok_and(|actual| actual == self.path)
        {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_package_rewriting_preserves_values_and_credential_text() {
        let config =
            IsolatedUciConfig::new(&[("network", b"original\n"), ("firewall", b"firewall\n")])
                .unwrap();
        let batch = "set network.wan.password='network.wan.password=原始 值'\nadd_list firewall.wan.network='network'\ncommit network\ncommit firewall\n";
        let result = config.batch(batch).unwrap();
        assert_eq!(
            result,
            format!(
                "set {}.wan.password='network.wan.password=原始 值'\nadd_list {}.wan.network='network'\ncommit {}\ncommit {}\n",
                config.private_name("network").unwrap(),
                config.private_name("firewall").unwrap(),
                config.private_name("network").unwrap(),
                config.private_name("firewall").unwrap()
            )
        );
        assert_eq!(config.read("network").unwrap(), b"original\n");
        assert!(config.argument("system.hostname=unrequested").is_err());
    }

    #[test]
    fn candidate_names_are_unique_and_private_files_are_removed() {
        let first = IsolatedUciConfig::new(&[("network", b"first\n")]).unwrap();
        let second = IsolatedUciConfig::new(&[("network", b"second\n")]).unwrap();
        assert_ne!(
            first.private_name("network").unwrap(),
            second.private_name("network").unwrap()
        );
        let path = first.path.clone();
        assert!(first.changes.is_dir());
        drop(first);
        assert!(!path.exists());
        assert_eq!(second.read("network").unwrap(), b"second\n");
    }

    #[test]
    fn shared_staging_guard_accepts_empty_files_and_retains_pending_changes() {
        let owner = IsolatedUciConfig::new(&[("network", b"original\n")]).unwrap();
        let directory = owner.path.join("shared-changes");
        assert!(require_empty_changes(&directory).is_ok());
        fs::create_dir(&directory).unwrap();
        fs::write(directory.join("network"), b"").unwrap();
        assert!(require_empty_changes(&directory).is_ok());
        let delta = b"network.lan.ipaddr='10.99.88.1'\n";
        fs::write(directory.join("network"), delta).unwrap();
        assert_eq!(
            require_empty_changes(&directory).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(fs::read(directory.join("network")).unwrap(), delta);
        fs::write(directory.join("network"), b"").unwrap();
        assert!(require_empty_changes(&directory).is_ok());
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "requires a verified OpenWrt UCI executable wrapper"]
    fn verified_uci_keeps_public_deltas_and_literal_values_separate() {
        use std::io::Write;
        use std::process::Stdio;
        let program = PathBuf::from(
            std::env::var_os("ELYSIUM_TEST_UCI_PROGRAM").expect("verified UCI test program"),
        );
        let owner = IsolatedUciConfig::new(&[("scratch", b"config sample 'settings'\n")]).unwrap();
        let package = format!("{}_public", owner.namespace);
        let original = format!(
            "package {package}\nconfig sample 'settings'\n option value 'disk'\n option retained 'network.wan.password=原始 值'\n"
        );
        fs::write(owner.path.join(&package), &original).unwrap();
        let shared = Path::new("/tmp/.uci");
        match fs::create_dir(shared) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("shared change fixture: {error}"),
        }
        assert!(fs::symlink_metadata(shared).unwrap().file_type().is_dir());
        let path = shared.join(&package);
        assert!(!path.exists());
        struct DeltaCleanup(PathBuf);
        impl Drop for DeltaCleanup {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        let cleanup = DeltaCleanup(path);
        let output = Command::new(&program)
            .arg("-c")
            .arg(&owner.path)
            .arg("-C")
            .arg(&owner.path)
            .args(["set", &format!("{package}.settings.value=external")])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let before = fs::read(&cleanup.0).unwrap();
        let candidate = IsolatedUciConfig::new(&[(&package, original.as_bytes())]).unwrap();
        let read = |option: &str| {
            let output = candidate
                .command(&program)
                .arg("get")
                .arg(
                    candidate
                        .argument(&format!("{package}.settings.{option}"))
                        .unwrap(),
                )
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout)
                .unwrap()
                .trim_end()
                .to_owned()
        };
        assert_eq!(read("value"), "disk");
        let requested = "network.wan.password=新的 原值";
        let batch = candidate
            .batch(&format!(
                "set {package}.settings.value='{requested}'\ncommit {package}\n"
            ))
            .unwrap();
        let mut child = candidate
            .command(&program)
            .arg("batch")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(batch.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(read("value"), requested);
        assert_eq!(read("retained"), "network.wan.password=原始 值");
        assert_eq!(fs::read(&cleanup.0).unwrap(), before);
        assert_eq!(
            fs::read(owner.path.join(&package)).unwrap(),
            original.as_bytes()
        );
        assert!(
            !String::from_utf8(candidate.read(&package).unwrap())
                .unwrap()
                .contains(&candidate.namespace)
        );
    }
}
