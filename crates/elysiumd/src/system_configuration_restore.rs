//! Select settings for a configuration restore on a separately verified system slot.
use super::*;

const REQUIRED_SETTINGS: &[&str] = &[
    "etc/config/network",
    "etc/config/firewall",
    "etc/config/dhcp",
    "etc/config/system",
];
const OPTIONAL_SETTINGS: &[&str] = &["etc/config/mwan3", "etc/config/ddns"];
const ROLE_PREFIX: &str = "etc/elysium/network-role-state.d/role-plan-";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfigurationRestore {
    pub recovery_point_id: String,
    pub recovery_point_sha256: String,
    pub source_configuration_sha256: BTreeMap<String, String>,
}

impl ConfigurationRestore {
    pub(super) fn validate(&self) -> io::Result<()> {
        let valid_digest = |value: &str| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        };
        if !configuration_backup::is_recovery_point_id(&self.recovery_point_id)
            || !valid_digest(&self.recovery_point_sha256)
            || !self
                .source_configuration_sha256
                .contains_key("etc/elysium/auth/admin.json")
            || self.source_configuration_sha256.len() > 17
            || !self
                .source_configuration_sha256
                .iter()
                .all(|(path, digest)| {
                    configuration_backup::supported_backup_path(path) && valid_digest(digest)
                })
        {
            return Err(refused("invalid configuration restore binding"));
        }
        Ok(())
    }
}

type ConfigurationFiles = BTreeMap<String, Vec<u8>>;

pub(super) fn prepare_settings(
    current: &ConfigurationFiles,
    point: &str,
) -> io::Result<(ConfigurationFiles, ConfigurationRestore)> {
    let (metadata, saved) = configuration_backup::read_recovery_point(point)?;
    let restored = select_settings(current.clone(), saved)?;
    validate_uci(&restored)?;
    let read_text = |path: &str| {
        restored
            .get(path)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .ok_or_else(|| refused("saved system setting is not UTF-8"))
    };
    crate::openwrt_home_network_candidate::parse_current_settings(
        read_text("etc/config/network")?,
        read_text("etc/config/dhcp")?,
    )
    .map_err(|_| refused("saved LAN configuration is incompatible"))?;
    let role_file = restored
        .iter()
        .find(|(name, _)| name.starts_with(ROLE_PREFIX))
        .ok_or_else(|| refused("missing restored network port plan"))?;
    let detected = crate::provider::RuntimeSource::Openwrt
        .detected_physical_ports()
        .map_err(|_| refused("could not detect installed network ports"))?;
    crate::network_role_store::validate_saved_plan(
        role_file.0.rsplit('/').next().unwrap_or_default(),
        role_file.1,
        &detected,
    )
    .map_err(|_| refused("saved network port plan differs from this hardware"))?;
    if configuration_hashes(current) == configuration_hashes(&restored) {
        return Err(refused(
            "the selected settings already match the current system",
        ));
    }
    let receipt = ConfigurationRestore {
        recovery_point_id: point.to_owned(),
        recovery_point_sha256: metadata.configuration_sha256,
        source_configuration_sha256: configuration_hashes(current),
    };
    receipt.validate()?;
    Ok((restored, receipt))
}

fn validate_uci(files: &ConfigurationFiles) -> io::Result<()> {
    let packages: Vec<_> = REQUIRED_SETTINGS
        .iter()
        .chain(OPTIONAL_SETTINGS)
        .filter_map(|path| {
            files
                .get(*path)
                .map(|bytes| (&path["etc/config/".len()..], bytes.as_slice()))
        })
        .collect();
    let candidate = crate::openwrt_uci::IsolatedUciConfig::new(&packages)?;
    for (name, _) in packages {
        let mut command = candidate.command(Path::new("/sbin/uci"));
        let output = command
            .args(["export", &candidate.argument(name)?])
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?;
        if !output.success() {
            return Err(refused("saved system settings failed UCI validation"));
        }
    }
    Ok(())
}

fn is_restored_setting(path: &str) -> bool {
    REQUIRED_SETTINGS.contains(&path)
        || OPTIONAL_SETTINGS.contains(&path)
        || path.starts_with(ROLE_PREFIX)
}

fn select_settings(
    mut current: ConfigurationFiles,
    saved: ConfigurationFiles,
) -> io::Result<ConfigurationFiles> {
    if REQUIRED_SETTINGS
        .iter()
        .any(|path| !saved.contains_key(*path))
    {
        return Err(refused(
            "recovery point is missing a required system setting",
        ));
    }
    if OPTIONAL_SETTINGS
        .iter()
        .any(|path| current.contains_key(*path) != saved.contains_key(*path))
    {
        return Err(refused(
            "recovery point network packages differ from the current system",
        ));
    }
    if saved
        .keys()
        .filter(|name| name.starts_with(ROLE_PREFIX))
        .count()
        != 1
    {
        return Err(refused(
            "recovery point must identify one saved network port plan",
        ));
    }
    current.retain(|path, _| !is_restored_setting(path));
    current.extend(
        saved
            .into_iter()
            .filter(|(path, _)| is_restored_setting(path)),
    );
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn configuration(settings: u8, role_revision: u64, credential: u8) -> ConfigurationFiles {
        let mut files = REQUIRED_SETTINGS
            .iter()
            .chain(OPTIONAL_SETTINGS)
            .map(|path| ((*path).to_owned(), vec![settings]))
            .collect::<ConfigurationFiles>();
        files.insert(
            format!("{ROLE_PREFIX}{role_revision:020}.json"),
            vec![settings],
        );
        files.insert("etc/elysium/auth/admin.json".to_owned(), vec![credential]);
        files.insert("etc/config/dropbear".to_owned(), vec![credential]);
        files.insert(
            "etc/elysium/update/channel.json".to_owned(),
            vec![credential],
        );
        files
    }

    #[test]
    fn restore_replaces_network_settings_and_role_generation_but_keeps_current_access() {
        let restored = select_settings(configuration(2, 12, 4), configuration(1, 2, 3)).unwrap();
        assert_eq!(restored, configuration(1, 2, 4));
    }

    #[test]
    fn incompatible_optional_package_or_ambiguous_port_plan_is_refused() {
        let current = configuration(2, 12, 4);
        let mut saved = configuration(1, 2, 3);
        saved.remove("etc/config/ddns");
        assert!(select_settings(current.clone(), saved).is_err());
        let mut saved = configuration(1, 2, 3);
        saved.insert(format!("{ROLE_PREFIX}{:020}.json", 3), vec![1]);
        assert!(select_settings(current, saved).is_err());
    }
}
