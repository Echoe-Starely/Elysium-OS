//! Additive migration for installed updaters which predate these two packages.
use super::*;

const OPTIONAL: [&str; 2] = ["etc/config/mwan3", "etc/config/ddns"];

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InheritanceReceipt {
    schema_version: u32,
    manifest_sha256: String,
    source_slot: String,
    candidate_slot: String,
    source_mounted_read_only: bool,
    source_filesystem_clean: bool,
    original_configuration_sha256: BTreeMap<String, String>,
    configuration_sha256: BTreeMap<String, String>,
    allowed_supplemental_paths: [String; 2],
}

fn completed_inheritance(
    pending: &PreparedUpdate,
    receipt: &InheritanceReceipt,
    actual: &BTreeMap<String, String>,
) -> io::Result<bool> {
    if receipt.schema_version != 1
        || receipt.manifest_sha256 != pending.manifest_sha256
        || receipt.source_slot != pending.active_slot
        || receipt.candidate_slot != pending.candidate_slot
        || !receipt.source_mounted_read_only
        || !receipt.source_filesystem_clean
        || receipt.allowed_supplemental_paths != OPTIONAL.map(String::from)
    {
        return Err(refused(
            "configuration inheritance receipt identity differs",
        ));
    }
    assert_original_configuration(
        &receipt.configuration_sha256,
        &receipt.original_configuration_sha256,
    )?;
    if pending.configuration_sha256 == receipt.configuration_sha256 {
        if actual != &receipt.configuration_sha256 {
            return Err(refused("completed configuration inheritance changed"));
        }
        return Ok(true);
    }
    if pending.configuration_sha256 != receipt.original_configuration_sha256 {
        return Err(refused(
            "configuration inheritance receipt differs from pending state",
        ));
    }
    Ok(false)
}

fn assert_clean_source_superblock(bytes: &[u8; 128]) -> io::Result<()> {
    let magic = u16::from_le_bytes(bytes[0x38..0x3a].try_into().unwrap());
    let state = u16::from_le_bytes(bytes[0x3a..0x3c].try_into().unwrap());
    let incompatible = u32::from_le_bytes(bytes[0x60..0x64].try_into().unwrap());
    if magic != 0xef53 || state != 1 || incompatible & 0x4 != 0 {
        return Err(refused(
            "old system filesystem must recover before configuration inheritance",
        ));
    }
    Ok(())
}

fn assert_original_configuration(
    actual: &BTreeMap<String, String>,
    expected: &BTreeMap<String, String>,
) -> io::Result<()> {
    let mut comparable = actual.clone();
    for name in OPTIONAL {
        if !expected.contains_key(name) {
            comparable.remove(name);
        }
    }
    if comparable != *expected {
        return Err(refused("original migrated configuration differs"));
    }
    Ok(())
}

fn assert_source_record(pending: &PreparedUpdate, source: &PreparedUpdate) -> io::Result<()> {
    if !matches!(source.phase.as_str(), "prepared" | "armed")
        || source.boot_selection_changed != (source.phase == "armed")
    {
        return Err(refused("old slot has no matching prepared update"));
    }
    let mut normalized = source.clone();
    normalized.phase = "prepared".into();
    normalized.boot_selection_changed = false;
    if serde_json::to_vec(&normalized)? != serde_json::to_vec(pending)? {
        return Err(refused(
            "old slot update receipt differs from this candidate",
        ));
    }
    Ok(())
}

fn copy_missing_packages(
    target: &Path,
    source: &Path,
    original: &BTreeMap<String, String>,
) -> io::Result<BTreeMap<String, String>> {
    let source_files = capture_configuration_at(source)?;
    assert_original_configuration(&configuration_hashes(&source_files), original)?;
    assert_original_configuration(
        &configuration_hashes(&capture_configuration_at(target)?),
        original,
    )?;
    for name in OPTIONAL {
        if original.contains_key(name) {
            continue;
        }
        let path = target.join(name);
        check_parents(&path)?;
        if let Some(bytes) = source_files.get(name) {
            replace_file(&path, bytes, 0o600)?;
        } else if fs::symlink_metadata(&path).is_ok() {
            trusted_file(&path, 256 * 1024)?;
            fs::remove_file(&path)?;
            File::open(path.parent().unwrap())?.sync_all()?;
        }
    }
    let expected = configuration_hashes(&source_files);
    let actual = configuration_hashes(&capture_configuration_at(target)?);
    if actual != expected || configuration_hashes(&capture_configuration_at(source)?) != expected {
        return Err(refused(
            "supplemental network configuration readback differs",
        ));
    }
    Ok(actual)
}

pub fn inherit_configuration() -> io::Result<serde_json::Value> {
    let result = inherit_configuration_inner();
    if let Err(error) = &result
        && unsafe { libc::geteuid() } == 0
    {
        let record = serde_json::json!({
            "schemaVersion":1,
            "code":"configuration_inheritance_failed",
            "errorKind":format!("{:?}",error.kind()),
            "osError":error.raw_os_error()
        });
        if let Ok(bytes) = serde_json::to_vec(&record) {
            let _ = replace_file(
                &Path::new(STATE).join("configuration-inheritance-failure.json"),
                &bytes,
                0o600,
            );
        }
    }
    result
}

fn inherit_configuration_inner() -> io::Result<serde_json::Value> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(refused(
            "configuration inheritance requires local root authority",
        ));
    }
    let path = Path::new(STATE).join("pending.json");
    if !path.try_exists()? {
        return Ok(serde_json::json!({"status":"NOT_PENDING"}));
    }
    let lock = Lock::acquire()?;
    let mut pending: PreparedUpdate = json_file(&path)?;
    if pending.phase == "confirmed" {
        return Ok(serde_json::json!({"status":"ALREADY_CONFIRMED"}));
    }
    let layout: Layout = json_file(Path::new("/etc/elysium/ab-layout.json"))?;
    let active = slot_from_cmdline(&fs::read_to_string("/proc/cmdline")?, &layout)?;
    let policy: InstalledPolicy = json_file(&Path::new(STATE).join("policy.json"))?;
    let image: serde_json::Value = json_file(Path::new("/etc/elysium/image.json"))?;
    if pending.schema_version != 1
        || pending.phase != "prepared"
        || pending.boot_selection_changed
        || layout.partition_names().is_err()
        || active != pending.candidate_slot
        || !valid_candidate(&pending.active_slot,&active)
        || pending.filesystem_uuid != layout.partitions[&active].partuuid
        || policy.schema_version != 1
        || !policy.development
        || policy.release_counter != pending.release_counter
        || image["development"] != true
        || image["package"]["version"] != pending.version
    {
        return Err(refused(
            "candidate identity differs during configuration inheritance",
        ));
    }
    let actual = configuration_hashes(&capture_configuration()?);
    if active == "system" {
        if actual != pending.configuration_sha256 {
            return Err(refused("single system configuration differs after the update"));
        }
        return Ok(serde_json::json!({"status":"CONFIGURATION_VERIFIED"}));
    }
    if let Some(restore) = &pending.configuration_restore {
        restore.validate()?;
        if actual != pending.configuration_sha256 {
            return Err(refused(
                "restored configuration differs from the scheduled recovery point",
            ));
        }
        return Ok(serde_json::json!({"status":"RESTORED_CONFIGURATION_VERIFIED"}));
    }
    assert_original_configuration(&actual, &pending.configuration_sha256)?;
    if OPTIONAL
        .iter()
        .all(|name| pending.configuration_sha256.contains_key(*name))
    {
        return Ok(serde_json::json!({"status":"COMPLETE_CONFIGURATION"}));
    }
    let inheritance_path = Path::new(STATE).join("configuration-inheritance.json");
    if inheritance_path.try_exists()? {
        let receipt: InheritanceReceipt = json_file(&inheritance_path)?;
        if completed_inheritance(&pending, &receipt, &actual)? {
            return Ok(serde_json::json!({"status":"ALREADY_INHERITED_CONFIGURATION"}));
        }
    }
    let mut dev = devices(&layout, &active)?;
    let mut superblock = [0; 128];
    dev.inactive.seek(SeekFrom::Start(1024))?;
    dev.inactive.read_exact(&mut superblock)?;
    assert_clean_source_superblock(&superblock)?;
    drop(dev.inactive);
    let efi = Mount::new(&dev.efi_path, "vfat", "efi")?;
    if boot::read_env(&efi, "active", "active_slot")? != pending.active_slot
        || !boot::read_env(&efi, "trial", "trial_slot")?.is_empty()
    {
        return Err(refused(
            "candidate trial identity differs during inheritance",
        ));
    }
    boot::check_kernel(
        &efi.path.join(format!("boot/vmlinuz-{active}")),
        pending.kernel_bytes,
        &pending.kernel_sha256,
    )?;
    efi.close()?;
    let source = Mount::read_only(&dev.inactive_path, "ext4", "previous-configuration")?;
    let old_layout: Layout = json_file(&source.path.join("etc/elysium/ab-layout.json"))?;
    let old_policy: InstalledPolicy =
        json_file(&source.path.join("etc/elysium/update/policy.json"))?;
    let old_record: PreparedUpdate =
        json_file(&source.path.join("etc/elysium/update/prepared.json"))?;
    if serde_json::to_vec(&old_layout)? != serde_json::to_vec(&layout)?
        || old_policy.schema_version != 1
        || !old_policy.development
        || old_policy.release_counter >= pending.release_counter
    {
        return Err(refused(
            "old slot identity differs during configuration inheritance",
        ));
    }
    assert_source_record(&pending, &old_record)?;
    lock.validate()?;
    let original = pending.configuration_sha256.clone();
    let migrated = copy_missing_packages(Path::new("/"), &source.path, &original)?;
    source.close()?;
    let receipt = InheritanceReceipt {
        schema_version: 1,
        manifest_sha256: pending.manifest_sha256.clone(),
        source_slot: pending.active_slot.clone(),
        candidate_slot: pending.candidate_slot.clone(),
        source_mounted_read_only: true,
        source_filesystem_clean: true,
        original_configuration_sha256: original,
        configuration_sha256: migrated.clone(),
        allowed_supplemental_paths: OPTIONAL.map(String::from),
    };
    lock.validate()?;
    replace_file(&inheritance_path, &serde_json::to_vec(&receipt)?, 0o600)?;
    pending.configuration_sha256 = migrated;
    replace_file(&path, &serde_json::to_vec(&pending)?, 0o600)?;
    Ok(serde_json::json!({"status":"INHERITED_CONFIGURATION","receipt":receipt}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dirty_error_or_recovery_required_filesystems_are_never_mounted_for_inheritance() {
        let mut clean = [0; 128];
        clean[0x38..0x3a].copy_from_slice(&0xef53u16.to_le_bytes());
        clean[0x3a..0x3c].copy_from_slice(&1u16.to_le_bytes());
        assert!(assert_clean_source_superblock(&clean).is_ok());
        for state in [0u16, 2, 3, 5, 0x21] {
            let mut invalid = clean;
            invalid[0x3a..0x3c].copy_from_slice(&state.to_le_bytes());
            assert!(assert_clean_source_superblock(&invalid).is_err());
        }
        let mut recover = clean;
        recover[0x60..0x64].copy_from_slice(&4u32.to_le_bytes());
        assert!(assert_clean_source_superblock(&recover).is_err());
        assert!(assert_clean_source_superblock(&[0; 128]).is_err());
    }

    #[test]
    fn durable_receipt_handles_one_absent_package_and_pending_commit_interruption() {
        let mut pending: PreparedUpdate = serde_json::from_value(serde_json::json!({
            "schemaVersion":1,"phase":"prepared","activeSlot":"A","candidateSlot":"B",
            "releaseCounter":1088,"version":"0.1.0-r1087","manifestSha256":"m",
            "kernelSha256":"k","kernelBytes":1,"rootPayloadSha256":"r",
            "filesystemUuid":"u","configurationSha256":{"etc/config/network":"n"},
            "bootSelectionChanged":false,"wanRequired":true
        }))
        .unwrap();
        let mut migrated = pending.configuration_sha256.clone();
        migrated.insert(OPTIONAL[0].into(), "original-mwan3".into());
        let mut receipt = InheritanceReceipt {
            schema_version: 1,
            manifest_sha256: "m".into(),
            source_slot: "A".into(),
            candidate_slot: "B".into(),
            source_mounted_read_only: true,
            source_filesystem_clean: true,
            original_configuration_sha256: pending.configuration_sha256.clone(),
            configuration_sha256: migrated.clone(),
            allowed_supplemental_paths: OPTIONAL.map(String::from),
        };
        assert!(!completed_inheritance(&pending, &receipt, &migrated).unwrap());
        pending.configuration_sha256 = migrated.clone();
        assert!(completed_inheritance(&pending, &receipt, &migrated).unwrap());
        migrated.insert(OPTIONAL[1].into(), "unexpected-default".into());
        assert!(completed_inheritance(&pending, &receipt, &migrated).is_err());
        receipt.manifest_sha256 = "different-update".into();
        assert!(completed_inheritance(&pending, &receipt, &pending.configuration_sha256).is_err());
    }

    #[test]
    fn only_previously_missing_optional_packages_may_be_added() {
        let original: BTreeMap<_, _> = [("etc/config/network".into(), "network-sha".into())].into();
        let mut actual = original.clone();
        for path in OPTIONAL {
            actual.insert(path.into(), "supplement-sha".into());
        }
        assert!(assert_original_configuration(&actual, &original).is_ok());
        actual.insert("etc/config/network".into(), "changed".into());
        assert!(assert_original_configuration(&actual, &original).is_err());
        actual = original.clone();
        actual.insert("etc/config/system".into(), "unexpected".into());
        assert!(assert_original_configuration(&actual, &original).is_err());
    }

    #[test]
    fn optional_packages_already_in_the_receipt_remain_strict() {
        let original: BTreeMap<_, _> = [(OPTIONAL[0].into(), "original".into())].into();
        let mut changed = original.clone();
        changed.insert(OPTIONAL[0].into(), "changed".into());
        assert!(assert_original_configuration(&changed, &original).is_err());
        assert!(assert_original_configuration(&BTreeMap::new(), &original).is_err());
    }

    #[test]
    fn old_receipt_must_identify_the_same_exact_candidate_and_original_configuration() {
        let pending: PreparedUpdate = serde_json::from_value(serde_json::json!({
            "schemaVersion":1,"phase":"prepared","activeSlot":"A","candidateSlot":"B",
            "releaseCounter":1086,"version":"0.1.0-r1085","manifestSha256":"m",
            "kernelSha256":"k","kernelBytes":1,"rootPayloadSha256":"r",
            "filesystemUuid":"u","configurationSha256":{"etc/config/network":"n"},
            "bootSelectionChanged":false,"wanRequired":true
        }))
        .unwrap();
        let mut source = pending.clone();
        assert!(assert_source_record(&pending, &source).is_ok());
        source.phase = "armed".into();
        source.boot_selection_changed = true;
        assert!(assert_source_record(&pending, &source).is_ok());
        source.manifest_sha256 = "another-candidate".into();
        assert!(assert_source_record(&pending, &source).is_err());
        source = pending.clone();
        source
            .configuration_sha256
            .insert("etc/config/network".into(), "changed".into());
        assert!(assert_source_record(&pending, &source).is_err());
        source = pending.clone();
        source.phase = "confirmed".into();
        assert!(assert_source_record(&pending, &source).is_err());
    }

    #[test]
    #[ignore = "requires an isolated root-owned /run filesystem fixture"]
    fn local_files_recover_partial_copy_preserve_absence_and_reject_core_drift() {
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = PathBuf::from(format!(
            "/run/elysium-configuration-test-{}-{nonce}",
            std::process::id()
        ));
        ensure_directory(&base).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                if self.0.canonicalize().is_ok_and(|path| path == self.0) {
                    fs::remove_dir_all(&self.0).unwrap();
                }
            }
        }
        let _cleanup = Cleanup(base.clone());
        let source = base.join("source");
        let target = base.join("target");
        for directory in [&source, &target] {
            ensure_directory(&directory.join("etc/config")).unwrap();
            ensure_directory(&directory.join("etc/elysium/auth")).unwrap();
            replace_file(
                &directory.join("etc/config/network"),
                b"original network\n",
                0o600,
            )
            .unwrap();
            replace_file(
                &directory.join("etc/elysium/auth/admin.json"),
                b"original administrator\n",
                0o600,
            )
            .unwrap();
        }
        let original = configuration_hashes(&capture_configuration_at(&source).unwrap());
        for path in OPTIONAL {
            replace_file(
                &source.join(path),
                format!("source {path}\n").as_bytes(),
                0o600,
            )
            .unwrap();
            replace_file(&target.join(path), b"candidate defaults\n", 0o600).unwrap();
        }
        let source_before = configuration_hashes(&capture_configuration_at(&source).unwrap());
        let migrated = copy_missing_packages(&target, &source, &original).unwrap();
        assert_eq!(migrated, source_before);
        // A failed attempt may already have copied one package. The original
        // receipt remains sufficient to complete both files on the next call.
        replace_file(&target.join(OPTIONAL[1]), b"partial old default\n", 0o600).unwrap();
        assert_eq!(
            copy_missing_packages(&target, &source, &original).unwrap(),
            migrated
        );
        assert_eq!(
            configuration_hashes(&capture_configuration_at(&source).unwrap()),
            source_before
        );
        fs::remove_file(source.join(OPTIONAL[1])).unwrap();
        let absent = copy_missing_packages(&target, &source, &original).unwrap();
        assert!(!target.join(OPTIONAL[1]).exists());
        assert!(!absent.contains_key(OPTIONAL[1]));
        replace_file(&source.join("etc/config/network"), b"source drift\n", 0o600).unwrap();
        assert!(copy_missing_packages(&target, &source, &original).is_err());
        assert_eq!(
            configuration_hashes(&capture_configuration_at(&target).unwrap()),
            absent
        );
    }
}
