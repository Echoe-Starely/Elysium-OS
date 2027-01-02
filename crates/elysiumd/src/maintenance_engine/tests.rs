use super::*;
use serde_json::json;
use std::{
    cell::Cell,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};
const MIB: u64 = 1024 * 1024;
thread_local! {static INTERRUPT:Cell<bool>=const{Cell::new(false)};}
pub(super) fn interrupt_chunk(raw: &File) -> io::Result<()> {
    if INTERRUPT.replace(false) {
        raw.sync_all()?;
        return Err(refused("fixture stopped after first destination chunk"));
    }
    Ok(())
}
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("elysium-maint-test-{}-{stamp}", std::process::id()));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn job(disk_mib: u64, old_data: u64, root: u64, data: u64) -> Value {
    let mut parts = json!({});
    let mut start = 2048;
    for (i, (name, size)) in [("efi", 64), ("A", 512), ("B", 512), ("data", old_data)]
        .into_iter()
        .enumerate()
    {
        parts[name] = json!({"startSector":start,"sectors":size*2048,"partuuid":format!("b0100000-5555-4444-8888-{:012}",i+1)});
        start += size * 2048;
    }
    let guid = "b00fffff-5555-4444-8888-000000001111";
    json!({"schemaVersion":1,"activeSlot":"A","planId":"a".repeat(64),"diskGuid":guid,"diskSectors":disk_mib*2048,
        "originalDataBytes":old_data*MIB,"systemBytes":root*2*MIB,"applicationsBytes":data*MIB,
        "layout":{"schemaVersion":1,"diskGuid":guid,"development":true,"dataGrowth":true,"layout":"elysium-ab-v1-development",
        "bootMetadata":"split-env-v1","rootImageSha256":"0".repeat(64),"partitions":parts}})
}
fn disk(dir: &Temp, j: &Value, factory: bool) -> (PathBuf, File, Geometry) {
    let path = dir.0.join("disk.img");
    let f = File::options()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    f.set_len(j["diskSectors"].as_u64().unwrap() * 512).unwrap();
    let g = Geometry::parse(j).unwrap();
    g.seed_gpt(&f, factory).unwrap();
    (path, f, g)
}

fn single_job() -> Value {
    let mut j = job(4608, 512, 600, 768);
    let partitions = j["layout"]["partitions"].as_object_mut().unwrap();
    let mut root = partitions.remove("A").unwrap();
    root["sectors"] = (1024 * 2048u64).into();
    partitions.remove("B");
    partitions.insert("system".into(), root);
    j["layout"]["layout"] = "elysium-single-v1-development".into();
    j["layout"]["bootMetadata"] = "single-root-v1".into();
    j["activeSlot"] = "system".into();
    j["systemBytes"] = (1201 * MIB).into();
    j
}

#[test]
fn sparse_receipt_checks_holes_positions_lengths_and_legacy_recovery() {
    use volumes::ImageHash;
    let tmp = Temp::new();
    let path = tmp.0.join("sparse-ext4-copy");
    let file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap();
    let size = 4 * MIB + 3;
    let region = Region {
        offset: 0,
        bytes: size,
    };
    file.set_len(size).unwrap();
    file.write_all_at(b"data", MIB + 511).unwrap();
    file.write_all_at(b"end", size - 3).unwrap();
    let sparse = ImageHash::IndexedChunksV1;
    let receipt = sparse.recovery(&file, size).unwrap();
    assert_eq!(sparse.target(&file, region).unwrap(), receipt);
    // An explicitly allocated zero block and a hole have identical logical contents.
    file.write_all_at(&[0; 4096], 0).unwrap();
    assert_eq!(sparse.recovery(&file, size).unwrap(), receipt);
    file.write_all_at(b"x", 2 * MIB).unwrap();
    assert_ne!(sparse.target(&file, region).unwrap(), receipt);
    file.write_all_at(b"\0", 2 * MIB).unwrap();
    file.write_all_at(b"\0\0\0\0", MIB + 511).unwrap();
    file.write_all_at(b"data", 2 * MIB + 511).unwrap();
    assert_ne!(sparse.recovery(&file, size).unwrap(), receipt);
    file.write_all_at(b"\0\0\0\0", 2 * MIB + 511).unwrap();
    file.write_all_at(b"data", MIB + 511).unwrap();
    assert_eq!(sparse.recovery(&file, size).unwrap(), receipt);
    file.set_len(size + 1).unwrap();
    assert!(sparse.recovery(&file, size).is_err());
    assert_ne!(sparse.recovery(&file, size + 1).unwrap(), receipt);
    let legacy: CopyReceipt =
        serde_json::from_value(json!({"volume":1,"bytes":size+1,"hash":"old"})).unwrap();
    assert_eq!(
        legacy.hash_mode.recovery(&file, size + 1).unwrap(),
        volumes::hash_extent(&file, 0, size + 1).unwrap()
    );
}

#[test]
fn sparse_install_replays_dirty_holes_and_preserves_adjacent_bytes() {
    let tmp = Temp::new();
    let open = |name: &str| {
        File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .open(tmp.0.join(name))
            .unwrap()
    };
    let image = open("recovery");
    let raw = open("target");
    let region = Region {
        offset: MIB,
        bytes: 5 * MIB + 17,
    };
    let end = region.offset + region.bytes;
    image.set_len(region.bytes).unwrap();
    let payload = b"spans two chunks";
    image.write_all_at(payload, 2 * MIB - 3).unwrap();
    image.sync_all().unwrap();
    raw.write_all_at(b"<", region.offset - 1).unwrap();
    raw.write_all_at(b">", end).unwrap();
    raw.write_all_at(payload, region.offset + 2 * MIB - 3)
        .unwrap();
    for at in [region.offset, region.offset + 4 * MIB + 1, end - 1] {
        raw.write_all_at(b"x", at).unwrap();
    }

    let mode = volumes::ImageHash::IndexedChunksV1;
    let receipt = mode.recovery(&image, region.bytes).unwrap();
    let install = || volumes::install(&image, &raw, region, &receipt, mode, "data");
    INTERRUPT.set(true);
    assert!(
        install()
            .unwrap_err()
            .to_string()
            .contains("fixture stopped")
    );
    assert_ne!(mode.target(&raw, region).unwrap(), receipt);
    install().unwrap();
    install().unwrap();
    assert_eq!(mode.target(&raw, region).unwrap(), receipt);
    assert_eq!(
        volumes::hash_extent(&raw, region.offset, region.bytes).unwrap(),
        volumes::hash_extent(&image, 0, region.bytes).unwrap()
    );
    let mut guard = [0; 1];
    for (at, value) in [(region.offset - 1, b'<'), (end, b'>')] {
        raw.read_exact_at(&mut guard, at).unwrap();
        assert_eq!(guard, [value]);
    }
    assert!(volumes::install(&image, &raw, region, "bad", mode, "data").is_err());
    let legacy = volumes::ImageHash::FullSha256;
    let full = legacy.recovery(&image, region.bytes).unwrap();
    raw.write_all_at(b"old data", region.offset).unwrap();
    volumes::install(&image, &raw, region, &full, legacy, "data").unwrap();
    assert_eq!(legacy.target(&raw, region).unwrap(), full);
    image.set_len(region.bytes - 1).unwrap();
    assert!(
        install()
            .unwrap_err()
            .to_string()
            .contains("length differs")
    );
}

#[test]
fn single_system_plan_publishes_exactly_three_partitions_and_preserves_roots() {
    let dir = Temp::new();
    let j = single_job();
    let (_, raw, g) = disk(&dir, &j, true);
    assert_eq!(g.roles, ["system", "data"]);
    assert_eq!(volumes_to_copy(&g), [0, 1]);
    assert_eq!(g.new[0].bytes, 1201 * MIB);
    assert_eq!(g.new[1].offset, 1266 * MIB);
    assert!(scratch_region(&g, Scratch::Root(0)).is_err());
    check_source_gpt(&raw, &j).unwrap();
    g.publish_table(&raw, &g.new).unwrap();
    g.check_gpt(&raw, Stage::Done).unwrap();
    let updated = g.layout_for(j["layout"].clone(), true).unwrap();
    assert_eq!(updated["partitions"].as_object().unwrap().len(), 3);
    assert_eq!(updated["partitions"]["system"]["sectors"], 1201 * 2048u64);
    let mut extra = [0u8; 128];
    raw.read_exact_at(&mut extra, 1024 + 3 * 128).unwrap();
    assert_eq!(extra, [0; 128]);
    let mut invalid = j.clone();
    invalid["activeSlot"] = "A".into();
    assert!(Geometry::parse(&invalid).is_err());
    let mut wrong_roles = j.clone();
    wrong_roles["layout"]["partitions"]["B"] = j["layout"]["partitions"]["system"].clone();
    assert!(Geometry::parse(&wrong_roles).is_err());
}

#[test]
fn read_only_checks_classify_old_labeled_backup_and_detect_corrupted_copies() {
    let dir = Temp::new();
    let j = job(4096, 512, 640, 768);
    let (_, raw, mut previous) = disk(&dir, &j, false);
    previous.names[1][0] = b'X';
    previous.seed_gpt(&raw, false).unwrap();
    let current = Geometry::parse(&j).unwrap();
    current.seed_gpt(&raw, true).unwrap();
    // Only a previous physical backup remains beyond the compact GPT pair.
    let check = || gpt_check_result(check_source_gpt(&raw, &j));
    assert_eq!(check(), json!({"status":"ready"}));
    let physical = raw.metadata().unwrap().len();
    let mut old = vec![0; 33 * 512];
    raw.read_exact_at(&mut old, physical - 33 * 512).unwrap();
    raw.write_all_at(&[0x80], 446).unwrap();
    assert_eq!(check(), json!({"status":"ready"}));
    raw.write_all_at(&[1], 446).unwrap();
    assert_eq!(
        check(),
        json!({"status":"mismatch","location":"protectiveMbr","field":"bootIndicator"})
    );
    raw.write_all_at(&[0], 446).unwrap();
    raw.write_all_at(&[0xff; 4], physical - 512 + 16).unwrap();
    assert_eq!(
        check(),
        json!({"status":"mismatch","location":"physicalTail","field":"headerCrc"})
    );
    raw.write_all_at(&old, physical - 33 * 512).unwrap();
    raw.write_all_at(&[0xff; 4], physical - 33 * 512 + 128 + 16)
        .unwrap();
    assert_eq!(
        check(),
        json!({"status":"mismatch","location":"physicalTail","field":"entriesCrc"})
    );
    raw.write_all_at(&old, physical - 33 * 512).unwrap();
    // A self-consistent header and table with a changed partition identity
    // cannot use the display-name exception.
    previous.ids[0][0] ^= 1;
    previous.seed_gpt(&raw, false).unwrap();
    current.seed_gpt(&raw, true).unwrap();
    assert_eq!(
        check(),
        json!({"status":"mismatch","location":"physicalTail","field":"unrecognizedBackup"})
    );
    raw.write_all_at(&[0xff; 4], 512 + 16).unwrap();
    assert_eq!(
        check(),
        json!({"status":"mismatch","location":"primary","field":"headerCrc"})
    );
}

#[test]
#[ignore = "requires a published factory image and its original image.json"]
fn archived_factory_gpt_on_larger_disk() {
    let manifest = PathBuf::from(std::env::var_os("ELYSIUM_FACTORY_MANIFEST").unwrap());
    let m: Value = serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    let image = File::open(
        manifest
            .parent()
            .unwrap()
            .join(m["image"]["filename"].as_str().unwrap()),
    )
    .unwrap();
    let size = image.metadata().unwrap().len();
    assert_eq!(m["image"]["bytes"], size);
    assert_eq!(
        volumes::hash_extent(&image, 0, size).unwrap(),
        m["image"]["sha256"]
    );
    let layout = &m["layout"];
    let mut j = job(0, 512, 15_872, 82_432);
    j["diskSectors"] = (128_035_676_160u64 / 512).into();
    j["layout"] = layout.clone();
    j["activeSlot"] = "B".into();
    j["diskGuid"] = layout["diskGuid"].clone();
    let tmp = Temp::new();
    let (path, sparse, _) = disk(&tmp, &j, true);
    for (offset, size) in [(0, 34 * 512), (size - 33 * 512, 33 * 512)] {
        let mut bytes = vec![0; size as usize];
        image.read_exact_at(&mut bytes, offset).unwrap();
        sparse.write_all_at(&bytes, offset).unwrap();
    }
    drop(sparse);
    let read_only = File::open(&path).unwrap();
    assert_eq!(
        gpt_check_result(check_source_gpt(&read_only, &j)),
        json!({"status":"ready"})
    );
}

#[test]
#[ignore = "requires a completed PE file-install fixture and its source image.json"]
fn archived_pe_installed_disk() {
    let manifest = std::env::var_os("ELYSIUM_FACTORY_MANIFEST").unwrap();
    let installation = PathBuf::from(std::env::var_os("ELYSIUM_PE_FIXTURE").unwrap());
    let m: Value = serde_json::from_slice(&fs::read(manifest).unwrap()).unwrap();
    let result: Value =
        serde_json::from_slice(&fs::read(installation.join("result.json")).unwrap()).unwrap();
    assert_eq!(result["sourceWasKitArchive"], true);
    assert_eq!(result["physicalDiskWritten"], false);
    let f = File::open(installation.join("installed-test-disk.img")).unwrap();
    assert!(f.metadata().unwrap().is_file());
    let bytes = f.metadata().unwrap().len();
    assert_eq!(result["testDiskBytes"], bytes);
    let layout = &m["layout"];
    let mut j = job(0, 512, 512, 512);
    j["layout"] = layout.clone();
    j["diskGuid"] = layout["diskGuid"].clone();
    j["diskSectors"] = (bytes / 512).into();
    j["originalDataBytes"] = result["dataPartitionBytes"].clone();
    j["applicationsBytes"] = result["dataPartitionBytes"].clone();
    j["activeSlot"] = "B".into();
    assert_eq!(
        gpt_check_result(check_source_gpt(&f, &j)),
        json!({"status":"ready"})
    );
    let g = Geometry::parse(&j).unwrap();
    for (r, id) in g.old.iter().zip(&g.ids) {
        Filesystem::inspect(&f, *r, id).unwrap();
    }
}

#[test]
#[ignore = "requires util-linux sfdisk, operates on a temporary sparse regular file"]
fn accepts_bootable_pmbr_written_by_sfdisk() {
    let tmp = Temp::new();
    let j = single_job();
    let (path, raw, g) = disk(&tmp, &j, false);
    let status = Command::new("/usr/sbin/sfdisk")
        .args(["--label-nested", "dos", "--activate"])
        .arg(&path)
        .arg("1")
        .status()
        .unwrap();
    assert!(status.success());
    let mut flag = [0];
    raw.read_exact_at(&mut flag, 446).unwrap();
    assert_eq!(flag, [0x80]);
    check_source_gpt(&raw, &j).unwrap();
    g.publish_table(&raw, &g.new).unwrap();
    raw.read_exact_at(&mut flag, 446).unwrap();
    assert_eq!(flag, [0x80]);
    g.check_gpt(&raw, Stage::Done).unwrap();
}
#[test]
fn recovery_accepts_only_known_factory_and_physical_gpt() {
    let tmp = Temp::new();
    let j = job(4096, 512, 640, 768);
    let (_, f, g) = disk(&tmp, &j, true);
    g.check_gpt(&f, Stage::Prepare).unwrap();
    f.write_all_at(b"foreign end", f.metadata().unwrap().len() - 512)
        .unwrap();
    assert!(g.check_gpt(&f, Stage::Prepare).is_err());
    f.write_all_at(&[0; 512], f.metadata().unwrap().len() - 512)
        .unwrap();
    g.publish_table(&f, &g.old).unwrap();
    g.check_gpt(&f, Stage::Install).unwrap();
    g.publish_table(&f, &g.new).unwrap();
    g.check_gpt(&f, Stage::Done).unwrap();
    f.write_all_at(&[0; 512], 512).unwrap();
    assert!(g.check_gpt(&f, Stage::Done).is_err());
    g.check_gpt(&f, Stage::Gpt).unwrap();
    g.publish_table(&f, &g.new).unwrap();
    g.check_gpt(&f, Stage::Done).unwrap();
}

#[test]
fn relocated_physical_gpt_finishes_only_the_exact_pending_factory_pmbr() {
    let tmp = Temp::new();
    let mut j = job(4096, 512, 640, 768);
    let (_, f, g) = disk(&tmp, &j, true);
    let mut original = [0; 512];
    f.read_exact_at(&mut original, 0).unwrap();
    g.publish_table(&f, &g.old).unwrap();
    let mut expected = [0; 512];
    f.read_exact_at(&mut expected, 0).unwrap();
    assert_ne!(original[458..462], expected[458..462]);

    // Interrupt the original relocation between the physical GPT sync and the PMBR sync.
    f.write_all_at(&original, 0).unwrap();
    check_source_gpt(&f, &j).unwrap();
    let mut observed = [0; 512];
    f.read_exact_at(&mut observed, 0).unwrap();
    assert_eq!(observed, original);
    assert!(g.check_gpt(&f, Stage::Install).is_err());
    let backup_offset = f.metadata().unwrap().len() - 512;
    let mut backup = [0; 512];
    f.read_exact_at(&mut backup, backup_offset).unwrap();
    f.write_all_at(&[0; 512], backup_offset).unwrap();
    assert!(check_source_gpt(&f, &j).is_err());
    f.write_all_at(&backup, backup_offset).unwrap();
    let factory_span = u32::from_le_bytes(original[458..462].try_into().unwrap());
    f.write_all_at(&(factory_span - 1).to_le_bytes(), 458)
        .unwrap();
    assert!(check_source_gpt(&f, &j).is_err());

    f.write_all_at(&original, 0).unwrap();
    g.check_gpt(&f, Stage::Relocate).unwrap();
    g.publish_table(&f, &g.old).unwrap();
    f.read_exact_at(&mut observed, 0).unwrap();
    assert_eq!(observed, expected);
    g.check_gpt(&f, Stage::Install).unwrap();

    // A matching pair describing already-expanded Data cannot inherit this exception.
    j["originalDataBytes"] = (640 * MIB).into();
    Geometry::parse(&j).unwrap().seed_gpt(&f, false).unwrap();
    check_source_gpt(&f, &j).unwrap();
    f.write_all_at(&original, 0).unwrap();
    assert!(check_source_gpt(&f, &j).is_err());
}

#[test]
fn keeps_original_volume_names_when_relocating_and_recovering_gpt() {
    let tmp = Temp::new();
    let j = job(4096, 512, 640, 768);
    let (_, f, mut original) = disk(&tmp, &j, true);
    original.names[0].fill(0);
    original.names[1].swap(0, 6);
    original.names[3] = (0..72).collect();
    original.seed_gpt(&f, true).unwrap();
    check_source_gpt(&f, &j).unwrap();
    let mut prepared = Geometry::parse(&j).unwrap();
    prepared.check_source(&f).unwrap();
    assert_eq!(prepared.names, original.names);
    prepared.publish_table(&f, &prepared.old).unwrap();
    prepared.check_gpt(&f, Stage::Install).unwrap();

    // During publication, a reboot may leave only the new backup intact.
    // The durable names, independent of the primary, must allow recovery.
    let mut journal = Journal {
        job: "test".into(),
        generation: 0,
        index: 0,
        stage: Stage::Gpt,
        scratch: Scratch::Tail,
        copies: vec![],
        partition_names: Some(prepared.names.clone()),
    };
    journal.save(&tmp.0).unwrap();
    prepared.publish_table(&f, &prepared.new).unwrap();
    f.write_all_at(&[0; 512], 1024).unwrap();
    let mut restored = Geometry::parse(&j).unwrap();
    restored.names = Journal::load(&tmp.0, "test")
        .unwrap()
        .partition_names
        .unwrap();
    restored.check_gpt(&f, Stage::Gpt).unwrap();
    restored.publish_table(&f, &restored.new).unwrap();
    original.check_gpt(&f, Stage::Done).unwrap();
}

#[test]
fn read_only_admission_rejects_divergent_mirror_names_or_damaged_crc() {
    let tmp = Temp::new();
    let j = job(4096, 512, 640, 768);
    let (_, f, mut g) = disk(&tmp, &j, false);
    let mirror = f.metadata().unwrap().len() - 33 * 512;
    let snapshot = || {
        let mut sectors = vec![0; (34 + 33) * 512];
        f.read_exact_at(&mut sectors[..34 * 512], 0).unwrap();
        f.read_exact_at(&mut sectors[34 * 512..], mirror).unwrap();
        sectors
    };
    let refused_without_writes = || {
        let before = snapshot();
        assert_eq!(
            check_source_gpt(&f, &j).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(snapshot(), before);
    };
    let base = snapshot();
    g.names[3][0] ^= 1;
    g.seed_gpt(&f, false).unwrap();
    // Both sides pass their own CRC, but describe different names.
    f.write_all_at(&base[34 * 512..], mirror).unwrap();
    refused_without_writes();
    g.seed_gpt(&f, false).unwrap();
    f.write_all_at(&[0xff; 4], 512 + 16).unwrap();
    refused_without_writes();
}

#[test]
fn rejects_misaligned_targets_and_protects_factory_backup_from_scratch() {
    let mut j = job(4096, 1024, 512, 512);
    let g = Geometry::parse(&j).unwrap();
    assert!(g.tail().unwrap().offset >= g.old[2].offset + g.old[2].bytes + MIB);
    j["systemBytes"] = (1025 * MIB).into();
    assert!(Geometry::parse(&j).is_err());
    j["systemBytes"] = (1024 * MIB).into();
    j["originalDataBytes"] = (512 * MIB).into();
    assert!(Geometry::parse(&j).is_err());
}
#[test]
fn journal_is_bound_to_full_job_and_survives_one_torn_record() {
    let dir = Temp::new();
    let mut s = Journal {
        job: "first".into(),
        generation: 0,
        index: 0,
        stage: Stage::Relocate,
        scratch: Scratch::Tail,
        copies: vec![],
        partition_names: None,
    };
    s.save(&dir.0).unwrap();
    s.save(&dir.0).unwrap();
    fs::write(dir.0.join("txn-0"), b"incomplete").unwrap();
    assert_eq!(Journal::load(&dir.0, "first").unwrap().generation, 1);
    assert!(Journal::load(&dir.0, "other").is_err());
}
fn fixture_filesystems(tmp: &Temp, path: &Path, j: &Value, g: &Geometry) {
    for (i, name) in g.roles.iter().enumerate() {
        let source = tmp.0.join(format!("fixture-{name}"));
        fs::create_dir(&source).unwrap();
        fs::write(source.join("payload"), format!("persistent-{name}")).unwrap();
        if i < g.root_count() {
            let etc = source.join("etc/elysium");
            fs::create_dir_all(etc.join("update")).unwrap();
            if j["operation"] == "convertToSingle" && *name == "B" {
                fs::write(etc.join("update/pending.json"),br#"{"schemaVersion":1,"phase":"confirmed","releaseCounter":1191,"candidateSlot":"B"}"#).unwrap();
            }
            fs::write(
                etc.join("ab-layout.json"),
                serde_json::to_vec(&j["layout"]).unwrap(),
            )
            .unwrap();
        }
        let r = g.old[i];
        let status = Command::new("/usr/sbin/mke2fs")
            .args(["-q", "-t", "ext4", "-F", "-b", "4096", "-E"])
            .arg(format!(
                "offset={},nodiscard,lazy_itable_init=0,lazy_journal_init=0",
                r.offset
            ))
            .arg("-U")
            .arg(
                j["layout"]["partitions"][name]["partuuid"]
                    .as_str()
                    .unwrap(),
            )
            .arg("-d")
            .arg(source)
            .arg(path)
            .arg((r.bytes / 4096).to_string())
            .status()
            .unwrap();
        assert!(status.success());
    }
}
fn offline_scenario(j: Value, factory: bool) {
    assert_eq!(
        std::env::var("ELYSIUM_MAINTENANCE_FILE_TEST").as_deref(),
        Ok("1")
    );
    let tmp = Temp::new();
    let (path, raw, g) = disk(&tmp, &j, factory);
    fixture_filesystems(&tmp, &path, &j, &g);
    let dir = tmp.0.join("elysium-maint");
    fs::create_dir(&dir).unwrap();
    INTERRUPT.set(true);
    let error = run(&path, &tmp.0, &j).unwrap_err();
    assert!(error.to_string().contains("fixture stopped"), "{error}");
    assert!(dir.join("started").is_file());
    g.check_gpt(&raw, Stage::Install).unwrap();
    let mut different = j.clone();
    different["activeSlot"] = "B".into();
    assert!(run(&path, &tmp.0, &different).is_err());
    let id = digest(&serde_json::to_vec(&j).unwrap());
    let journal = Journal::load(&dir, &id).unwrap();
    // A valid journal may have been committed immediately before its marker.
    // The next run must use the original copies instead of starting a new plan.
    fs::remove_file(dir.join("started")).unwrap();
    let scratch = scratch_region(&g, journal.scratch).unwrap();
    // The last recovery image may not be the volume whose write was interrupted.
    // Verify all outstanding receipts again before resuming any destination.
    let copy = journal.copies.last().unwrap();
    let overwrite = |replacement: Option<u8>| {
        let mount = Mounted::open(&path, scratch, false).unwrap();
        let image = File::options()
            .read(true)
            .write(true)
            .open(mount.path.join(scratch_name(&id, g.roles[copy.volume])))
            .unwrap();
        let at = copy.bytes - 1;
        let mut byte = [0u8];
        image.read_exact_at(&mut byte, at).unwrap();
        image
            .write_all_at(&[replacement.unwrap_or(byte[0] ^ 1)], at)
            .unwrap();
        image.sync_all().unwrap();
        drop(image);
        mount.finish().unwrap();
        byte[0]
    };
    let original = overwrite(None);
    assert!(
        run(&path, &tmp.0, &j)
            .unwrap_err()
            .to_string()
            .contains("recovery image readback differs")
    );
    assert_eq!(Journal::load(&dir, &id).unwrap().index, journal.index);
    overwrite(Some(original));
    run(&path, &tmp.0, &j).unwrap();
    run(&path, &tmp.0, &j).unwrap();
    g.check_gpt(&raw, Stage::Done).unwrap();
    for (i, name) in g.roles.iter().enumerate() {
        let mount = Mounted::open(&path, g.new[i], true).unwrap();
        assert_eq!(
            fs::read_to_string(mount.path.join("payload")).unwrap(),
            format!("persistent-{name}")
        );
        assert!(fs::read_dir(&mount.path).unwrap().all(|f| {
            !f.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".elysium-maint-")
        }));
        mount.finish().unwrap();
    }
}
#[test]
#[ignore = "private Linux mount namespace, ext4 tools, loop devices and a synthetic disk only"]
fn offline_single_system_rejects_lost_fat_metadata_before_first_target_write() {
    assert_eq!(
        std::env::var("ELYSIUM_MAINTENANCE_FILE_TEST").as_deref(),
        Ok("1")
    );
    let tmp = Temp::new();
    let j = single_job();
    let (path, raw, g) = disk(&tmp, &j, true);
    fixture_filesystems(&tmp, &path, &j, &g);
    let dir = tmp.0.join("elysium-maint");
    fs::create_dir(&dir).unwrap();
    let before = volumes::hash_extent(&raw, g.old[0].offset, g.old[0].bytes).unwrap();
    let barrier = || {
        for name in ["started", "txn-0", "txn-1"] {
            File::create(dir.join(name))?;
        }
        Ok(())
    };
    assert!(run_with_barrier(&path, &tmp.0, &j, &barrier).is_err());
    assert!(recovery_metadata_present(&dir).unwrap());
    fs::remove_file(dir.join("started")).unwrap();
    assert!(run(&path, &tmp.0, &j).is_err());
    assert_eq!(
        volumes::hash_extent(&raw, g.old[0].offset, g.old[0].bytes).unwrap(),
        before
    );
    let mut unchanged = Geometry::parse(&j).unwrap();
    unchanged.check_source(&raw).unwrap();
}
#[test]
#[ignore = "isolated Linux mount namespace, ext4 tools and loop; only creates a synthetic regular file"]
fn offline_file_system_growth_factory_and_torn_volume() {
    offline_scenario(job(4096, 768, 640, 512), true);
}

#[test]
#[ignore = "isolated Linux mount namespace, ext4 tools and loop; only creates a synthetic regular file"]
fn offline_single_system_and_data_resize_survives_interrupted_write() {
    offline_scenario(single_job(), true);
}

#[test]
#[ignore = "isolated Linux mount namespace, ext4 tools and loop; only creates a synthetic regular file"]
fn offline_single_system_shrinks_data_with_root_scratch() {
    let mut j = single_job();
    j["diskSectors"] = (2114 * 2048u64).into();
    j["systemBytes"] = (1024 * MIB).into();
    j["layout"]["partitions"]["data"]["sectors"] = (1024 * 2048u64).into();
    j["originalDataBytes"] = (1024 * MIB).into();
    j["applicationsBytes"] = (512 * MIB).into();
    offline_scenario(j, false);
}

#[test]
#[ignore = "isolated Linux mount namespace, ext4 tools and loop; only creates a synthetic regular file"]
fn offline_convert_active_b_to_single_preserves_data_and_non_gpt_tail() {
    assert_eq!(
        std::env::var("ELYSIUM_MAINTENANCE_FILE_TEST").as_deref(),
        Ok("1")
    );
    let mut j = job(4096, 512, 512, 512);
    j["activeSlot"] = "B".into();
    j["operation"] = "convertToSingle".into();
    let dir = Temp::new();
    let (path, raw, old) = disk(&dir, &j, true);
    fixture_filesystems(&dir, &path, &j, &old);
    let esp = dir.0.join("esp");
    let work = esp.join("elysium-maint");
    fs::create_dir_all(&work).unwrap();
    fs::create_dir(esp.join("boot")).unwrap();
    let kernel = vec![0xb7; 512 * 1024];
    fs::write(work.join("vmlinuz"), &kernel).unwrap();
    fs::write(esp.join("boot/vmlinuz-B"), &kernel).unwrap();
    let sectors = j["diskSectors"].as_u64().unwrap();
    let end = (sectors - 33) * 512;
    let mut tail = vec![0x7b; 33 * 512];
    // An intact signature with a bad header is protected even in conversion.
    tail[32 * 512..32 * 512 + 8].copy_from_slice(b"EFI PART");
    raw.write_all_at(&tail, end).unwrap();
    assert!(run(&path, &esp, &j).is_err());
    assert!(!work.join("started").exists());
    tail[32 * 512..32 * 512 + 8].copy_from_slice(b"old tail");
    raw.write_all_at(&tail, end).unwrap();
    let ordinary = gpt_check_result(Geometry::parse(&j).unwrap().check_source(&raw));
    assert_eq!(
        ordinary,
        json!({"status":"mismatch","location":"physicalTail","field":"signature"})
    );
    let mut foreign = j.clone();
    foreign["layout"]["partitions"]["B"]["partuuid"] =
        "b0000000-abcd-4321-9876-123456789abc".into();
    assert!(run(&path, &esp, &foreign).is_err());
    assert!(!work.join("started").exists());
    let id = digest(&serde_json::to_vec(&j).unwrap());
    let hashes = |r: Region| volumes::hash_extent(&raw, r.offset, r.bytes).unwrap();
    let b = hashes(old.old[1]);
    let data = hashes(old.old[2]);
    INTERRUPT.set(true);
    let err = run(&path, &esp, &j).unwrap_err();
    assert!(err.to_string().contains("fixture stopped"), "{err}");
    assert_eq!(
        fs::read(work.join(format!("previous-tail-{id}.bin"))).unwrap(),
        tail
    );
    assert_eq!(hashes(old.old[1]), b);
    assert_eq!(hashes(old.old[2]), data);
    assert!(!esp.join("elysium-single/active").exists());
    assert!(run(&path, &esp, &foreign).is_err());
    run(&path, &esp, &j).unwrap();
    run(&path, &esp, &j).unwrap();
    assert_eq!(
        fs::read(esp.join("elysium-single/active")).unwrap(),
        id.as_bytes()
    );
    assert_eq!(fs::read(esp.join("boot/vmlinuz")).unwrap(), kernel);
    assert_eq!(hashes(old.old[1]), b);
    assert_eq!(hashes(old.old[2]), data);
    let root = Region {
        offset: old.old[0].offset,
        bytes: old.old[0].bytes + old.old[1].bytes,
    };
    let mount = Mounted::open(&path, root, true).unwrap();
    assert_eq!(
        fs::read(mount.path.join("payload")).unwrap(),
        b"persistent-B"
    );
    let layout: Value =
        serde_json::from_slice(&fs::read(mount.path.join("etc/elysium/ab-layout.json")).unwrap())
            .unwrap();
    assert_eq!(layout["partitions"].as_object().unwrap().len(), 3);
    assert_eq!(
        layout["partitions"]["system"]["partuuid"],
        j["layout"]["partitions"]["B"]["partuuid"]
    );
    assert_eq!(
        layout["partitions"]["data"],
        j["layout"]["partitions"]["data"]
    );
    assert!(
        mount
            .path
            .join(format!("etc/elysium/update/legacy-pending-{id}.json"))
            .is_file()
    );
    mount.finish().unwrap();
    let mut target = j.clone();
    target["layout"] = layout;
    target["activeSlot"] = "system".into();
    Geometry::parse(&target)
        .unwrap()
        .check_source(&raw)
        .unwrap();
    let mount = Mounted::open(&path, old.old[2], true).unwrap();
    assert_eq!(
        fs::read(mount.path.join("payload")).unwrap(),
        b"persistent-data"
    );
    mount.finish().unwrap();
}

#[test]
#[ignore = "requires an isolated mount namespace and a confirmed QEMU B-slot image prefix with a verified zero tail"]
fn offline_convert_confirmed_qemu_b_fixture() {
    let manifest = std::env::var_os("ELYSIUM_FACTORY_MANIFEST").unwrap();
    let baseline = std::env::var_os("ELYSIUM_QEMU_BASELINE_RESULT").unwrap();
    let prefix = File::open(std::env::var_os("ELYSIUM_QEMU_BASELINE_PREFIX").unwrap()).unwrap();
    let m: Value = serde_json::from_slice(&fs::read(manifest).unwrap()).unwrap();
    let result: Value = serde_json::from_slice(&fs::read(baseline).unwrap()).unwrap();
    assert_eq!(result["confirmed1191"]["slot"], "B");
    assert_eq!(result["physicalDiskWrites"], false);
    assert_eq!(
        prefix.metadata().unwrap().len(),
        m["image"]["bytes"].as_u64().unwrap()
    );
    let tmp = Temp::new();
    let path = tmp.0.join("test.img");
    let mut raw = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    std::io::copy(&mut &prefix, &mut raw).unwrap();
    let bytes = result["diskBytes"].as_u64().unwrap();
    raw.set_len(bytes).unwrap();
    let mut j = job(0, 512, 512, 512);
    j["layout"] = m["layout"].clone();
    j["diskGuid"] = m["layout"]["diskGuid"].clone();
    j["diskSectors"] = (bytes / 512).into();
    j["activeSlot"] = "B".into();
    j["operation"] = "convertToSingle".into();
    let g = Geometry::parse(&j).unwrap();
    let running = Mounted::open(&path, g.old[1], true).unwrap();
    j["layout"] =
        serde_json::from_slice(&fs::read(running.path.join("etc/elysium/ab-layout.json")).unwrap())
            .unwrap();
    running.finish().unwrap();
    let esp = tmp.0.join("esp");
    fs::create_dir(&esp).unwrap();
    let device =
        crate::maintenance_boot::LoopDevice::attach(&path, 2048 * 512, 64 * MIB, false).unwrap();
    assert!(
        Command::new("/bin/mount")
            .args(["-t", "vfat", "-o", "nodev,nosuid,noexec"])
            .arg(device.path())
            .arg(&esp)
            .status()
            .unwrap()
            .success()
    );
    struct FatMount<'a>(&'a Path);
    impl Drop for FatMount<'_> {
        fn drop(&mut self) {
            let _ = Command::new("/bin/umount").arg(self.0).status();
        }
    }
    let _mounted = FatMount(&esp);
    let work = esp.join("elysium-maint");
    fs::create_dir_all(&work).unwrap();
    fs::copy(esp.join("boot/vmlinuz-B"), work.join("vmlinuz")).unwrap();
    INTERRUPT.set(true);
    let err = run(&path, &esp, &j).unwrap_err();
    assert!(err.to_string().contains("fixture stopped"), "{err}");
    run(&path, &esp, &j).unwrap();
    run(&path, &esp, &j).unwrap();
    let root = Mounted::open(
        &path,
        Region {
            offset: g.old[0].offset,
            bytes: g.old[0].bytes + g.old[1].bytes,
        },
        true,
    )
    .unwrap();
    let data = Mounted::open(&path, g.old[2], true).unwrap();
    let layout: Value =
        serde_json::from_slice(&fs::read(root.path.join("etc/elysium/ab-layout.json")).unwrap())
            .unwrap();
    j["layout"] = layout;
    j["activeSlot"] = "system".into();
    Geometry::parse(&j).unwrap().check_source(&raw).unwrap();
    let mut count = 0;
    for line in result["markers"].as_str().unwrap().lines() {
        let (hash, marker) = line.split_once("  ").unwrap();
        let marker = Path::new(marker);
        let path = if let Ok(relative) = marker.strip_prefix("/mnt/elysium-data") {
            data.path.join(relative)
        } else {
            root.path.join(marker.strip_prefix("/").unwrap())
        };
        assert_eq!(
            digest(&fs::read(path).unwrap()),
            hash,
            "baseline marker {marker:?}"
        );
        count += 1;
    }
    assert_eq!(count, 5);
    data.finish().unwrap();
    root.finish().unwrap();
}
#[test]
#[ignore = "large sparse file, private Linux mount namespace, ext4 tools and loop"]
fn offline_reference_119_gib_grow_system_and_data() {
    let mut j = job(0, 512, 15_872, 82_432);
    j["diskSectors"] = (128_035_676_160u64 / 512).into();
    offline_scenario(j, true);
}
#[test]
#[ignore = "isolated Linux mount namespace, ext4 tools and loop; only creates a synthetic regular file"]
fn offline_file_data_shrink_full_disk_with_root_scratch() {
    offline_scenario(job(2114, 1024, 512, 512), false);
}
#[test]
#[ignore = "isolated Linux mount namespace, ext4 tools and loop; only creates a synthetic regular file"]
fn offline_file_shrink_slots_move_b_and_data_left() {
    let mut j = job(4096, 512, 512, 640);
    let parts = &mut j["layout"]["partitions"];
    for name in ["A", "B"] {
        parts[name]["sectors"] = (640 * 2048).into();
    }
    parts["B"]["startSector"] = ((65 + 640) * 2048).into();
    parts["data"]["startSector"] = ((65 + 1280) * 2048).into();
    offline_scenario(j, false);
}
#[test]
#[ignore = "isolated Linux mount namespace, ext4 tools and loop; only creates a synthetic regular file"]
fn offline_file_no_global_scratch_refuses_before_overwrite() {
    assert_eq!(
        std::env::var("ELYSIUM_MAINTENANCE_FILE_TEST").as_deref(),
        Ok("1")
    );
    let tmp = Temp::new();
    let j = job(2114, 1024, 640, 768);
    let (path, f, g) = disk(&tmp, &j, false);
    fixture_filesystems(&tmp, &path, &j, &g);
    let dir = tmp.0.join("elysium-maint");
    fs::create_dir(&dir).unwrap();
    let e = run(&path, &tmp.0, &j).unwrap_err();
    assert!(e.to_string().contains("estimated scratch"), "{e}");
    assert!(!dir.join("started").exists());
    g.check_gpt(&f, Stage::Prepare).unwrap();
    for (i, name) in g.roles.iter().enumerate() {
        volumes::check_source(&path, g.old[i], name, &g).unwrap();
    }
}
