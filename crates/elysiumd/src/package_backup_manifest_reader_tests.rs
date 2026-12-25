#[path = "package_backup_manifest_fallback_tests.rs"]
mod fallback;
use super::*;
#[path = "package_backup_manifest_legacy_tests.rs"]
mod legacy;
use crate::package_backup::{Backup, Entry, Object, tests::Fixture};
use std::{
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::PermissionsExt,
};
// Keep the pre-limit decoder independent of the production field hook.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct OriginalManifest {
    schema_version: u8,
    plan_sha256: String,
    entries: Vec<legacy::Entry>,
}

const TEST_NAME: &str = "package_backup::manifest_reader::tests::manifest_chunks_authenticate_before_decode_preserve_json_and_refuse_changed_source";
const LIMIT_CHILD: &str = "ELYSIUM_TEST_MANIFEST_ENTRY_LIMIT";
const EXTRA_ADDRESS_SPACE: u64 = 8 * 1024 * 1024;
const EXCESS_ENTRIES: usize = 200_000;

fn entry_limit_child() -> bool {
    let Ok(mode) = std::env::var(LIMIT_CHILD) else {
        return false;
    };
    assert!(matches!(mode.as_str(), "reference" | "bounded"));
    let item = b"{\"path\":\"\",\"object\":{\"kind\":\"missing\"}}";
    let mut bytes = Vec::with_capacity(EXCESS_ENTRIES * (item.len() + 1) + 128);
    bytes.extend_from_slice(b"{\"schemaVersion\":1,\"planSha256\":\"a\",\"entries\":[");
    for i in 0..EXCESS_ENTRIES {
        if i != 0 {
            bytes.push(b',');
        }
        bytes.extend_from_slice(item);
    }
    bytes.extend_from_slice(b"]}");
    assert!(bytes.len() as u64 <= MAX_MANIFEST);
    let pages: u64 = fs::read_to_string("/proc/self/statm")
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    assert!(page_size > 0);
    let ceiling = pages * page_size as u64 + EXTRA_ADDRESS_SPACE;
    let no_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let address_space = libc::rlimit {
        rlim_cur: ceiling,
        rlim_max: ceiling,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) }, 0);
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_AS, &address_space) },
        0
    );
    if mode == "reference" {
        let manifest: OriginalManifest = serde_json::from_slice(&bytes).unwrap();
        panic!(
            "reference unexpectedly decoded {} entries",
            manifest.entries.len()
        );
    }
    let error = serde_json::from_slice::<Manifest>(&bytes).err().unwrap();
    assert!(
        error
            .to_string()
            .starts_with("backup manifest entry limit exceeded")
    );
    println!("manifest_entry_limit_child=PASS_CONTROLLED_REFUSAL");
    true
}

fn entry_limit_address_space() {
    use std::{os::unix::process::ExitStatusExt, process::Command};
    for mode in ["reference", "bounded"] {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([TEST_NAME, "--exact", "--nocapture", "--test-threads=1"])
            .env(LIMIT_CHILD, mode)
            .output()
            .unwrap();
        if mode == "reference" {
            assert_eq!(output.status.signal(), Some(libc::SIGABRT));
            assert!(String::from_utf8_lossy(&output.stderr).contains("memory allocation"));
        } else {
            assert!(output.status.success(), "{output:?}");
            assert!(
                String::from_utf8_lossy(&output.stdout)
                    .contains("manifest_entry_limit_child=PASS_CONTROLLED_REFUSAL")
            );
        }
    }
}

const SCALAR_LIMIT_CHILD: &str = "ELYSIUM_TEST_MANIFEST_SCALAR_LIMIT";
const SCALAR_EXTRA_ADDRESS_SPACE: u64 = 16 * 1024 * 1024;
fn scalar_limit_child() -> bool {
    let Ok(mode) = std::env::var(SCALAR_LIMIT_CHILD) else {
        return false;
    };
    assert!(matches!(mode.as_str(), "reference" | "quiet"));
    let mut bytes = Vec::with_capacity(MAX_MANIFEST as usize);
    bytes.extend_from_slice(b"{\"schemaVersion\":3,\"planSha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"entries\":[{\"path\":\"a\",\"object\":{\"kind\":\"directory\",\"attributes\":{\"mode\":\"");
    bytes.resize(bytes.len() + MAX_MANIFEST as usize - 1024, 127);
    bytes.extend_from_slice(b"\",\"uid\":0,\"gid\":0,\"mtime\":0,\"mtime_nsec\":0}}}]}");
    assert!(bytes.len() as u64 <= MAX_MANIFEST);
    // The aborting reference owns no filesystem fixture. The quiet child uses
    // the original public open path, then its ordinary Fixture drops on return.
    let fixture = (mode == "quiet").then(Fixture::new);
    let hash = fingerprint(&bytes);
    if let Some(f) = &fixture {
        save(&f.0.join("manifest.json"), &bytes);
    }
    let pages: u64 = fs::read_to_string("/proc/self/statm")
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    assert!(page_size > 0);
    let ceiling = pages * page_size as u64 + SCALAR_EXTRA_ADDRESS_SPACE;
    let no_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let address_space = libc::rlimit {
        rlim_cur: ceiling,
        rlim_max: ceiling,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) }, 0);
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_AS, &address_space) },
        0
    );
    if mode == "reference" {
        let result = serde_json::from_reader::<_, OriginalManifest>(&bytes[..]);
        panic!("reference unexpectedly returned: {}", result.is_ok());
    }
    let f = fixture.unwrap();
    assert!(matches!(
        Backup::open(&f.0, &hash, &"a".repeat(64)),
        Err("invalidBackupManifest")
    ));
    println!("manifest_scalar_limit_child=PASS_CONTROLLED_REFUSAL");
    true
}
fn scalar_error_address_space() {
    use std::{os::unix::process::ExitStatusExt, process::Command};
    struct MustNotFormat;
    impl std::fmt::Display for MustNotFormat {
        fn fmt(&self, _: &mut std::fmt::Formatter) -> std::fmt::Result {
            panic!("detailed error must not be formatted")
        }
    }
    let _: json_error::QuietError = de::Error::custom(MustNotFormat);
    for mode in ["reference", "quiet"] {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([TEST_NAME, "--exact", "--nocapture", "--test-threads=1"])
            .env(SCALAR_LIMIT_CHILD, mode)
            .output()
            .unwrap();
        if mode == "reference" {
            assert_eq!(output.status.signal(), Some(libc::SIGABRT));
            assert!(String::from_utf8_lossy(&output.stderr).contains("memory allocation"));
        } else {
            assert!(output.status.success(), "{output:?}");
            assert!(
                String::from_utf8_lossy(&output.stdout)
                    .contains("manifest_scalar_limit_child=PASS_CONTROLLED_REFUSAL")
            );
        }
    }
}

fn entry_limit_boundaries(directory: &File, path: &std::path::Path) {
    for count in [0, 1, MAX_ENTRIES, MAX_ENTRIES + 1] {
        let manifest = Manifest {
            schema_version: 1,
            plan_sha256: "a".repeat(64),
            entries: (0..count)
                .map(|i| Entry {
                    path: format!("f{i:05}"),
                    object: Object::Missing,
                })
                .collect(),
        };
        let bytes = serde_json::to_vec(&manifest).unwrap();
        save(path, &bytes);
        let hash = fingerprint(&bytes);
        assert_eq!(
            serde_json::from_slice::<OriginalManifest>(&bytes)
                .unwrap()
                .entries
                .len(),
            count
        );
        if count <= MAX_ENTRIES {
            assert!(compare(directory, &bytes));
        } else {
            assert!(matches!(
                read(directory, &hash),
                Err("invalidBackupManifest")
            ));
            assert!(matches!(
                read(directory, &"b".repeat(64)),
                Err("backupManifestMismatch")
            ));
        }
        if count == MAX_ENTRIES {
            let backup =
                Backup::open(path.parent().unwrap(), &hash, &manifest.plan_sha256).unwrap();
            assert_eq!(backup.verified_receipt().unwrap().entries, MAX_ENTRIES);
            drop(backup);
            // A further item must be rejected before decoding its malformed body.
            let mut malformed_extra = bytes[..bytes.len() - 2].to_vec();
            malformed_extra.extend_from_slice(b",{\"path\":");
            let error = serde_json::from_slice::<Manifest>(&malformed_extra)
                .err()
                .unwrap();
            assert!(
                error
                    .to_string()
                    .starts_with("backup manifest entry limit exceeded")
            );
            assert!(serde_json::from_slice::<OriginalManifest>(&malformed_extra).is_err());
        }
    }
}
fn fingerprint(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn handles() -> usize {
    fs::read_dir("/proc/self/fd").unwrap().count()
}
fn save(path: &std::path::Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
fn compare(directory: &File, bytes: &[u8]) -> bool {
    let current = read(directory, &fingerprint(bytes));
    let original: std::result::Result<OriginalManifest, _> = serde_json::from_slice(bytes);
    match (current, original) {
        (Ok(current), Ok(original)) => {
            assert_eq!(current.schema_version, original.schema_version);
            assert_eq!(current.plan_sha256, original.plan_sha256);
            assert_eq!(
                serde_json::to_value(&current.entries).unwrap(),
                serde_json::to_value(&original.entries).unwrap()
            );
            true
        }
        (Err("invalidBackupManifest"), Err(_)) => false,
        _ => panic!("authenticated reader differs from original JSON decoder"),
    }
}

fn normalized_object(bytes: &[u8]) -> Option<serde_json::Value> {
    serde_json::from_slice::<crate::package_backup::Object>(bytes)
        .ok()
        .map(|x| serde_json::to_value(x).unwrap())
}
fn object_maps_keep_original_decoder_and_ordering() {
    let attrs = serde_json::json!({"mode":493,"uid":0,"gid":0,"mtime":0,"mtime_nsec":0});
    let objects = vec![
        serde_json::json!({"kind":"missing"}),
        serde_json::json!({"kind":"directory","attributes":attrs}),
        serde_json::json!({"kind":"symlink","attributes":attrs,"target":[1,2,255]}),
        serde_json::json!({"kind":"hardlink","target":"f"}),
        serde_json::json!({"kind":"file","attributes":attrs,"bytes":0,"sha256":"a".repeat(64),"links":2}),
    ];
    fn permutations(items: &mut [(String, serde_json::Value)], at: usize, count: &mut usize) {
        if at == items.len() {
            let body = items
                .iter()
                .map(|(k, v)| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap(),
                        serde_json::to_string(v).unwrap()
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            let raw = format!("{{{body}}}");
            let old = legacy::normalized_object(raw.as_bytes());
            assert!(old.is_some());
            assert_eq!(normalized_object(raw.as_bytes()), old, "{raw}");
            *count += 1;
            return;
        }
        for i in at..items.len() {
            items.swap(i, at);
            permutations(items, at + 1, count);
            items.swap(i, at);
        }
    }
    let mut count = 0;
    for value in objects {
        let mut fields = value
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect::<Vec<_>>();
        permutations(&mut fields, 0, &mut count);
    }
    assert_eq!(count, 131);
    for raw in [
        "null",
        "[]",
        "{}",
        "{\"kind\":true}",
        "{\"kind\":0}",
        "{\"kind\":\"unknown\"}",
        "{\"kind\":\"missing\",\"extra\":0}",
        "{\"kind\":\"missing\",\"kind\":\"missing\"}",
        "{\"kind\":\"file\",\"attributes\":null}",
    ] {
        assert_eq!(
            normalized_object(raw.as_bytes()),
            legacy::normalized_object(raw.as_bytes()),
            "{raw}"
        );
    }
    println!("object_ordering_cases={count}");
}
fn object_sequence_compatibility_is_checked() {
    let attrs = serde_json::json!({"mode":493,"uid":0,"gid":0,"mtime":0,"mtime_nsec":0});
    for value in [
        serde_json::json!(["missing"]),
        serde_json::json!(["directory", attrs]),
        serde_json::json!(["symlink", attrs, [1, 2]]),
        serde_json::json!(["hardlink", "f"]),
        serde_json::json!(["file", attrs, 0, "a".repeat(64)]),
        serde_json::json!(["file", attrs, 0, "a".repeat(64), 2]),
    ] {
        let raw = serde_json::to_vec(&value).unwrap();
        assert_eq!(
            normalized_object(&raw),
            legacy::normalized_object(&raw),
            "{value}"
        );
    }
}
fn object_first_key_forms_keep_original_contents() {
    for raw in [
        r#"{"k\u0069nd":"missing"}"#,
        r#"{"before":{"x":[0,1]},"kind":"missing"}"#,
        r#"{"":"missing","kind":"missing"}"#,
        r#"{"kind":"missing","attributes":false}"#,
        r#"{"kind":"missing","kind":"missing"}"#,
        r#"{}"#,
        r#"[]"#,
    ] {
        assert_eq!(
            normalized_object(raw.as_bytes()),
            legacy::normalized_object(raw.as_bytes()),
            "{raw}"
        );
    }
}
fn object_attribute_boundaries() {
    let attributes = |count: usize, value: usize| serde_json::json!({"mode":493,"uid":0,"gid":0,"mtime":0,"mtime_nsec":0,"extended":(0..count).map(|i|serde_json::json!({"name":format!("user.a{i:03}"),"value":vec![0u8;value]})).collect::<Vec<_>>()});
    for n in [0, 1, 64] {
        let raw = serde_json::to_vec(
            &serde_json::json!({"kind":"directory","attributes":attributes(n,0)}),
        )
        .unwrap();
        assert_eq!(normalized_object(&raw), legacy::normalized_object(&raw));
    }
    let sixtyfour = attributes(64, 0);
    let attr_bytes = serde_json::to_vec(&sixtyfour).unwrap();
    // json! maps sort keys, so manually place the tag first for the streamed path.
    let raw = format!(
        "{{\"kind\":\"directory\",\"attributes\":{}}}",
        String::from_utf8(attr_bytes).unwrap()
    );
    assert!(normalized_object(raw.as_bytes()).is_some());
    for (count, value) in [(65, 0), (1, 65537), (2, 40000)] {
        let attrs = serde_json::to_string(&attributes(count, value)).unwrap();
        let raw = format!("{{\"kind\":\"directory\",\"attributes\":{attrs}}}");
        assert!(legacy::normalized_object(raw.as_bytes()).is_some());
        assert!(normalized_object(raw.as_bytes()).is_none());
    }
}

#[test]
fn manifest_chunks_authenticate_before_decode_preserve_json_and_refuse_changed_source() {
    if scalar_limit_child() || entry_limit_child() {
        return;
    }
    scalar_error_address_space();
    entry_limit_address_space();
    object_maps_keep_original_decoder_and_ordering();
    object_sequence_compatibility_is_checked();
    object_attribute_boundaries();
    object_first_key_forms_keep_original_contents();
    let fixture = Fixture::new();
    let root = File::open(&fixture.0).unwrap();
    let path = fixture.0.join("manifest.json");
    fallback::check(&root, &path);
    let original = fixture.capture("original", &["etc/config"]).unwrap();
    let receipt = original.receipt();
    let entries = original.manifest.entries.clone();
    drop(original);
    let reopened = Backup::open(
        &fixture.0.join("original"),
        &receipt.manifest_sha256,
        &receipt.plan_sha256,
    )
    .unwrap();
    assert_eq!(
        reopened.verified_receipt().unwrap().entries,
        receipt.entries
    );
    drop(reopened);
    let count = handles();
    entry_limit_boundaries(&root, &path);
    let mut canonical = 0;
    for schema_version in 1..=5 {
        let mut sample = entries.clone();
        sample.push(Entry {
            path: "escape-\\\"-路径-😀".repeat(100),
            object: Object::Missing,
        });
        for padding in [0, CHUNK - 1, CHUNK, CHUNK + 1] {
            let manifest = Manifest {
                schema_version,
                plan_sha256: "a".repeat(64),
                entries: sample.clone(),
            };
            let mut data = serde_json::to_vec(&manifest).unwrap();
            data.resize(data.len() + padding, b' ');
            save(&path, &data);
            assert!(compare(&root, &data));
            canonical += 1;
        }
    }
    for length in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 17] {
        let mut data = serde_json::to_vec(&Manifest {
            schema_version: 1,
            plan_sha256: "a".repeat(64),
            entries: vec![],
        })
        .unwrap();
        data.resize(length.max(data.len()), b' ');
        save(&path, &data);
        assert!(compare(&root, &data));
        canonical += 1;
    }
    let mut malformed = 0;
    for bytes in [
        b"".as_slice(),
        b"{",
        b"[]",
        b"null",
        b"{\"schemaVersion\":1,\"planSha256\":\"a\",\"entries\":[],\"unknown\":1}",
        b"{\"schemaVersion\":1,\"schemaVersion\":2,\"planSha256\":\"a\",\"entries\":[]}",
        b"{\"schemaVersion\":1,\"planSha256\":\"a\",\"entries\":[]}true",
        b"{\"schemaVersion\":1,\"planSha256\":\"\xff\",\"entries\":[]}",
    ] {
        save(&path, bytes);
        assert!(!compare(&root, bytes));
        malformed += 1;
    }
    // The full trusted hash still wins over a malformed JSON error.
    assert!(matches!(
        read(&root, &"b".repeat(64)),
        Err("backupManifestMismatch")
    ));
    let mut data = serde_json::to_vec(&Manifest {
        schema_version: 1,
        plan_sha256: "a".repeat(64),
        entries,
    })
    .unwrap();
    data.resize(3 * CHUNK + 17, b' ');
    let hash = fingerprint(&data);
    let mut changed_chunks = 0;
    for position in [0, CHUNK, 2 * CHUNK, data.len() - 1] {
        save(&path, &data);
        let file = File::open(&path).unwrap();
        let mut reader = Authenticated::new(file, data.len() as u64, &hash).unwrap();
        let writer = OpenOptions::new().write(true).open(&path).unwrap();
        writer
            .write_all_at(&[data[position] ^ 1], position as u64)
            .unwrap();
        // Preceding chunks remain consumable; the changed chunk gives no bytes.
        let mut output = [0; CHUNK];
        for chunk in 0..position / CHUNK {
            assert_eq!(reader.read(&mut output).unwrap(), CHUNK);
            assert_eq!(&output[..], &data[chunk * CHUNK..(chunk + 1) * CHUNK]);
        }
        assert!(reader.read(&mut [0]).is_err());
        assert_eq!(reader.failure, Some("backupManifestMismatch"));
        changed_chunks += 1;
    }
    let mut length_changes = 0;
    for delta in [-1i64, 1] {
        save(&path, &data);
        let reader =
            Authenticated::new(File::open(&path).unwrap(), data.len() as u64, &hash).unwrap();
        let writer = OpenOptions::new().write(true).open(&path).unwrap();
        writer.set_len((data.len() as i64 + delta) as u64).unwrap();
        assert!(matches!(reader.parse(), Err("backupChanged")));
        length_changes += 1;
    }
    save(&path, &data);
    for observed in [data.len() - 1, data.len() + 1] {
        assert!(matches!(
            Authenticated::new(File::open(&path).unwrap(), observed as u64, &hash),
            Err("backupChanged")
        ));
        length_changes += 1;
    }
    save(&path, &data);
    let mut reader =
        Authenticated::new(File::open(&path).unwrap(), data.len() as u64, &hash).unwrap();
    assert_eq!(reader.read(&mut []).unwrap(), 0);
    let mut actual = Vec::new();
    reader.read_to_end(&mut actual).unwrap();
    assert_eq!(actual, data);
    assert_eq!(reader.read(&mut [0]).unwrap(), 0);
    drop(reader);
    let hash_table_max = MAX_MANIFEST.div_ceil(CHUNK as u64) as usize * 32;
    assert_eq!(hash_table_max, 32768);
    assert_eq!(handles(), count);
    println!(
        "manifest_quiet_error_proof={}",
        serde_json::json!({
            "status":"PASS_AUTHENTICATED_MANIFEST_QUIET_ERRORS_ONLY",
            "quietManifestErrorAdapterImplemented":true,
            "rejectedScalarReferenceAbortSignal":libc::SIGABRT,
            "rejectedScalarControlledRefusal":true,
            "rejectedScalarExtraAddressSpaceBytes":SCALAR_EXTRA_ADDRESS_SPACE,
            "physicalMemoryMeasured":false,"fullTransactionMemoryBudget":false
        })
    );
    println!(
        "manifest_authenticated_reader_proof={}",
        serde_json::json!({
            "status":"PASS_AUTHENTICATED_MANIFEST_READER_ONLY",
            "canonicalComparisons":canonical,"malformedComparisons":malformed,
            "changedChunkRefusals":changed_chunks,"lengthChangeRefusals":length_changes,
            "readChunkBytes":CHUNK,"maximumChunkHashRequestBytes":hash_table_max,
            "wholeTrustedHashBeforeParsing":true,"chunkHashBeforeBytesExposed":true,
            "originalPublicOpenAndVerifiedReceiptPassed":true,"handlesUnchanged":true,
            "authenticatedFallbackSeedImplemented":true,"publicAuthenticatedFallbackAvoidsContent":true,"fallbackManifestBaseCases":20,"fallbackManifestOrderCases":248,
            "actualLegacyPublicReopenCounts":[1,64,16384],"fallbackBetweenPassMutationRefusals":6,"standardManifestPasses":1,"legacyManifestPasses":3,
            "firstKeyCompatibilityCases":7,"nativeKindKeyVisitorImplemented":true,
            "objectMapOrderingCases":131,"objectSequenceCompatibilityChecked":true,
            "objectAttributeBoundariesChecked":true,"nonKindFirstFallbackRetained":true,
            "allObjectFormatsAvoidContentBuffer":false,
            "maximumDecodedEntries":MAX_ENTRIES,"entryBoundaryCases":4,
            "extraEntryRefusedBeforeDecode":true,"entryLimitBeforeVecGrowth":true,
            "maximumLegalOpenAndVerifiedReceiptPassed":true,
            "excessArrayReferenceAbortSignal":libc::SIGABRT,
            "excessArrayBoundedControlledRefusal":true,"excessArrayEntries":EXCESS_ENTRIES,
            "extraVirtualAddressSpaceBytes":EXTRA_ADDRESS_SPACE,
            "sourceWritersExcluded":false,"physicalMemoryMeasured":false,
            "fullTransactionMemoryBudget":false,"canExecute":false
        })
    );
}
