use super::*;
use std::os::fd::{AsRawFd, FromRawFd};
fn memfile(bytes: &[u8]) -> File {
    let fd =
        unsafe { libc::memfd_create(c"elysium-product-fallback-test".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(fd >= 0);
    let file = unsafe { File::from_raw_fd(fd) };
    file.write_all_at(bytes, 0).unwrap();
    file
}
mod candidate {
    use super::*;
    pub fn full_manifest(bytes: &[u8]) -> serde_json::Value {
        let mut reader =
            Authenticated::new(memfile(bytes), bytes.len() as u64, &fingerprint(bytes)).unwrap();
        match reader.parse_seeded() {
            Ok(value) => {
                serde_json::json!({"accepted":true,"passes":reader.passes,"value":serde_json::to_value(value).unwrap()})
            }
            Err(error) => {
                serde_json::json!({"accepted":false,"error":error,"passes":reader.passes})
            }
        }
    }
}
mod baseline {
    use super::*;
    pub fn normalized_manifest(bytes: &[u8]) -> Option<serde_json::Value> {
        serde_json::from_slice::<OriginalManifest>(bytes).ok().map(|v|serde_json::json!({"schemaVersion":v.schema_version,"planSha256":v.plan_sha256,"entries":v.entries}))
    }
}
fn full_manifest_cases() {
    let native = r#"{"kind":"missing"}"#;
    let legacy = r#"{"extra":false,"kind":"missing"}"#;
    let mut rows = Vec::new();
    for (label, count, at) in [
        ("empty", 0, None),
        ("native", 64, None),
        ("legacy-first", 64, Some(0)),
        ("legacy-last", 64, Some(63)),
        ("maximum-native", 16384, None),
        ("maximum-legacy-last", 16384, Some(16383)),
    ] {
        let entries = (0..count)
            .map(|n| {
                format!(
                    "{{\"path\":\"p{n:05}\",\"object\":{}}}",
                    if Some(n) == at { legacy } else { native }
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        for sequence in [false, true] {
            let raw = if sequence {
                format!(
                    "[1,{},[{entries}]]",
                    serde_json::to_string(&"a".repeat(64)).unwrap()
                )
            } else {
                format!(
                    "{{\"schemaVersion\":1,\"planSha256\":{},\"entries\":[{entries}]}}",
                    serde_json::to_string(&"a".repeat(64)).unwrap()
                )
            };
            let value = candidate::full_manifest(raw.as_bytes());
            assert_eq!(value["accepted"], true, "{label}");
            assert_eq!(
                value["value"],
                baseline::normalized_manifest(raw.as_bytes()).unwrap()
            );
            assert_eq!(value["passes"], if at.is_some() { 3 } else { 1 });
            if at.is_some() {
                assert_eq!(value["passes"], 3);
            }
            rows.push(serde_json::json!({"case":label,"rootSequence":sequence,"entries":count,"passes":value["passes"],"contentsCompared":true,"accepted":true}));
        }
    }
    let attrs = serde_json::json!({"mode":493,"uid":0,"gid":0,"mtime":0,"mtime_nsec":0});
    let entries = [
        serde_json::json!(["f", ["file", attrs, 0, "a".repeat(64), 2]]),
        serde_json::json!(["d", ["directory", attrs]]),
        serde_json::json!(["h", ["hardlink", "f"]]),
        serde_json::json!(["s", ["symlink", attrs, [1, 2]]]),
        serde_json::json!(["m", ["missing"]]),
    ];
    let raw = serde_json::to_vec(
        &serde_json::json!({"schemaVersion":5,"planSha256":"a".repeat(64),"entries":entries}),
    )
    .unwrap();
    let value = candidate::full_manifest(&raw);
    assert_eq!(value["accepted"], true);
    assert_eq!(value["value"], baseline::normalized_manifest(&raw).unwrap());
    rows.push(serde_json::json!({"case":"entry-and-object-sequences","passes":value["passes"],"contentsCompared":true,"accepted":true}));
    for raw in [
        r#"{}"#,
        r#"{"schemaVersion":1,"schemaVersion":1,"planSha256":"a","entries":[]}"#,
        r#"{"schemaVersion":1,"planSha256":"a","entries":[],"extra":1}"#,
        r#"{"schemaVersion":1,"planSha256":"a","entries":[{"path":"x","path":"x","object":{"kind":"missing"}}]}"#,
        r#"{"schemaVersion":1,"planSha256":"a","entries":[{"path":"x","object":{"extra":true,"kind":"missing"},"extra":1}]}"#,
        r#"{"schemaVersion":1,"planSha256":null,"entries":[{"path":"x","object":{"extra":true,"kind":"missing"}}]}"#,
        r#"[1,"a",[],false]"#,
    ] {
        let value = candidate::full_manifest(raw.as_bytes());
        assert_eq!(value["accepted"], false);
        assert!(baseline::normalized_manifest(raw.as_bytes()).is_none());
        rows.push(serde_json::json!({"case":"invalid-structure","accepted":false,"baselineAlsoRefused":true}));
    }
    assert_eq!(rows.len(), 20);
    println!(
        "authenticated_fallback_structure_proof={}",
        serde_json::json!({"cases":rows,"actualHeldAuthenticatedReader":true,"indexOnlyKindsNotPaths":true,"partialGraphReleaseMeasuredBySeparate149Component":true,"publicBackupPathExercised":false,"privateFileAdmissionExercised":false,"fullTransactionMemoryBudget":false})
    );
}

fn full_manifest_order_and_invalid_cases() {
    let mut count = 0usize;
    let orders = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    for schema in 1..=5 {
        for order in orders {
            for entry_reverse in [false, true] {
                for legacy in [false, true] {
                    let object = if legacy {
                        r#"{"extra":false,"kind":"missing"}"#
                    } else {
                        r#"{"kind":"missing"}"#
                    };
                    let entry = if entry_reverse {
                        format!("{{\"object\":{object},\"path\":\"f\"}}")
                    } else {
                        format!("{{\"path\":\"f\",\"object\":{object}}}")
                    };
                    let fields = [
                        format!("\"schemaVersion\":{schema}"),
                        format!(
                            "\"planSha256\":{}",
                            serde_json::to_string(&"a".repeat(64)).unwrap()
                        ),
                        format!("\"entries\":[{entry}]"),
                    ];
                    let raw = format!(
                        "{{{}}}",
                        order
                            .iter()
                            .map(|n| fields[*n].as_str())
                            .collect::<Vec<_>>()
                            .join(",")
                    );
                    let result = candidate::full_manifest(raw.as_bytes());
                    assert_eq!(result["accepted"], true);
                    assert_eq!(
                        result["value"],
                        baseline::normalized_manifest(raw.as_bytes()).unwrap()
                    );
                    count += 1;
                }
            }
        }
    }
    let valid = r#"{"schemaVersion":1,"planSha256":"a","entries":[{"path":"f","object":{"extra":false,"kind":"missing"}}]}"#;
    for key in ["schemaVersion", "planSha256", "entries", "extra", ""] {
        for value in ["null", "false", "0", "-1", "256", "[]", "{}", "\"a\""] {
            for first in [true, false] {
                let extra = format!("{}:{value}", serde_json::to_string(key).unwrap());
                let body = &valid[1..valid.len() - 1];
                let raw = if first {
                    format!("{{{extra},{body}}}")
                } else {
                    format!("{{{body},{extra}}}")
                };
                let result = candidate::full_manifest(raw.as_bytes());
                let old = baseline::normalized_manifest(raw.as_bytes());
                assert_eq!(result["accepted"], old.is_some(), "{raw}");
                if let Some(old) = old {
                    assert_eq!(result["value"], old);
                }
                count += 1;
            }
        }
    }
    for key in ["path", "object", "extra", ""] {
        for value in ["null", "false", "0", "[]", "{}", "\"f\""] {
            for first in [true, false] {
                let extra = format!("{}:{value}", serde_json::to_string(key).unwrap());
                let entry = r#""path":"f","object":{"extra":false,"kind":"missing"}"#;
                let entry = if first {
                    format!("{{{extra},{entry}}}")
                } else {
                    format!("{{{entry},{extra}}}")
                };
                let raw =
                    format!("{{\"schemaVersion\":1,\"planSha256\":\"a\",\"entries\":[{entry}]}}");
                let result = candidate::full_manifest(raw.as_bytes());
                let old = baseline::normalized_manifest(raw.as_bytes());
                assert_eq!(result["accepted"], old.is_some(), "{raw}");
                if let Some(old) = old {
                    assert_eq!(result["value"], old);
                }
                count += 1;
            }
        }
    }
    assert_eq!(count, 248);
    println!("full_manifest_order_and_invalid_cases={count}");
}

fn actual_backup_reopen_and_limits(directory: &File, path: &std::path::Path) {
    let before = handles();
    for count in [1usize, 64, MAX_ENTRIES] {
        let entries = (0..count)
            .map(|n| {
                format!(
                    "{{\"object\":{{\"extra\":false,\"kind\":\"missing\"}},\"path\":\"f{n:05}\"}}"
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let raw = format!(
            "{{\"entries\":[{entries}],\"planSha256\":\"{}\",\"schemaVersion\":1}}",
            "a".repeat(64)
        );
        save(path, raw.as_bytes());
        let hash = fingerprint(raw.as_bytes());
        let backup = Backup::open(path.parent().unwrap(), &hash, &"a".repeat(64)).unwrap();
        assert_eq!(backup.verified_receipt().unwrap().entries, count);
        drop(backup);
        assert!(compare(directory, raw.as_bytes()));
    }
    let entries = (0..MAX_ENTRIES + 1)
        .map(|n| {
            format!("{{\"path\":\"f{n:05}\",\"object\":{{\"extra\":false,\"kind\":\"missing\"}}}}")
        })
        .collect::<Vec<_>>()
        .join(",");
    let raw = format!(
        "{{\"schemaVersion\":1,\"planSha256\":\"{}\",\"entries\":[{entries}]}}",
        "a".repeat(64)
    );
    save(path, raw.as_bytes());
    assert!(matches!(
        read(directory, &fingerprint(raw.as_bytes())),
        Err("invalidBackupManifest")
    ));
    assert_eq!(handles(), before);
}
fn real_pass_mutations() {
    use seed::{IndexBuild, ManifestSeed, ProbeBuild};
    let raw=format!("{{\"schemaVersion\":1,\"planSha256\":\"{}\",\"entries\":[{{\"path\":\"f\",\"object\":{{\"extra\":false,\"kind\":\"missing\"}}}}]}}","a".repeat(64)).into_bytes();
    for pass in [2usize, 3] {
        for fault in [0usize, 1, 2] {
            let file = memfile(&raw);
            let writer = file.try_clone().unwrap();
            let mut reader =
                Authenticated::new(file, raw.len() as u64, &fingerprint(&raw)).unwrap();
            let fd = reader.file.as_raw_fd();
            let chunks = reader.hashes.clone();
            let retry = Cell::new(false);
            assert!(
                reader
                    .pass(ManifestSeed::<_, String>(ProbeBuild(&retry), PhantomData))
                    .is_err()
            );
            assert!(retry.get());
            if pass == 3 {
                reader.rewind().unwrap();
                let _ = reader
                    .pass(ManifestSeed::<_, de::IgnoredAny>(IndexBuild, PhantomData))
                    .unwrap();
            }
            match fault {
                0 => writer.write_all_at(b"x", 0).unwrap(),
                1 => writer.set_len(raw.len() as u64 - 1).unwrap(),
                _ => writer.set_len(raw.len() as u64 + 1).unwrap(),
            }
            reader.rewind().unwrap();
            let result = reader.pass(ManifestSeed::<_, de::IgnoredAny>(IndexBuild, PhantomData));
            let error = if fault == 0 {
                "backupManifestMismatch"
            } else {
                "backupChanged"
            };
            assert!(matches!(result,Err(actual) if actual==error));
            assert_eq!(reader.file.as_raw_fd(), fd);
            assert_eq!(reader.hashes, chunks);
            writer.set_len(raw.len() as u64).unwrap();
            writer.write_all_at(&raw, 0).unwrap();
            assert_eq!(reader.rewind().unwrap_err(), error);
        }
    }
    // Untrusted error text cannot create the private retry capability.
    let raw=br#"{"schemaVersion":1,"planSha256":"backup kind index required","entries":[{"path":"f","object":{"kind":"unknown"}}]}"#;
    let mut reader = Authenticated::new(memfile(raw), raw.len() as u64, &fingerprint(raw)).unwrap();
    assert!(matches!(
        reader.parse_seeded(),
        Err("invalidBackupManifest")
    ));
    assert_eq!(reader.passes, 1);
}
pub(super) fn check(directory: &File, path: &std::path::Path) {
    // A legacy entry must not change native Missing's streaming ignore rules.
    for depth in [64usize, 256] {
        let nested = format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
        let raw = format!(
            "{{\"schemaVersion\":1,\"planSha256\":\"a\",\"entries\":[{{\"path\":\"a\",\"object\":{{\"kind\":\"missing\",\"extra\":{nested}}}}},{{\"path\":\"b\",\"object\":{{\"extra\":false,\"kind\":\"missing\"}}}}]}}"
        );
        // The independent pre144 model buffers even native objects, so compare
        // this case to the accepted145 native Object path per object instead.
        let object = format!("{{\"kind\":\"missing\",\"extra\":{nested}}}");
        assert!(serde_json::from_str::<Object>(&object).is_ok());
        assert_eq!(candidate::full_manifest(raw.as_bytes())["accepted"], true);
    }
    full_manifest_cases();
    full_manifest_order_and_invalid_cases();
    actual_backup_reopen_and_limits(directory, path);
    real_pass_mutations();
}
