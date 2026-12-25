use super::*;
use serde_json::{Value, json};

fn plan(remove: bool) -> Plan {
    serde_json::from_value(json!({"action":if remove {"remove"} else {"upgrade"},
        "package":"rpcd","beforeFingerprint":"a".repeat(64),"changes":[{
        "action":if remove {"remove"} else {"upgrade"},"package":"rpcd",
        "fromVersion":"2026.06.04~28faf640-r1",
        "toVersion":if remove {None} else {Some("2026.07.19~e37ed9d8-r1")}}]}))
    .unwrap()
}
fn original() -> Value {
    serde_json::from_str(CATALOG).unwrap()
}
fn package_index(value: &Value, name: &str) -> usize {
    value["packages"]
        .as_array()
        .unwrap()
        .iter()
        .position(|p| p["name"] == name)
        .unwrap()
}

#[test]
fn rpcd_release_selects_the_frozen_module_even_when_the_plan_retains_it() {
    let [executable, module, migration] = rpcd_files(&plan(false)).unwrap();
    assert_eq!(executable.path, "sbin/rpcd");
    assert_eq!(module.path, "usr/lib/rpcd/ucode.so");
    assert_eq!(module.package, "rpcd-mod-ucode");
    assert_eq!(module.version, "2026.07.19~e37ed9d8-r1");
    assert_eq!(
        migration.path,
        "etc/uci-defaults/50-migrate-rpcd-ubus-sock.sh"
    );
    assert!(rpcd_files(&plan(true)).is_err());
}

#[test]
fn frozen_catalog_covers_every_artifact_and_verified_payload_shape() {
    let catalog = decode(CATALOG).unwrap();
    assert_eq!(catalog.packages.len(), 50);
    let (mut ordinary, mut links, mut empty, mut bytes, mut directories) = (0, 0, 0, 0, 0);
    for package in catalog.packages {
        directories += package.directories.len();
        for entry in package.files {
            match entry {
                Entry::File { bytes: length, .. } => {
                    ordinary += 1;
                    empty += usize::from(length == 0);
                    bytes += length;
                }
                Entry::Symlink { .. } => links += 1,
            }
        }
    }
    // Independently observed from all exact APK bodies, including absent empty blocks.
    assert_eq!(
        (ordinary, links, empty, bytes, directories),
        (219, 10, 2, 4258894, 293)
    );
    println!(
        "target_payload_metadata_proof={}",
        json!({"status":"PASS",
        "scope":"compiledFrozenTargetPayloadMetadataOnly","packages":50,"regularFiles":ordinary,
        "symlinks":links,"emptyFiles":empty,"bodyBytes":bytes,"namedDirectoryRecords":directories,
        "effectsClassified":false,"sourceWritersExcluded":false,"canExecute":false})
    );
}
#[test]
fn catalog_refuses_changed_header_identity_coverage_and_unknown_fields() {
    let source = original();
    for case in 0..9 {
        let mut v = source.clone();
        match case {
            0 => v["schemaVersion"] = 2.into(),
            1 => v["scope"] = "other".into(),
            2 => v["artifactCatalogSha256"] = "0".repeat(64).into(),
            3 => v["packages"][0]["artifactSha256"] = "0".repeat(64).into(),
            4 => v["packages"][0]["version"] = "other".into(),
            5 => {
                v["packages"].as_array_mut().unwrap().pop();
            }
            6 => v["packages"][0] = v["packages"][1].clone(),
            7 => v["authorization"] = true.into(),
            _ => v["packages"][0]["trusted"] = true.into(),
        }
        assert!(decode(&v.to_string()).is_err(), "case {case}");
    }
}
#[test]
fn catalog_refuses_ambiguous_paths_parents_objects_and_resource_shapes() {
    let source = original();
    let index = package_index(&source, "rpcd");
    for case in 0..20 {
        let mut v = source.clone();
        let package = &mut v["packages"][index];
        let directory_path = package["directories"][0]["path"].clone();
        let first = &mut package["files"][0];
        match case {
            0 => first["path"] = "/etc/init.d/rpcd".into(),
            1 => first["path"] = "etc/../rpcd".into(),
            2 => first["path"] = "etc//rpcd".into(),
            3 => first["path"] = "etc/./rpcd".into(),
            4 => first["path"] = "etc\\rpcd".into(),
            5 => first["path"] = "etc/\u{85}rpcd".into(),
            6 => first["path"] = "x".repeat(256).into(),
            7 => first["bytes"] = (16 * 1024 * 1024 + 1).into(),
            8 => first["mtime"] = u64::MAX.into(),
            9 => first["mode"] = 0o10000.into(),
            10 => first["sha256"] = "G".repeat(64).into(),
            11 => first["bytes"] = 0.into(),
            12 => first["kind"] = "device".into(),
            13 => first["targetHex"] = "2f".into(),
            14 => {
                let duplicate = first.clone();
                package["files"].as_array_mut().unwrap().push(duplicate);
            }
            15 => {
                package["directories"].as_array_mut().unwrap().remove(0);
            }
            16 => package["directories"][0]["mode"] = 0o777.into(),
            17 => first["path"] = directory_path,
            18 => {
                package["files"].as_array_mut().unwrap().swap(0, 1);
            }
            _ => first["path"] = "missing-parent/body".into(),
        }
        assert!(decode(&v.to_string()).is_err(), "case {case}");
    }
    let mut v = source;
    let package = &mut v["packages"][index];
    let first = &package["files"][0];
    let link = json!({"path":first["path"],"mode":511,"mtime":first["mtime"],
        "kind":"symlink","targetHex":"2e2e2f626f6479"});
    for target in ["", "00", "2f00", "2", "GG", "AB", &"61".repeat(4097)] {
        v["packages"][index]["files"][0] = link.clone();
        v["packages"][index]["files"][0]["targetHex"] = target.into();
        assert!(decode(&v.to_string()).is_err(), "target {target:.20}");
    }
}
#[test]
fn protected_destinations_include_mounts_interpreters_hooks_and_ancestors() {
    let check = crate::package_candidate_native::validate_payload_path;
    let fixed = [
        "bin/busybox",
        "bin/sh",
        "lib/libc.so",
        "lib/libgcc_s.so.1",
        "lib/ld-musl-x86_64.so.1",
        "lib/functions",
        "lib/functions/extra.sh",
        "lib/functions.sh",
        "etc/rc.common",
        "lib/config/uci.sh",
        "usr/share/libubox/jshn.sh",
        "etc/apk/commit_hooks.d",
        "lib/apk/commit_hooks.d/new",
        "lib/apk/db",
        "lib/apk/db/installed",
        "lib/apk/exec",
        "usr/lib/opkg",
        "proc",
        "sys/memory",
        "dev/null",
        "packages/app.apk",
        "plan.json",
        "candidate-apk-tools/apk",
        "candidate-apk-runner",
    ];
    for path in fixed {
        assert!(check(path, false).is_err(), "file {path}");
        assert!(check(path, true).is_err(), "directory {path}");
    }
    for path in [
        "bin",
        "lib",
        "lib/apk",
        "etc",
        "etc/apk",
        "usr",
        "usr/lib",
        "usr/share",
        "usr/share/libubox",
    ] {
        assert!(check(path, false).is_err(), "ancestor {path}");
        check(path, true).unwrap();
    }
    for path in [
        "etc/init.d/rpcd",
        "etc/config/mwan3",
        "usr/sbin/rpcd",
        "lib/apk/packages/empty.list",
        "lib/functions.sh.extra",
        "packages-other/app",
        "proc-tools/info",
        "etc/apk/commit_hooks.d.extra/a",
    ] {
        check(path, false).unwrap();
    }
}
#[test]
fn selected_metadata_binds_exact_versions_and_reports_no_execution_authority() {
    let p = plan(false);
    let baseline = "b".repeat(64);
    let scope = Scope::select(&p, &baseline, decode(CATALOG).unwrap()).unwrap();
    let report = scope.report();
    assert_eq!(
        (
            report.packages,
            report.directories,
            report.regular_files,
            report.symlinks,
            report.body_bytes
        ),
        (1, 12, 8, 0, 59129)
    );
    assert!(scope.selection.files.contains_key("etc/init.d/rpcd"));
    assert!(!scope.selection.files.contains_key("etc/config/mwan3"));
    assert!(!report.can_execute && !report.effects_classified && !report.source_writers_excluded);
    let mut public = report.clone();
    public.can_execute = true;
    public.selected_sha256 = "0".repeat(64);
    scope.validate(&p.digest(), &baseline).unwrap();
    assert_ne!(public.selected_sha256, scope.report().selected_sha256);
    assert!(scope.validate(&"c".repeat(64), &baseline).is_err());
    assert!(scope.validate(&p.digest(), &"c".repeat(64)).is_err());
    let mut changed = p.clone();
    changed.changes[0].to_version = Some("not-frozen".into());
    assert!(Scope::select(&changed, &baseline, decode(CATALOG).unwrap()).is_err());
}
#[test]
fn selected_payload_rejects_protected_paths_and_cross_package_collisions() {
    let mut p = plan(false);
    let baseline = "b".repeat(64);
    let source = original();
    let index = package_index(&source, "rpcd");
    for path in [
        "etc/rc.common",
        "lib/apk/db/installed",
        "candidate-apk-tools/apk",
    ] {
        let mut catalog = decode(CATALOG).unwrap();
        // Only the private selection routine is exercised here; production first
        // decodes the complete compiled catalog and verifies original Inputs.
        if let Entry::File { path: target, .. } = &mut catalog.packages[index].files[0] {
            *target = path.into();
        }
        assert!(Scope::select(&p, &baseline, catalog).is_err());
    }
    p.changes.push(crate::package_transaction::PlannedChange {
        action: crate::package_transaction::ChangeAction::Install,
        package: "libmnl0".into(),
        from_version: None,
        to_version: Some("1.0.5-r1".into()),
    });
    Scope::select(&p, &baseline, decode(CATALOG).unwrap()).unwrap();
    let mut catalog = decode(CATALOG).unwrap();
    let other = package_index(&source, "libmnl0");
    if let Entry::File { path, .. } = &mut catalog.packages[other].files[0] {
        *path = "etc/init.d/rpcd".into();
    }
    assert!(Scope::select(&p, &baseline, catalog).is_err());
    let mut catalog = decode(CATALOG).unwrap();
    catalog.packages[other].directories.push(Directory {
        path: "etc/init.d/rpcd".into(),
        mode: 0o755,
    });
    assert!(Scope::select(&p, &baseline, catalog).is_err());
}
#[test]
fn original_sealed_inputs_are_required_and_removal_has_no_target_payload() {
    struct Fixture(std::path::PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    let base = std::env::var_os("ELYSIUM_POLICY_TEST_ROOT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let fixture = Fixture(base.join(format!("payload-scope-{}", std::process::id())));
    std::fs::create_dir(&fixture.0).unwrap();
    let baseline = "b".repeat(64);
    for remove in [true, false] {
        let p = plan(remove);
        std::fs::write(fixture.0.join("plan.json"), serde_json::to_vec(&p).unwrap()).unwrap();
        let inputs = Inputs::capture(&fixture.0, &p, vec![]).unwrap();
        let result = Scope::capture(&p, &baseline, &inputs);
        if remove {
            let mut scope = result.unwrap();
            assert_eq!(
                (
                    scope.report.packages,
                    scope.report.directories,
                    scope.report.regular_files,
                    scope.report.symlinks
                ),
                (0, 0, 0, 0)
            );
            assert!(scope.selection.files.is_empty());
            scope.owner = scope.owner.wrapping_add(1);
            assert!(scope.validate(&p.digest(), &baseline).is_err());
        } else {
            let error = result.err().unwrap();
            assert_eq!(
                error.to_string(),
                "frozen script artifact missing from sealed inputs"
            );
        }
    }
}
#[test]
fn selection_digest_covers_file_attributes_bodies_and_links() {
    let p = plan(false);
    let baseline = "b".repeat(64);
    let selected = Scope::select(&p, &baseline, decode(CATALOG).unwrap()).unwrap();
    let expected = selected.report.selected_sha256;
    for case in 0..5 {
        let mut catalog = decode(CATALOG).unwrap();
        let index = catalog
            .packages
            .iter()
            .position(|p| p.name == "rpcd")
            .unwrap();
        // Mutate a non-configuration target here; configuration defaults have
        // their own strict signed-declaration binding tests.
        let entry = catalog.packages[index]
            .files
            .iter_mut()
            .find(|entry| entry.path() == "etc/init.d/rpcd")
            .unwrap();
        if let Entry::File {
            bytes,
            sha256,
            mode,
            mtime,
            path,
        } = entry
        {
            match case {
                0 => *bytes += 1,
                1 => *sha256 = "a".repeat(64),
                2 => *mode ^= 0o100,
                3 => *mtime += 1,
                _ => {
                    *entry = Entry::Symlink {
                        path: path.clone(),
                        mode: 0o777,
                        mtime: *mtime,
                        target_hex: "626f6479".into(),
                    }
                }
            }
        }
        let scope = Scope::select(&p, &baseline, catalog).unwrap();
        assert_ne!(scope.report.selected_sha256, expected, "case {case}");
    }
}
