use super::*;
use serde_json::{Value, json};

fn payload() -> PayloadCatalog {
    super::super::decode(super::super::CATALOG).unwrap()
}
fn plan(remove: bool) -> Plan {
    serde_json::from_value(json!({"action":if remove {"remove"} else {"upgrade"},"package":"rpcd","beforeFingerprint":"a".repeat(64),"changes":[{"action":if remove {"remove"} else {"upgrade"},"package":"rpcd","fromVersion":"2026.06.04~28faf640-r1","toVersion":if remove {None} else {Some("2026.07.19~e37ed9d8-r1")}}]})).unwrap()
}
fn selected(remove: bool) -> super::super::Scope {
    super::super::Scope::metadata_fixture(&plan(remove), &"b".repeat(64)).unwrap()
}

#[test]
fn frozen_declarations_cover_exact_signed_defaults_without_configuration_authority() {
    let catalog = Catalog::load(&payload()).unwrap();
    assert_eq!(catalog.packages.len(), 50);
    let mut declarations = 0;
    let mut configurations = 0;
    for package in &catalog.packages {
        if let Some(declaration) = &package.declaration {
            declarations += 1;
            configurations += visit_rules(&declaration.body, |_, _| Ok(())).unwrap();
        }
    }
    assert_eq!((declarations, configurations), (2, 3));
    let scope = selected(false);
    let report = &scope.report().configuration;
    assert_eq!(
        (
            report.packages,
            report.declaration_files,
            report.configurations,
            report.default_body_bytes
        ),
        (1, 1, 1, 167)
    );
    assert_eq!(
        report.target_selection_sha256,
        scope.report().selected_sha256
    );
    assert!(
        !report.configuration_policy_approved
            && !report.source_writers_excluded
            && !report.can_execute
    );
    println!(
        "configuration_metadata_proof={}",
        json!({"status":"PASS","scope":"originalSealedInputsConfigurationMetadataOnly","frozenPackages":50,"declarationFiles":2,"configurations":3,"selectedRpcdConfigurations":1,"selectedDefaultBytes":167,"emptyRemovalConfigurations":selected(true).report().configuration.configurations,"configurationPolicyApproved":false,"sourceWritersExcluded":false,"canExecute":false})
    );
}

#[test]
fn configuration_catalog_refuses_changed_bindings_identity_coverage_and_unknown_fields() {
    let original: Value = serde_json::from_str(SOURCE).unwrap();
    for case in 0..9 {
        let mut value = original.clone();
        match case {
            0 => value["schemaVersion"] = json!(2),
            1 => value["scope"] = json!("importedPolicy"),
            2 => value["artifactCatalogSha256"] = json!("a".repeat(64)),
            3 => value["payloadCatalogSha256"] = json!("b".repeat(64)),
            4 => value["packages"][0]["version"] = json!("changed"),
            5 => {
                value["packages"].as_array_mut().unwrap().pop();
            }
            6 => value["packages"][0]["artifactSha256"] = json!("c".repeat(64)),
            7 => value["canExecute"] = json!(true),
            _ => value["packages"][0]["configurationPermission"] = json!(true),
        }
        assert!(
            Catalog::decode(&value.to_string(), &payload()).is_err(),
            "case {case}"
        );
    }
    assert!(Catalog::decode(&" ".repeat(MAX_CATALOG + 1), &payload()).is_err());
}

#[test]
fn declaration_grammar_rejects_aliases_duplicates_trailers_and_oversized_inputs() {
    let checksum = "a".repeat(64);
    let valid = format!("/etc/demo {checksum}\n");
    let mut seen = vec![];
    assert_eq!(
        visit_rules(&valid, |p, h| {
            seen.push((p.to_owned(), h.to_owned()));
            Ok(())
        })
        .unwrap(),
        1
    );
    assert_eq!(seen, vec![("etc/demo".to_owned(), checksum.clone())]);
    for invalid in [
        format!("etc/demo {checksum}\n"),
        format!("//etc/demo {checksum}\n"),
        format!("/etc/../demo {checksum}\n"),
        format!("/etc//demo {checksum}\n"),
        format!("/etc\\demo {checksum}\n"),
        format!("/etc/demo\t{checksum}\n"),
        format!("/etc/demo {checksum} \n"),
        format!("/etc/demo {}\n", "A".repeat(64)),
        format!("/etc/demo {checksum}"),
        format!("/etc/demo {checksum}\r\n"),
        format!("{valid}{valid}"),
        format!("\n{valid}"),
        "x".repeat(MAX_DECLARATION + 1),
    ] {
        assert!(visit_rules(&invalid, |_, _| Ok(())).is_err());
    }
    assert_eq!(visit_rules("", |_, _| Ok(())).unwrap(), 0);
}

#[test]
fn declaration_body_and_same_package_regular_default_must_match_authenticated_metadata() {
    let original: Value = serde_json::from_str(SOURCE).unwrap();
    let index = original["packages"]
        .as_array()
        .unwrap()
        .iter()
        .position(|p| p["name"] == "rpcd")
        .unwrap();
    for case in 0..5 {
        let mut value = original.clone();
        match case {
            0 => value["packages"][index]["declaration"]["sha256"] = json!("a".repeat(64)),
            1 => value["packages"][index]["declaration"]["bytes"] = json!(0),
            2 => {
                value["packages"][index]["declaration"]["body"] =
                    json!("/etc/config/rpcd altered\n")
            }
            3 => {
                value["packages"][index]["declaration"]["path"] =
                    json!("lib/apk/packages/other.conffiles_static")
            }
            _ => value["packages"][index]["declaration"] = Value::Null,
        }
        assert!(
            Catalog::decode(&value.to_string(), &payload()).is_err(),
            "case {case}"
        );
    }
    for symlink in [false, true] {
        let mut original = payload();
        let package = original
            .packages
            .iter_mut()
            .find(|p| p.name == "rpcd")
            .unwrap();
        let entry = package
            .files
            .iter_mut()
            .find(|e| e.path() == "etc/config/rpcd")
            .unwrap();
        if symlink {
            *entry = Entry::Symlink {
                path: "etc/config/rpcd".into(),
                mode: 0o777,
                mtime: 0,
                target_hex: "64656d6f".into(),
            };
        } else if let Entry::File { sha256, .. } = entry {
            *sha256 = "f".repeat(64);
        }
        assert!(Catalog::load(&original).is_err());
    }
}

#[test]
fn configuration_selection_binds_plan_baseline_and_original_target_without_write_permission() {
    let original = selected(false);
    let report = &original.report().configuration;
    let other = super::super::Scope::metadata_fixture(&plan(false), &"c".repeat(64)).unwrap();
    assert_eq!(
        original.report().selected_sha256,
        other.report().selected_sha256
    );
    assert_ne!(
        report.configuration_selection_sha256,
        other.report().configuration.configuration_selection_sha256
    );
    let mut changed_plan = plan(false);
    changed_plan.before_fingerprint = "c".repeat(64);
    let other = super::super::Scope::metadata_fixture(&changed_plan, &"b".repeat(64)).unwrap();
    assert_ne!(
        report.configuration_selection_sha256,
        other.report().configuration.configuration_selection_sha256
    );
    let removed = selected(true);
    assert_eq!(
        (
            removed.report().configuration.declaration_files,
            removed.report().configuration.configurations
        ),
        (0, 0)
    );
    let mut forged = report.clone();
    forged.configuration_policy_approved = true;
    assert!(
        forged
            .validate(
                &plan(false).digest(),
                &"b".repeat(64),
                &original.report().selected_sha256
            )
            .is_err()
    );
    let mut forged = report.clone();
    forged.target_selection_sha256 = "d".repeat(64);
    assert!(
        forged
            .validate(
                &plan(false).digest(),
                &"b".repeat(64),
                &original.report().selected_sha256
            )
            .is_err()
    );
}

#[test]
fn selected_configuration_rechecks_held_declaration_and_default_identity() {
    let catalog = Catalog::load(&payload()).unwrap();
    for case in 0..3 {
        let mut scope = selected(false);
        if case == 0 {
            scope.selection.files.remove("etc/config/rpcd");
        } else {
            let path = if case == 1 {
                "etc/config/rpcd"
            } else {
                "lib/apk/packages/rpcd.conffiles_static"
            };
            if let Object::File { sha256, .. } = scope.selection.files.get_mut(path).unwrap() {
                *sha256 = "e".repeat(64);
            }
        }
        assert!(
            catalog
                .select(
                    &plan(false),
                    &"b".repeat(64),
                    &scope.report.selected_sha256,
                    &scope.selection
                )
                .is_err()
        );
    }
}
