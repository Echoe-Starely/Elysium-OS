//! Exact original-source index contracts and bounded segment retention.
use super::*;
fn plan(install: bool) -> Plan {
    serde_json::from_value(serde_json::json!({
        "action":if install {"install"}else{"remove"},
        "package":if install {"new-demo"}else{"demo"},
        "beforeFingerprint":"a".repeat(64),
        "changes":[{"action":if install {"install"}else{"remove"},
            "package":if install {"new-demo"}else{"demo"},
            "fromVersion":if install {None}else{Some("1-r1")},
            "toVersion":if install {Some("1-r1")}else{None}}]
    }))
    .unwrap()
}
fn database() -> String {
    format!(
        "P:demo\nV:1-r1\nA:all\nC:X1{}\nF:etc/demo\nR:file\nF:\nR:root-file\nF:é/path\nR:文\n\nP:unrelated\nV:1-r1\nA:all\nC:X1{}\nF:other\nR:private\n",
        "01".repeat(20),
        "02".repeat(20)
    )
}
#[test]
fn compact_original_paths_equal_existing_validated_expansion_without_prefix_authority() {
    let p = plan(false);
    let db = database();
    let index = Index::capture(&p, &db).unwrap();
    let expanded = super::super::parse(&p, &db).unwrap();
    let (files, directories, bytes) = index.counts();
    assert_eq!(
        (files, directories),
        (expanded.files.len(), expanded.directories.len())
    );
    for path in &expanded.files {
        assert_eq!(index.relation(path), Some(false));
    }
    for path in &expanded.directories {
        assert_eq!(index.relation(path), Some(true));
    }
    for path in [
        "/etc/demo/file",
        "etc/demo/file/child",
        "etc/demo/file-extra",
        "other/private",
        "etc/dem",
        "é/path/文x",
    ] {
        assert_eq!(index.relation(path), None, "{path}");
    }
    assert!(bytes <= db.len());
    index
        .validate(&p.digest(), index.database_sha256())
        .unwrap();
    assert!(
        index
            .validate(&"b".repeat(64), index.database_sha256())
            .is_err()
    );
    assert!(index.validate(&p.digest(), &"b".repeat(64)).is_err());
    assert_eq!(index.sha256(), Index::capture(&p, &db).unwrap().sha256());
}
#[test]
fn implicit_directory_parents_share_original_source_segments() {
    let db = format!(
        "P:demo\nV:1-r1\nA:all\nC:X1{}\nF:a/b/c/d\nR:first\nR:second\n",
        "01".repeat(20)
    );
    let index = Index::capture(&plan(false), &db).unwrap();
    assert_eq!(index.counts(), (2, 4, "a/b/c/dfirstsecond".len()));
    for path in ["a", "a/b", "a/b/c", "a/b/c/d"] {
        assert_eq!(index.relation(path), Some(true));
    }
    assert_eq!(index.relation("a/b/c/d/first"), Some(false));
    assert_eq!(index.relation("a/b/c/d-second"), None);
}
#[test]
fn original_version_and_path_validation_precede_index_retention() {
    let p = plan(false);
    let db = database();
    assert_eq!(
        Index::capture(&p, &db.replace("P:demo\nV:1-r1", "P:demo\nV:2-r1"))
            .err()
            .unwrap()
            .to_string(),
        "installedVersionMismatch"
    );
    for bad in [
        db.replace("R:file", "R:../file"),
        db.replace("R:file", "R:file\nR:file"),
        db.replace("F:etc/demo", "F:../etc/demo"),
    ] {
        assert!(Index::capture(&p, &bad).is_err());
    }
}
#[test]
fn equal_bytes_from_another_database_cannot_rebind_original_segment_offsets() {
    let db = database();
    let same = db.clone();
    let original = validate_scope(&plan(false), &db).unwrap();
    assert!(Index::build(&same, &original).is_err());
}
#[test]
fn a_fresh_install_cannot_inherit_unselected_old_database_ownership() {
    let index = Index::capture(&plan(true), &database()).unwrap();
    assert_eq!(index.counts(), (0, 0, 0));
    assert_eq!(index.relation("etc/demo/file"), None);
}
#[test]
fn repeated_long_prefixes_retain_source_bytes_instead_of_expanded_paths() {
    const FILES: usize = 16369;
    let directory = format!("{}{}", ("a".repeat(255) + "/").repeat(14), "b".repeat(255));
    assert_eq!(directory.len(), 3839);
    let mut db = format!(
        "P:demo\nV:1-r1\nA:all\nC:X1{}\nF:{directory}\n",
        "01".repeat(20)
    );
    for i in 0..FILES {
        db.push_str(&format!("R:{i:05}{}\n", "x".repeat(250)));
    }
    let index = Index::capture(&plan(false), &db).unwrap();
    let (files, dirs, bytes) = index.counts();
    assert_eq!((files, dirs), (FILES, 15));
    assert!(bytes <= db.len() && bytes < FILES * 4095 / 10);
    for i in [0, FILES - 1] {
        assert_eq!(
            index.relation(&format!("{directory}/{i:05}{}", "x".repeat(250))),
            Some(false)
        );
    }
    assert_eq!(index.relation(&format!("{directory}/absent")), None);
}
