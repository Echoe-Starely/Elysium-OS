use super::*;
use crate::package_backup::EffectAttributes;
fn attributes(flags: u32) -> EffectAttributes {
    EffectAttributes {
        mode: 0o755,
        uid: 0,
        gid: 0,
        mtime: 1,
        mtime_nsec: 0,
        extended_empty: true,
        file_flags: flags,
    }
}
fn directory(flags: u32) -> Object<'static> {
    Object::Directory {
        attributes: attributes(flags),
        empty: false,
    }
}
fn file(flags: u32) -> Object<'static> {
    Object::File {
        attributes: attributes(flags),
        bytes: 0,
        sha256: "unchanged-borrowed-body",
        links: 1,
        grouped: false,
    }
}
#[test]
fn original_equal_requires_same_kind_exact_nonzero_supported_flags() {
    for flags in [0x8, 0x40, 0x80, 0xc8] {
        let original = file(flags);
        let observed = file(flags);
        assert_eq!(
            with_lookup(
                "a/file",
                Some(&original),
                Some(&observed),
                |_| None,
                |_| None
            ),
            Relation::OriginalEqual
        );
    }
    for (old, new) in [
        (file(0), file(0)),
        (file(0x80), file(0x40)),
        (directory(0x80), file(0x80)),
        (file(0x10), file(0x10)),
        (Object::Missing, file(0x80)),
    ] {
        assert_eq!(
            with_lookup(
                "a/file",
                Some(&old),
                Some(&new),
                |_| None,
                |_| Some(directory(0x80))
            ),
            Relation::Unexplained
        );
    }
    let mut alias = file(0x80);
    if let Object::File { links, .. } = &mut alias {
        *links = 2;
    }
    assert!(logical_flags(&alias).is_none());
}
#[test]
fn new_objects_require_an_unchanged_original_directory_through_exact_created_parents() {
    let observed = file(0x80);
    let original = |p: &str| (p == "a").then(|| directory(0x80));
    let after = |p: &str| ["a", "a/b"].contains(&p).then(|| directory(0x80));
    assert_eq!(
        with_lookup("a/b/new", None, Some(&observed), original, after),
        Relation::ParentConsistent
    );
    assert_eq!(
        with_lookup("a-extra/b/new", None, Some(&observed), original, after),
        Relation::Unexplained
    );
    assert_eq!(
        with_lookup("top", None, Some(&observed), original, after),
        Relation::Unexplained
    );
    assert_eq!(
        with_lookup("a/b/new", None, Some(&observed), |_| None, after),
        Relation::Unexplained
    );
}
#[test]
fn changed_or_wrong_kind_parents_and_intermediate_flags_are_unexplained() {
    let observed = file(0x80);
    for case in 0..4 {
        let before = |p: &str| {
            if p == "a" {
                Some(if case == 0 {
                    file(0x80)
                } else {
                    directory(if case == 1 { 0x40 } else { 0x80 })
                })
            } else {
                None
            }
        };
        let after = |p: &str| match p {
            "a" => Some(directory(0x80)),
            "a/b" => Some(if case == 2 {
                file(0x80)
            } else {
                directory(if case == 3 { 0x40 } else { 0x80 })
            }),
            _ => None,
        };
        assert_eq!(
            with_lookup("a/b/new", None, Some(&observed), before, after),
            Relation::Unexplained
        );
    }
    let link = Object::Symlink {
        attributes: attributes(0),
        target: b"original target",
    };
    assert_eq!(
        with_lookup(
            "a/new",
            None,
            Some(&link),
            |_| Some(directory(0x80)),
            |_| Some(directory(0x80))
        ),
        Relation::Unexplained
    );
}
#[test]
fn dirsync_is_directory_only_and_absent_ancestor_depth_is_bounded() {
    let before = |p: &str| (p == "a").then(|| directory(0x10080));
    let after = |_: &str| Some(directory(0x10080));
    assert_eq!(
        with_lookup("a/b/new", None, Some(&file(0x80)), before, after),
        Relation::ParentConsistent
    );
    assert_eq!(
        with_lookup("a/b/new", None, Some(&directory(0x10080)), before, after),
        Relation::ParentConsistent
    );
    assert_eq!(
        with_lookup("a/b/new", None, Some(&file(0x10080)), before, after),
        Relation::Unexplained
    );
    let path = format!("{}file", "a/".repeat(70));
    let visits = std::cell::Cell::new(0);
    let none = |_: &str| {
        visits.set(visits.get() + 1);
        None
    };
    assert_eq!(
        with_lookup(&path, None, Some(&file(0x80)), none, |_| Some(directory(
            0x80
        ))),
        Relation::Unexplained
    );
    assert_eq!(visits.get(), 64);
}
