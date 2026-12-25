//! Logical flag relations to original held observations, never effect approval.
use crate::package_backup::{EffectObject as Object, TreeSnapshot};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Relation {
    #[default]
    Unexplained,
    OriginalEqual,
    ParentConsistent,
}
impl Relation {
    pub(super) fn tag(self) -> u8 {
        match self {
            Self::Unexplained => 0,
            Self::OriginalEqual => 1,
            Self::ParentConsistent => 2,
        }
    }
}
fn logical_flags(object: &Object<'_>) -> Option<(bool, u32)> {
    match object {
        Object::Directory { attributes, .. } => Some((true, attributes.file_flags)),
        Object::File {
            attributes,
            links: 1,
            grouped: false,
            ..
        } => Some((false, attributes.file_flags)),
        _ => None,
    }
    .filter(|(directory, flags)| crate::package_backup_flags::validate(*flags, *directory).is_ok())
}
pub(super) fn observe(
    before: &TreeSnapshot,
    after: &TreeSnapshot,
    path: &str,
    original: Option<&Object<'_>>,
    observed: Option<&Object<'_>>,
) -> Relation {
    with_lookup(
        path,
        original,
        observed,
        |path| before.object(path),
        |path| after.object(path),
    )
}
fn with_lookup<'a>(
    path: &str,
    original: Option<&Object<'_>>,
    observed: Option<&Object<'_>>,
    before: impl Fn(&str) -> Option<Object<'a>>,
    after: impl Fn(&str) -> Option<Object<'a>>,
) -> Relation {
    let Some((directory, flags)) = observed.and_then(logical_flags) else {
        return Relation::Unexplained;
    };
    if flags == 0 {
        return Relation::Unexplained;
    }
    if let Some(original) = original {
        return if logical_flags(original) == Some((directory, flags)) {
            Relation::OriginalEqual
        } else {
            Relation::Unexplained
        };
    }
    // Neither symlinks nor a replaced original parent can supply a directory
    // inheritance relation. The enclosing root is outside the snapshot.
    let mut parent = path.rsplit_once('/').map(|(parent, _)| parent);
    let mut directory_flags = None;
    for _ in 0..64 {
        let Some(path) = parent else {
            return Relation::Unexplained;
        };
        let Some(Object::Directory {
            attributes: observed,
            ..
        }) = after(path)
        else {
            return Relation::Unexplained;
        };
        let parent_flags = observed.file_flags;
        if crate::package_backup_flags::validate(parent_flags, true).is_err()
            || directory_flags.is_some_and(|expected| expected != parent_flags)
            || (if directory {
                parent_flags
            } else {
                parent_flags & !0x10000 // dirsync is not inherited by regular files
            }) != flags
        {
            return Relation::Unexplained;
        }
        directory_flags = Some(parent_flags);
        if let Some(original) = before(path) {
            return if matches!(original, Object::Directory { attributes, .. } if attributes.file_flags == parent_flags)
            {
                Relation::ParentConsistent
            } else {
                Relation::Unexplained
            };
        }
        // Every intervening newly created directory must itself match the
        // original ancestor's flags, including directory-only semantics.
        parent = path.rsplit_once('/').map(|(parent, _)| parent);
    }
    Relation::Unexplained
}

#[cfg(test)]
#[path = "package_candidate_flag_relation_tests.rs"]
mod tests;
