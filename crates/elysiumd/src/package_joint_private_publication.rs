//! Fixed APK records joined to one existing private payload publication.
use super::*;
use crate::package_candidate_state::accounting_digest;
use std::collections::BTreeMap;

const SLOTS: [(&str, &str, usize); 5] = [
    ("apk-record-installed", "lib/apk/db/installed", 1024 * 1024),
    (
        "apk-record-scripts",
        "lib/apk/db/scripts.tar.gz",
        1024 * 1024,
    ),
    ("apk-record-triggers", "lib/apk/db/triggers", FILE_BYTES),
    ("apk-record-world", "etc/apk/world", FILE_BYTES),
    ("apk-record-list", "", FILE_BYTES),
];

pub(super) fn accounting_slot(name: &str) -> bool {
    SLOTS.iter().any(|slot| slot.0 == name)
}

pub(super) fn member_limit(joint: bool) -> usize {
    LIMIT + if joint { SLOTS.len() } else { 0 }
}

pub(super) fn file_limit(joint: bool, name: &str) -> usize {
    if joint && let Some((_, _, limit)) = SLOTS.iter().find(|slot| slot.0 == name) {
        return *limit;
    }
    FILE_BYTES
}

pub(super) fn verify_accounting_members(
    members: &[Member],
    release: Option<&ReleaseBinding>,
) -> io::Result<()> {
    if members.len() <= SLOTS.len() {
        return Err(invalid("joint publication requires a payload file"));
    }
    verify_hashes(release, |name| {
        members
            .iter()
            .find(|m| m.name == name)
            .map(|m| (&m.before, &m.after))
    })
}

fn verify_hashes<'a>(
    release: Option<&ReleaseBinding>,
    images: impl Fn(&str) -> Option<(&'a Image, &'a Image)>,
) -> io::Result<()> {
    let release =
        release.ok_or_else(|| invalid("joint publication requires a verified release"))?;
    let expected = release
        .accounting
        .as_ref()
        .ok_or_else(|| invalid("APK accounting binding missing"))?;
    let mut before = BTreeMap::new();
    let mut after = BTreeMap::new();
    for (name, path, _) in SLOTS {
        let (old, new) = images(name).ok_or_else(|| invalid("APK accounting member missing"))?;
        if path.is_empty() {
            if old.sha256 != expected.original_list_sha256
                || new.sha256 != expected.candidate_list_sha256
            {
                return Err(invalid("joint APK package list differs"));
            }
            continue;
        }
        before.insert(path.into(), old.sha256.clone());
        after.insert(path.into(), new.sha256.clone());
    }
    if before["lib/apk/db/installed"] != release.installed_database_sha256
        || after["lib/apk/db/installed"] != release.candidate_database_sha256
        || accounting_digest(&before) != expected.original_state_sha256
        || accounting_digest(&after) != expected.candidate_state_sha256
    {
        return Err(invalid(
            "joint APK accounting differs from observed release",
        ));
    }
    Ok(())
}

pub(super) struct JointMember {
    name: &'static str,
    path: String,
    original: Image,
    candidate: Image,
}

pub(super) fn capture(
    original: &File,
    candidate: &File,
    list: &str,
    release: &ReleaseBinding,
) -> io::Result<Vec<JointMember>> {
    let mut records = Vec::with_capacity(SLOTS.len());
    for (name, path, limit) in SLOTS {
        let path = if path.is_empty() { list } else { path };
        let read = |root| Image::read(root, path, limit).map(|(image, _)| image);
        records.push(JointMember {
            name,
            path: path.into(),
            original: read(original)?,
            candidate: read(candidate)?,
        });
    }
    verify_hashes(Some(release), |name| {
        records
            .iter()
            .find(|record| record.name == name)
            .map(|r| (&r.original, &r.candidate))
    })?;
    Ok(records)
}

pub(super) fn extend_names(names: &mut Vec<String>) -> io::Result<()> {
    if names.iter().any(|name| accounting_slot(name)) {
        return Err(invalid("payload name conflicts with an APK record"));
    }
    names.extend(SLOTS.map(|(name, _, _)| name.into()));
    Ok(())
}

pub(super) enum Inputs<'a> {
    Unbound,
    Ordinary(&'a FileRelease<'a>),
    Active(&'a FileRelease<'a>),
    ActiveJoint(&'a FileRelease<'a>, &'a [JointMember], bool),
    Joint(&'a FileRelease<'a>, &'a [JointMember]),
}

impl<'a> Inputs<'a> {
    pub(super) fn boot_recovery(&self) -> bool {
        matches!(self, Self::ActiveJoint(_, _, true))
    }
    pub(super) fn joint(&self) -> bool {
        matches!(self, Self::Joint(..) | Self::ActiveJoint(..))
    }
    pub(super) fn release(&self) -> Option<&FileRelease<'a>> {
        match self {
            Self::Unbound => None,
            Self::Ordinary(release)
            | Self::Active(release)
            | Self::Joint(release, _)
            | Self::ActiveJoint(release, ..) => Some(release),
        }
    }
    pub(super) fn active_parent(&self) -> io::Result<Option<String>> {
        match self {
            Self::Active(release) | Self::ActiveJoint(release, ..) => {
                release::parent(release.selection).map(Some)
            }
            _ => Ok(None),
        }
    }
    pub(super) fn active_accounting(&self) -> io::Result<(Option<active::Accounting>, Vec<Root>)> {
        match self {
            Self::ActiveJoint(release, ..) => {
                let (binding, roots) =
                    active::Accounting::capture(release.source_root(), release.package())?;
                Ok((Some(binding), roots))
            }
            _ => Ok((None, vec![])),
        }
    }
    fn record(&self, name: &str) -> Option<&JointMember> {
        match self {
            Self::Joint(_, records) | Self::ActiveJoint(_, records, _) => {
                records.iter().find(|r| r.name == name)
            }
            _ => None,
        }
    }
    pub(super) fn path<'b>(&'b self, name: &'b str) -> io::Result<&'b str> {
        if let Some(record) = self.record(name) {
            return Ok(&record.path);
        }
        match self.release() {
            Some(release) => release
                .path(name)
                .ok_or_else(|| invalid("ordinary release member missing")),
            None => Ok(name),
        }
    }
    pub(super) fn check(&self, name: &str, before: &Image, after: &Image) -> io::Result<()> {
        if let Some(record) = self.record(name) {
            if !before.same_content(&record.original)
                || after != &record.candidate
                || (matches!(self, Self::ActiveJoint(..)) && before != &record.original)
            {
                return Err(invalid("joint APK file binding differs"));
            }
        } else if let Some(release) = self.release() {
            release.check(name, before, after)?;
            if matches!(self, Self::Active(_) | Self::ActiveJoint(..)) {
                release.check_active_original(name, before)?;
            }
        }
        Ok(())
    }
}
