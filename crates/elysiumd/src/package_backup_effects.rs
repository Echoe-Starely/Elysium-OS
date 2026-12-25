//! Logical differences between original bounded, private full-tree observations.
//! No payload retention, path publication, activation authority or live writes.
#[cfg(test)]
use super::collect;
use super::{Manifest, Object, Result, Retention, collect_borrowed, manifest_budget};
use serde::{Serialize, Serializer, ser::SerializeSeq};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs::File, io};

pub(crate) struct Snapshot {
    manifest: Manifest,
    digest: String,
    content_bytes: u64,
}

// Borrowed diagnostic views only. Keep the manifest, xattr contents and object
// constructors private; no view or serialized report can reopen a snapshot.
pub(crate) struct AttributesView {
    pub(crate) mode: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mtime: i64,
    pub(crate) mtime_nsec: i64,
    pub(crate) extended_empty: bool,
    pub(crate) file_flags: u32,
}
pub(crate) enum ObjectView<'a> {
    Missing,
    Directory {
        attributes: AttributesView,
        empty: bool,
    },
    File {
        attributes: AttributesView,
        bytes: u64,
        sha256: &'a str,
        links: u64,
        grouped: bool,
    },
    Symlink {
        attributes: AttributesView,
        target: &'a [u8],
    },
}
pub(crate) struct EffectView<'a> {
    pub(crate) path: &'a str,
    pub(crate) before: Option<ObjectView<'a>>,
    pub(crate) after: Option<ObjectView<'a>>,
    pub(crate) changed: bool,
    pub(crate) directory_mtime_only: bool,
}
fn attributes(a: &super::Attributes) -> AttributesView {
    AttributesView {
        mode: a.mode,
        uid: a.uid,
        gid: a.gid,
        mtime: a.mtime,
        mtime_nsec: a.mtime_nsec,
        extended_empty: a.extended.is_empty(),
        file_flags: a.file_flags,
    }
}
fn directory_empty(manifest: &Manifest, path: &str) -> bool {
    // Compare against the virtual "path/" key without allocating another path.
    // A sibling such as "path-extra" can sort before the first descendant.
    let index = manifest.entries.partition_point(|entry| {
        entry
            .path
            .bytes()
            .cmp(path.bytes().chain(std::iter::once(b'/')))
            .is_lt()
    });
    !manifest.entries.get(index).is_some_and(|entry| {
        entry
            .path
            .strip_prefix(path)
            .is_some_and(|tail| tail.starts_with('/'))
    })
}
fn view<'a>(
    manifest: &'a Manifest,
    path: &str,
    resolved: Option<&Resolved<'a>>,
) -> Option<ObjectView<'a>> {
    resolved.map(|r| match r.object {
        Object::Missing => ObjectView::Missing,
        Object::Directory { attributes: a } => ObjectView::Directory {
            attributes: attributes(a),
            empty: directory_empty(manifest, path),
        },
        Object::File {
            attributes: a,
            bytes,
            sha256,
            links,
        } => ObjectView::File {
            attributes: attributes(a),
            bytes: *bytes,
            sha256,
            links: *links,
            grouped: r.hardlink_group.is_some(),
        },
        Object::Symlink {
            attributes: a,
            target,
        } => ObjectView::Symlink {
            attributes: attributes(a),
            target,
        },
        Object::Hardlink { .. } => {
            unreachable!("resolved aliases always expose their canonical object")
        }
    })
}
fn directory_mtime_only(before: Option<&Resolved<'_>>, after: Option<&Resolved<'_>>) -> bool {
    match (before.map(|r| r.object), after.map(|r| r.object)) {
        (Some(Object::Directory { attributes: a }), Some(Object::Directory { attributes: b })) => {
            a.mode == b.mode
                && a.uid == b.uid
                && a.gid == b.gid
                && a.extended == b.extended
                && a.file_flags == b.file_flags
                && (a.mtime, a.mtime_nsec) != (b.mtime, b.mtime_nsec)
        }
        _ => false,
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClassificationReport {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub baseline_sha256: String,
    pub target_catalog_sha256: String,
    pub target_selection_sha256: String,
    pub installed_database_sha256: String,
    pub installed_paths_sha256: String,
    pub installed_files: usize,
    pub installed_directories: usize,
    pub installed_path_segment_bytes: usize,
    pub original_owned_files_observed: usize,
    pub original_owned_directories_observed: usize,
    pub original_owned_files_unchanged: usize,
    pub original_owned_directories_unchanged: usize,
    pub original_owned_file_changes: usize,
    pub original_owned_directory_changes: usize,
    pub profile_sha256: String,
    pub classified_changes_sha256: String,
    pub changed_objects: usize,
    pub unchanged_objects: usize,
    pub observed_state_files: usize,
    pub state_file_changes: usize,
    pub target_file_changes: usize,
    pub target_directory_changes: usize,
    pub target_content_matches: usize,
    pub target_metadata_matches: usize,
    pub target_metadata_mismatch_objects: usize,
    pub target_kind_mismatches: usize,
    pub target_mode_mismatches: usize,
    pub target_uid_mismatches: usize,
    pub target_gid_mismatches: usize,
    pub target_mtime_seconds_mismatches: usize,
    pub target_mtime_nanoseconds_mismatches: usize,
    pub target_extended_mismatches: usize,
    pub target_file_flags_mismatches: usize,
    pub target_hardlinks_mismatches: usize,
    pub target_mismatched_file_flags: u32,
    pub target_file_flags_original_equal: usize,
    pub target_file_flags_parent_consistent: usize,
    pub target_file_flags_unexplained: usize,
    pub preparation_destination_changes: usize,
    pub empty_mountpoint_shapes: usize,
    pub directory_mtime_only_changes: usize,
    pub unclassified_changes: usize,
    pub all_changes_approved: bool,
    pub source_writers_excluded: bool,
    pub can_execute: bool,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub before_manifest_sha256: String,
    pub after_manifest_sha256: String,
    pub changes_sha256: String,
    pub entries_before: usize,
    pub entries_after: usize,
    pub created: usize,
    pub removed: usize,
    pub modified: usize,
    pub unchanged: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub classification: Option<ClassificationReport>,
    pub activation_verified: bool,
    pub can_execute: bool,
}

// Resolve aliases so a changed shared body/attribute cannot masquerade as an
// unchanged alias. Include the canonical group path to detect split/join/rename.
#[derive(PartialEq, Serialize)]
struct Resolved<'a> {
    object: &'a Object,
    hardlink_group: Option<&'a str>,
}
fn resolve(manifest: &Manifest, index: usize) -> Resolved<'_> {
    let entry = &manifest.entries[index];
    match &entry.object {
        Object::Hardlink { target } => {
            let first = manifest
                .entries
                .binary_search_by(|entry| entry.path.cmp(target))
                .expect("collected hardlink has a canonical file");
            Resolved {
                object: &manifest.entries[first].object,
                hardlink_group: Some(target),
            }
        }
        Object::File { links, .. } if *links > 1 => Resolved {
            object: &entry.object,
            hardlink_group: Some(&entry.path),
        },
        object => Resolved {
            object,
            hardlink_group: None,
        },
    }
}

#[derive(Serialize)]
struct Change<'a> {
    path: &'a str,
    before: Option<Resolved<'a>>,
    after: Option<Resolved<'a>>,
}
struct Changes<'a> {
    before: &'a Manifest,
    after: &'a Manifest,
}
impl Changes<'_> {
    fn visit(&self, mut f: impl FnMut(Change<'_>) -> io::Result<()>) -> io::Result<()> {
        let (mut left, mut right) = (0, 0);
        while left < self.before.entries.len() || right < self.after.entries.len() {
            let before = self.before.entries.get(left);
            let after = self.after.entries.get(right);
            let ordering = match (before, after) {
                (Some(a), Some(b)) => a.path.cmp(&b.path),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => unreachable!(),
            };
            let change = match ordering {
                std::cmp::Ordering::Less => {
                    let change = Change {
                        path: &before.unwrap().path,
                        before: Some(resolve(self.before, left)),
                        after: None,
                    };
                    left += 1;
                    change
                }
                std::cmp::Ordering::Greater => {
                    let change = Change {
                        path: &after.unwrap().path,
                        before: None,
                        after: Some(resolve(self.after, right)),
                    };
                    right += 1;
                    change
                }
                std::cmp::Ordering::Equal => {
                    let change = Change {
                        path: &before.unwrap().path,
                        before: Some(resolve(self.before, left)),
                        after: Some(resolve(self.after, right)),
                    };
                    left += 1;
                    right += 1;
                    change
                }
            };
            f(change)?;
        }
        Ok(())
    }
}
impl Serialize for Changes<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(None)?;
        let mut failure = None;
        self.visit(|change| {
            if change.before != change.after
                && let Err(error) = seq.serialize_element(&change)
            {
                failure = Some(error);
                return Err(io::Error::other("effect serialization failed"));
            }
            Ok(())
        })
        .map_err(|_| failure.expect("only serialization can fail"))?;
        seq.end()
    }
}
struct Hash(Sha256);
impl io::Write for Hash {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Snapshot {
    // Borrow one exact original entry. Never reopen a path or accept a report
    // as a replacement manifest. Alias resolution uses the original group.
    pub(crate) fn object(&self, path: &str) -> Option<ObjectView<'_>> {
        let index = self
            .manifest
            .entries
            .binary_search_by(|entry| entry.path.as_str().cmp(path))
            .ok()?;
        let resolved = resolve(&self.manifest, index);
        view(&self.manifest, path, Some(&resolved))
    }
    pub(crate) fn visit_effects(
        &self,
        after: &Self,
        mut visit: impl FnMut(EffectView<'_>) -> io::Result<()>,
    ) -> Result<()> {
        if self.plan() != after.plan() {
            return Err("candidateEffectsPlanMismatch");
        }
        Changes {
            before: &self.manifest,
            after: &after.manifest,
        }
        .visit(|change| {
            visit(EffectView {
                path: change.path,
                before: view(&self.manifest, change.path, change.before.as_ref()),
                after: view(&after.manifest, change.path, change.after.as_ref()),
                changed: change.before != change.after,
                directory_mtime_only: directory_mtime_only(
                    change.before.as_ref(),
                    change.after.as_ref(),
                ),
            })
        })
        .map_err(|_| "candidateEffectClassificationUnavailable")
    }
    #[cfg(test)]
    pub(crate) fn capture(root: &File, plan: String, paths: BTreeSet<String>) -> Result<Self> {
        let (manifest, _) = collect(root, plan, paths, Retention::Discard)?;
        Self::from_manifest(manifest)
    }
    pub(crate) fn capture_borrowed(
        root: &File,
        plan: String,
        paths: &BTreeSet<String>,
    ) -> Result<Self> {
        let (manifest, _) = collect_borrowed(root, plan, paths, Retention::Discard)?;
        Self::from_manifest(manifest)
    }
    fn from_manifest(manifest: Manifest) -> Result<Self> {
        let content_bytes = manifest.entries.iter().try_fold(0u64, |total, entry| {
            let bytes = match &entry.object {
                Object::File { bytes, .. } => *bytes,
                _ => 0,
            };
            total.checked_add(bytes).ok_or("backupTooLarge")
        })?;
        Ok(Self {
            digest: manifest_budget::digest(&manifest)?,
            manifest,
            content_bytes,
        })
    }
    pub(crate) fn digest(&self) -> &str {
        &self.digest
    }
    pub(crate) fn plan(&self) -> &str {
        &self.manifest.plan_sha256
    }
    pub(crate) fn entries(&self) -> usize {
        self.manifest.entries.len()
    }
    pub(crate) fn content_bytes(&self) -> u64 {
        self.content_bytes
    }
    pub(crate) fn compare(&self, after: &Self) -> Result<Report> {
        if self.plan() != after.plan() {
            return Err("candidateEffectsPlanMismatch");
        }
        let changes = Changes {
            before: &self.manifest,
            after: &after.manifest,
        };
        let (mut created, mut removed, mut modified, mut unchanged) = (0, 0, 0, 0);
        changes
            .visit(|change| {
                match (&change.before, &change.after) {
                    (None, Some(_)) => created += 1,
                    (Some(_), None) => removed += 1,
                    (a, b) if a == b => unchanged += 1,
                    _ => modified += 1,
                }
                Ok(())
            })
            .map_err(|_| "candidateEffectsUnavailable")?;
        // Domain-separated envelope binds order, original plan and both complete
        // observations. Stream borrowed changes; never construct another tree/Value.
        #[derive(Serialize)]
        struct Envelope<'a> {
            scope: &'static str,
            plan: &'a str,
            before: &'a str,
            after: &'a str,
            changes: Changes<'a>,
        }
        let scope = "quiescentCandidateFullTreeEffectsOnly";
        let mut hash = Hash(Sha256::new());
        serde_json::to_writer(
            &mut hash,
            &Envelope {
                scope,
                plan: self.plan(),
                before: self.digest(),
                after: after.digest(),
                changes,
            },
        )
        .map_err(|_| "candidateEffectsUnavailable")?;
        Ok(Report {
            scope,
            plan_sha256: self.plan().into(),
            before_manifest_sha256: self.digest().into(),
            after_manifest_sha256: after.digest().into(),
            changes_sha256: format!("{:x}", hash.0.finalize()),
            entries_before: self.entries(),
            entries_after: after.entries(),
            created,
            removed,
            modified,
            unchanged,
            classification: None,
            activation_verified: false,
            can_execute: false,
        })
    }
}

#[cfg(test)]
#[path = "package_backup_effect_relations_tests.rs"]
mod relation_tests;
#[cfg(test)]
#[path = "package_backup_effects_tests.rs"]
mod tests;
