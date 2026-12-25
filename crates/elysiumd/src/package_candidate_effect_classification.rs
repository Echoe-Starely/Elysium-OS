//! Relations between original complete tree observations and held target policy.
//! Unclassified effects remain visible; no relation authorizes activation.
use super::payload_scope::Scope;
use crate::{
    package_backup::{
        EffectClassificationReport as Report, EffectObject, EffectsReport, TreeSnapshot,
    },
    package_candidate_state::CandidateState,
};
use sha2::{Digest, Sha256};
use std::io;

#[path = "package_candidate_flag_relations.rs"]
mod flag_relations;

fn invalid() -> io::Error {
    io::Error::other("original effect classification binding differs")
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
fn empty_mountpoint(object: Option<&EffectObject<'_>>) -> bool {
    match object {
        Some(EffectObject::Directory { attributes, empty }) => {
            *empty
                && attributes.uid == 0
                && attributes.gid == 0
                && attributes.mode & 0o7022 == 0
                && attributes.extended_empty
        }
        Some(EffectObject::File {
            attributes,
            bytes,
            links,
            grouped,
            ..
        }) => {
            *bytes == 0
                && *links == 1
                && !grouped
                && attributes.uid == 0
                && attributes.gid == 0
                && attributes.mode & 0o7022 == 0
                && attributes.extended_empty
        }
        _ => false,
    }
}
pub(crate) struct Inputs<'a> {
    pub(crate) before: &'a TreeSnapshot,
    pub(crate) after: &'a TreeSnapshot,
    pub(crate) state: &'a CandidateState,
    pub(crate) mounts: &'a [&'a str],
    pub(crate) profile_sha256: &'a str,
    pub(crate) effects: &'a EffectsReport,
}
pub(super) fn classify(
    target: &Scope,
    installed: &crate::package_installed_scope::EffectIndex,
    inputs: Inputs<'_>,
) -> io::Result<Report> {
    let Inputs {
        before,
        after,
        state,
        mounts,
        profile_sha256,
        effects,
    } = inputs;
    let source = target.report();
    target.validate(before.plan(), before.digest())?;
    installed.validate(before.plan(), installed.database_sha256())?;
    let (installed_files, installed_directories, installed_path_segment_bytes) = installed.counts();
    if before.plan() != after.plan()
        || effects.plan_sha256 != before.plan()
        || effects.before_manifest_sha256 != before.digest()
        || effects.after_manifest_sha256 != after.digest()
        || !crate::package_transaction::fingerprint(profile_sha256)
    {
        return Err(invalid());
    }
    let mut report = Report {
        scope: "originalTreeEffectRelationsDiagnosticOnly",
        plan_sha256: before.plan().into(),
        baseline_sha256: before.digest().into(),
        target_catalog_sha256: source.catalog_sha256.clone(),
        target_selection_sha256: source.selected_sha256.clone(),
        installed_database_sha256: installed.database_sha256().into(),
        installed_paths_sha256: installed.sha256().into(),
        installed_files,
        installed_directories,
        installed_path_segment_bytes,
        original_owned_files_observed: 0,
        original_owned_directories_observed: 0,
        original_owned_files_unchanged: 0,
        original_owned_directories_unchanged: 0,
        original_owned_file_changes: 0,
        original_owned_directory_changes: 0,
        profile_sha256: profile_sha256.into(),
        classified_changes_sha256: String::new(),
        changed_objects: 0,
        unchanged_objects: 0,
        observed_state_files: 0,
        state_file_changes: 0,
        target_file_changes: 0,
        target_directory_changes: 0,
        target_content_matches: 0,
        target_metadata_matches: 0,
        target_metadata_mismatch_objects: 0,
        target_kind_mismatches: 0,
        target_mode_mismatches: 0,
        target_uid_mismatches: 0,
        target_gid_mismatches: 0,
        target_mtime_seconds_mismatches: 0,
        target_mtime_nanoseconds_mismatches: 0,
        target_extended_mismatches: 0,
        target_file_flags_mismatches: 0,
        target_hardlinks_mismatches: 0,
        target_mismatched_file_flags: 0,
        target_file_flags_original_equal: 0,
        target_file_flags_parent_consistent: 0,
        target_file_flags_unexplained: 0,
        preparation_destination_changes: 0,
        empty_mountpoint_shapes: 0,
        directory_mtime_only_changes: 0,
        unclassified_changes: 0,
        all_changes_approved: false,
        source_writers_excluded: false,
        can_execute: false,
    };
    // A domain-separated header followed by self-delimiting JSON tuples. Both
    // complete manifests and the original effect digest bind all attributes.
    let mut hash = Hash(Sha256::new());
    serde_json::to_writer(
        &mut hash,
        &(
            "originalTreeEffectRelations-v4",
            before.plan(),
            before.digest(),
            after.digest(),
            &effects.changes_sha256,
            &source.catalog_sha256,
            &source.selected_sha256,
            installed.database_sha256(),
            installed.sha256(),
            profile_sha256,
        ),
    )?;
    let mut state_mismatch = false;
    let mut original_database_observed = false;
    before.visit_effects(after,|effect:crate::package_backup::EffectView<'_>| {
        if effect.path == "lib/apk/db/installed" {
            if !matches!(&effect.before,Some(EffectObject::File {sha256,links:1,grouped:false,..}) if *sha256==installed.database_sha256()) {
                return Err(invalid());
            }
            original_database_observed=true;
        }
        // Database membership alone does not prove a file existed. Tie each
        // old relation to the actual original complete baseline object kind.
        let owned = match (installed.relation(effect.path), &effect.before) {
            (Some(false),Some(EffectObject::File {..} | EffectObject::Symlink {..})) => Some(false),
            (Some(true),Some(EffectObject::Directory {..})) => Some(true),
            _ => None,
        };
        if let Some(directory)=owned {
            if directory {
                report.original_owned_directories_observed+=1;
                report.original_owned_directories_unchanged+=usize::from(!effect.changed);
            } else {
                report.original_owned_files_observed+=1;
                report.original_owned_files_unchanged+=usize::from(!effect.changed);
            }
        }
        let observed_state=state.observed_hash(effect.path);
        if let Some(expected)=observed_state {
            if !matches!(&effect.after,Some(EffectObject::File {sha256,links:1,grouped:false,..}) if *sha256==expected) {
                state_mismatch=true;return Err(invalid());
            }
            report.observed_state_files+=1;
        }
        if !effect.changed {report.unchanged_objects+=1;return Ok(());}
        report.changed_objects+=1;
        let mut reasons=super::payload_scope::MetadataMismatches::default();
        let mut flag_relation=flag_relations::Relation::default();
        let (category,body,metadata,empty)=if observed_state.is_some() {
            report.state_file_changes+=1;("observedStateFile",false,false,false)
        } else if let Some(matched)=target.matches(effect.path,effect.after.as_ref()) {
            if matched.directory {report.target_directory_changes+=1;} else {report.target_file_changes+=1;}
            report.target_content_matches+=usize::from(!matched.directory && matched.body);
            report.target_metadata_matches+=usize::from(matched.metadata);
            reasons=matched.mismatches;
            report.target_metadata_mismatch_objects+=usize::from(!matched.metadata);
            report.target_kind_mismatches+=usize::from(reasons.kind);
            report.target_mode_mismatches+=usize::from(reasons.mode);
            report.target_uid_mismatches+=usize::from(reasons.uid);
            report.target_gid_mismatches+=usize::from(reasons.gid);
            report.target_mtime_seconds_mismatches+=usize::from(reasons.mtime_seconds);
            report.target_mtime_nanoseconds_mismatches+=usize::from(reasons.mtime_nanoseconds);
            report.target_extended_mismatches+=usize::from(reasons.extended);
            report.target_file_flags_mismatches+=usize::from(reasons.file_flags);
            report.target_hardlinks_mismatches+=usize::from(reasons.hardlinks);
            report.target_mismatched_file_flags|=reasons.observed_file_flags;
            if reasons.file_flags {
                flag_relation=flag_relations::observe(before,after,effect.path,effect.before.as_ref(),effect.after.as_ref());
                match flag_relation {
                    flag_relations::Relation::OriginalEqual=>report.target_file_flags_original_equal+=1,
                    flag_relations::Relation::ParentConsistent=>report.target_file_flags_parent_consistent+=1,
                    flag_relations::Relation::Unexplained=>report.target_file_flags_unexplained+=1,
                }
            }
            (if matched.directory {"targetDirectory"}else{"targetFile"},matched.body,matched.metadata,false)
        } else if let Some(directory)=owned {
            if directory {report.original_owned_directory_changes+=1;} else {report.original_owned_file_changes+=1;}
            (if directory {"originalOwnedDirectory"}else{"originalOwnedFile"},false,false,false)
        } else if mounts.contains(&effect.path) {
            report.preparation_destination_changes+=1;
            let empty=effect.before.is_none() && empty_mountpoint(effect.after.as_ref());
            report.empty_mountpoint_shapes+=usize::from(empty);
            ("originalPreparationDestination",false,false,empty)
        } else if effect.directory_mtime_only {
            report.directory_mtime_only_changes+=1;("directoryMtimeOnly",false,false,false)
        } else {
            report.unclassified_changes+=1;("unclassified",false,false,false)
        };
        serde_json::to_writer(&mut hash,&(effect.path,category,body,metadata,empty,reasons.bits(),reasons.observed_file_flags,flag_relation.tag()))?;
        Ok(())
    }).map_err(|_|if state_mismatch {io::Error::other("state observation differs from complete candidate tree")}else{invalid()})?;
    if report.target_metadata_matches + report.target_metadata_mismatch_objects
        != report.target_file_changes + report.target_directory_changes
        || [
            report.target_kind_mismatches,
            report.target_mode_mismatches,
            report.target_uid_mismatches,
            report.target_gid_mismatches,
            report.target_mtime_seconds_mismatches,
            report.target_mtime_nanoseconds_mismatches,
            report.target_extended_mismatches,
            report.target_file_flags_mismatches,
            report.target_hardlinks_mismatches,
        ]
        .into_iter()
        .any(|n| n > report.target_metadata_mismatch_objects)
        || (report.target_file_flags_mismatches == 0) != (report.target_mismatched_file_flags == 0)
        || report.target_file_flags_original_equal
            + report.target_file_flags_parent_consistent
            + report.target_file_flags_unexplained
            != report.target_file_flags_mismatches
    {
        return Err(invalid());
    }
    if !original_database_observed
        || report.original_owned_files_observed > report.installed_files
        || report.original_owned_directories_observed > report.installed_directories
        || report.original_owned_files_unchanged + report.original_owned_file_changes
            > report.original_owned_files_observed
        || report.original_owned_directories_unchanged + report.original_owned_directory_changes
            > report.original_owned_directories_observed
        || report.observed_state_files != 4
        || report.changed_objects != effects.created + effects.removed + effects.modified
        || report.unchanged_objects != effects.unchanged
        || report.changed_objects
            != report.state_file_changes
                + report.target_file_changes
                + report.target_directory_changes
                + report.original_owned_file_changes
                + report.original_owned_directory_changes
                + report.preparation_destination_changes
                + report.directory_mtime_only_changes
                + report.unclassified_changes
    {
        return Err(invalid());
    }
    report.classified_changes_sha256 = format!("{:x}", hash.0.finalize());
    Ok(report)
}

#[cfg(test)]
#[path = "package_candidate_installed_effect_tests.rs"]
mod installed_tests;
#[cfg(test)]
#[path = "package_candidate_effect_classification_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "package_candidate_effect_metadata_tests.rs"]
mod metadata_tests;

#[cfg(test)]
#[path = "package_candidate_effect_flag_tests.rs"]
mod flag_tests;
