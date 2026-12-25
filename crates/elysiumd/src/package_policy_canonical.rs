//! Borrowed serialization in the exact key order of the original canonical Value.
//! Exhaustive destructuring forces every report field to be considered on changes.
use crate::package_script_policy::{CommitHook, Hook, InstalledInventory, Report, Trigger};
use serde::{
    Serialize, Serializer,
    ser::{SerializeMap, SerializeSeq},
};
use std::io;

trait Canonical {
    fn serialize_sorted<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error>;
}
struct Object<'a, T>(&'a T);
impl<T: Canonical> Serialize for Object<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize_sorted(serializer)
    }
}
struct Array<'a, T>(&'a [T]);
impl<T: Canonical> Serialize for Array<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut sequence = serializer.serialize_seq(Some(self.0.len()))?;
        for value in self.0 {
            sequence.serialize_element(&Object(value))?;
        }
        sequence.end()
    }
}
impl Canonical for Report {
    fn serialize_sorted<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Report {
            plan_sha256,
            installed,
            target_hooks,
            target_triggers,
            commit_hooks,
            trigger_selection,
            required_recovery,
            blockers,
            can_execute,
        } = self;
        let mut map = serializer.serialize_map(Some(9))?;
        map.serialize_entry("blockers", blockers)?;
        map.serialize_entry("canExecute", can_execute)?;
        map.serialize_entry("commitHooks", &Array(commit_hooks))?;
        map.serialize_entry("installed", &Object(installed))?;
        map.serialize_entry("planSha256", plan_sha256)?;
        map.serialize_entry("requiredRecovery", required_recovery)?;
        map.serialize_entry("targetHooks", &Array(target_hooks))?;
        map.serialize_entry("targetTriggers", &Array(target_triggers))?;
        map.serialize_entry("triggerSelection", trigger_selection)?;
        map.end()
    }
}
impl Canonical for InstalledInventory {
    fn serialize_sorted<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let InstalledInventory {
            installed_packages,
            archive_entries,
            unique_hooks,
            identical_duplicate_entries,
            affected_hooks,
            trigger_candidates,
            trigger_hooks,
            database_sha256,
            archive_sha256,
            triggers_sha256,
        } = self;
        let mut map = serializer.serialize_map(Some(10))?;
        map.serialize_entry("affectedHooks", &Array(affected_hooks))?;
        map.serialize_entry("archiveEntries", archive_entries)?;
        map.serialize_entry("archiveSha256", archive_sha256)?;
        map.serialize_entry("databaseSha256", database_sha256)?;
        map.serialize_entry("identicalDuplicateEntries", identical_duplicate_entries)?;
        map.serialize_entry("installedPackages", installed_packages)?;
        map.serialize_entry("triggerCandidates", &Array(trigger_candidates))?;
        map.serialize_entry("triggerHooks", &Array(trigger_hooks))?;
        map.serialize_entry("triggersSha256", triggers_sha256)?;
        map.serialize_entry("uniqueHooks", unique_hooks)?;
        map.end()
    }
}
impl Canonical for Hook {
    fn serialize_sorted<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Hook {
            package,
            version,
            origin,
            hook,
            bytes,
            sha256,
        } = self;
        let mut map = serializer.serialize_map(Some(6))?;
        map.serialize_entry("bytes", bytes)?;
        map.serialize_entry("hook", hook)?;
        map.serialize_entry("origin", origin)?;
        map.serialize_entry("package", package)?;
        map.serialize_entry("sha256", sha256)?;
        map.serialize_entry("version", version)?;
        map.end()
    }
}
impl Canonical for Trigger {
    fn serialize_sorted<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Trigger {
            package,
            version,
            patterns,
            outside_plan,
        } = self;
        let mut map = serializer.serialize_map(Some(4))?;
        map.serialize_entry("outsidePlan", outside_plan)?;
        map.serialize_entry("package", package)?;
        map.serialize_entry("patterns", patterns)?;
        map.serialize_entry("version", version)?;
        map.end()
    }
}
impl Canonical for CommitHook {
    fn serialize_sorted<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let CommitHook {
            path,
            mode,
            bytes,
            sha256,
        } = self;
        let mut map = serializer.serialize_map(Some(4))?;
        map.serialize_entry("bytes", bytes)?;
        map.serialize_entry("mode", mode)?;
        map.serialize_entry("path", path)?;
        map.serialize_entry("sha256", sha256)?;
        map.end()
    }
}
pub(super) fn write<W: io::Write>(writer: W, report: &Report) -> io::Result<()> {
    serde_json::to_writer(writer, &Object(report)).map_err(io::Error::other)
}

pub(crate) fn hash(report: &Report) -> io::Result<String> {
    use sha2::{Digest, Sha256};
    struct DigestWriter(Sha256);
    impl io::Write for DigestWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut sink = DigestWriter(Sha256::new());
    write(&mut sink, report)?;
    Ok(format!("{:x}", sink.0.finalize()))
}
#[cfg(test)]
#[path = "package_policy_canonical_tests.rs"]
mod tests;
