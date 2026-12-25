//! Exact publication from PreparedArtifacts' held, authenticated stage.
//! The destination is a service-selected private tree, not an active root.
use super::{CANDIDATE_KEY_SHA256, candidate_input_specs};
use crate::{
    package_candidate_inputs::Spec,
    package_preflight::read_regular,
    package_transaction::Plan,
    package_transaction_store::{directory, directory_at},
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Write,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub input_files: usize,
    pub input_bytes: u64,
    pub can_execute: bool,
}
fn descriptor(file: &File) -> PathBuf {
    PathBuf::from(format!(
        "/proc/{}/fd/{}",
        std::process::id(),
        file.as_raw_fd()
    ))
}
fn verify(bytes: &[u8], length: u64, sha256: &str) -> Result<(), &'static str> {
    if bytes.len() as u64 != length || format!("{:x}", Sha256::digest(bytes)) != sha256 {
        return Err("candidateInputHashMismatch");
    }
    Ok(())
}
fn write_verified(dir: &File, name: &str, bytes: &[u8]) -> Result<(), &'static str> {
    // Names come only from the compiled catalog or fixed product names.
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err("invalidCandidateInputName");
    }
    let mut file = super::linux::allocate(dir, name, bytes.len() as u64)?;
    file.write_all(bytes)
        .map_err(|_| "candidateInputWriteFailed")?;
    file.sync_all().map_err(|_| "candidateInputWriteFailed")?;
    let observed = read_regular(&descriptor(dir).join(name), bytes.len() as u64)?;
    verify(
        &observed,
        bytes.len() as u64,
        &format!("{:x}", Sha256::digest(bytes)),
    )
}
fn target(root: &Path) -> Result<File, &'static str> {
    if root == Path::new("/") {
        return Err("privateCandidateRootRequired");
    }
    directory(root, false).map_err(|_| "unsafeCandidateRoot")
}
fn publish(
    root: &File,
    stage: &File,
    plan: &Plan,
    specs: &[Spec],
    key: &[u8],
) -> Result<Report, &'static str> {
    // Fresh directories and exclusive files only. Failure retains evidence;
    // neither retry nor cleanup/overwrite of a partially published tree occurs.
    let packages = directory_at(root, "packages", true).map_err(|_| "candidateInputsExist")?;
    let keys = directory_at(&packages, "keys", true).map_err(|_| "candidateInputsExist")?;
    let mut total = key.len() as u64;
    for spec in specs {
        let name = spec
            .destination
            .strip_prefix("/packages/")
            .ok_or("invalidCandidateInputName")?;
        if name.is_empty() || name.contains('/') {
            return Err("invalidCandidateInputName");
        }
        let bytes = read_regular(&descriptor(stage).join(name), spec.bytes)?;
        verify(&bytes, spec.bytes, &spec.sha256)?;
        write_verified(&packages, name, &bytes)?;
        total = total.checked_add(spec.bytes).ok_or("spaceOverflow")?;
    }
    write_verified(&keys, "openwrt-25.12.pem", key)?;
    keys.sync_all().map_err(|_| "candidateInputWriteFailed")?;
    packages
        .sync_all()
        .map_err(|_| "candidateInputWriteFailed")?;
    let bytes = serde_json::to_vec(plan).map_err(|_| "invalidPlan")?;
    // Publish the original plan last. Its presence is not a commit or a permit.
    write_verified(root, "plan.json", &bytes)?;
    root.sync_all().map_err(|_| "candidateInputWriteFailed")?;
    Ok(Report {
        scope: "frozenCandidateInputPublicationOnly",
        plan_sha256: plan.digest(),
        input_files: specs.len() + 2,
        input_bytes: total
            .checked_add(bytes.len() as u64)
            .ok_or("spaceOverflow")?,
        can_execute: false,
    })
}
pub(super) fn stage(plan: &Plan, stage: &File, root: &Path) -> Result<Report, &'static str> {
    crate::package_candidate_apk::validate_update(plan)
        .map_err(|_| "unsupportedCandidatePublication")?;
    let specs = candidate_input_specs(plan)?;
    let key = read_regular(Path::new("/etc/apk/keys/openwrt-25.12.pem"), 16384)?;
    verify(&key, key.len() as u64, CANDIDATE_KEY_SHA256)?;
    let destination = target(root)?;
    let report = publish(&destination, stage, plan, &specs, &key)?;
    verify_target(&destination, root)?;
    Ok(report)
}

fn verify_target(destination: &File, root: &Path) -> Result<(), &'static str> {
    let before = destination.metadata().map_err(|_| "candidateRootChanged")?;
    let after = fs::symlink_metadata(root).map_err(|_| "candidateRootChanged")?;
    if !after.is_dir() || (before.dev(), before.ino()) != (after.dev(), after.ino()) {
        return Err("candidateRootChanged");
    }
    Ok(())
}

pub(crate) fn stage_removal(plan: &Plan, root: &Path) -> Result<Report, &'static str> {
    crate::package_candidate_apk::validate_removal(plan)
        .map_err(|_| "unsupportedCandidatePublication")?;
    let destination = target(root)?;
    let bytes = serde_json::to_vec(plan).map_err(|_| "invalidPlan")?;
    // Keep the runtime bind destination present before capturing the recovery baseline.
    let placeholder = crate::package_candidate_runtime::DESTINATION.trim_start_matches('/');
    write_verified(
        &destination,
        placeholder,
        b"runtime supplied by trusted launcher\n",
    )?;
    write_verified(&destination, "plan.json", &bytes)?;
    destination
        .sync_all()
        .map_err(|_| "candidateInputWriteFailed")?;
    verify_target(&destination, root)?;
    Ok(Report {
        scope: "frozenCandidateRemovalPlanPublicationOnly",
        plan_sha256: plan.digest(),
        input_files: 1,
        input_bytes: bytes.len() as u64,
        can_execute: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        package_preflight::Action,
        package_transaction::{ChangeAction, PlannedChange},
    };
    use std::os::unix::fs::{PermissionsExt, symlink};
    struct Tree(PathBuf);
    impl Tree {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("elysium-publication-{}-{name}", std::process::id()));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
        fn child(&self, name: &str) -> PathBuf {
            let path = self.0.join(name);
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            path
        }
    }
    impl Drop for Tree {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fn plan() -> Plan {
        Plan {
            action: Action::Install,
            package: "mwan3".into(),
            before_fingerprint: "a".repeat(64),
            changes: vec![PlannedChange {
                action: ChangeAction::Install,
                package: "mwan3".into(),
                from_version: None,
                to_version: Some("2.12.0-r3".into()),
            }],
        }
    }
    fn spec() -> Spec {
        Spec {
            destination: "/packages/a.apk".into(),
            bytes: 6,
            sha256: format!("{:x}", Sha256::digest(b"frozen")),
        }
    }
    #[test]
    fn removal_publication_contains_only_plan_and_runtime_mountpoint() {
        let tree = Tree::new("removal");
        let dest = tree.child("dest");
        let mut plan = plan();
        assert!(stage_removal(&plan, &dest).is_err());
        assert!(fs::read_dir(&dest).unwrap().next().is_none());
        plan.action = Action::Remove;
        let change = &mut plan.changes[0];
        change.action = ChangeAction::Remove;
        change.from_version = change.to_version.take();
        let report = stage_removal(&plan, &dest).unwrap();
        assert_eq!(report.input_files, 1);
        assert_eq!(report.plan_sha256, plan.digest());
        let stored: Plan =
            serde_json::from_slice(&fs::read(dest.join("plan.json")).unwrap()).unwrap();
        assert_eq!(stored, plan);
        assert!(dest.join("candidate-apk-runner").is_file());
        assert!(!dest.join("packages").exists());
        assert!(stage_removal(&plan, &dest).is_err());
    }
    #[test]
    fn exact_publication_excludes_extras_and_refuses_replay() {
        let tree = Tree::new("exact");
        let source = tree.child("source");
        let dest = tree.child("dest");
        fs::write(source.join("a.apk"), b"frozen").unwrap();
        fs::write(source.join("staging-reserve.bin"), b"reserve").unwrap();
        fs::write(source.join("unexpected.apk"), b"unexpected").unwrap();
        let stage = directory(&source, false).unwrap();
        let root = target(&dest).unwrap();
        let report = publish(&root, &stage, &plan(), &[spec()], b"test key").unwrap();
        assert_eq!(report.input_files, 3);
        assert_eq!(report.plan_sha256, plan().digest());
        assert!(!report.can_execute);
        assert_eq!(fs::read(dest.join("packages/a.apk")).unwrap(), b"frozen");
        assert_eq!(
            fs::read(dest.join("packages/keys/openwrt-25.12.pem")).unwrap(),
            b"test key"
        );
        assert_eq!(
            fs::read(dest.join("plan.json")).unwrap(),
            serde_json::to_vec(&plan()).unwrap()
        );
        assert_eq!(fs::read_dir(dest.join("packages")).unwrap().count(), 2);
        assert!(publish(&root, &stage, &plan(), &[spec()], b"test key").is_err());
        assert_eq!(fs::read(dest.join("packages/a.apk")).unwrap(), b"frozen");
    }
    #[test]
    fn changed_or_symlink_source_leaves_no_plan_and_no_retry() {
        let tree = Tree::new("source");
        let source = tree.child("source");
        let stage = directory(&source, false).unwrap();
        fs::write(source.join("a.apk"), b"forged").unwrap();
        for name in ["changed", "link"] {
            let dest = tree.child(name);
            let root = target(&dest).unwrap();
            if name == "link" {
                fs::rename(source.join("a.apk"), source.join("other")).unwrap();
                symlink("other", source.join("a.apk")).unwrap();
            }
            assert!(publish(&root, &stage, &plan(), &[spec()], b"key").is_err());
            assert!(!dest.join("plan.json").exists());
            assert!(dest.join("packages").is_dir());
            assert!(publish(&root, &stage, &plan(), &[spec()], b"key").is_err());
        }
    }
    #[test]
    fn existing_plan_or_destination_alias_cannot_be_overwritten() {
        let tree = Tree::new("aliases");
        let outside = tree.child("outside");
        fs::write(outside.join("sentinel"), b"untouched").unwrap();
        let source = tree.child("source");
        let stage = directory(&source, false).unwrap();
        fs::write(source.join("a.apk"), b"frozen").unwrap();
        for name in ["packages", "plan"] {
            let dest = tree.child(name);
            let root = target(&dest).unwrap();
            if name == "packages" {
                symlink(&outside, dest.join("packages")).unwrap();
            } else {
                symlink(outside.join("sentinel"), dest.join("plan.json")).unwrap();
            }
            assert!(publish(&root, &stage, &plan(), &[spec()], b"key").is_err());
            assert_eq!(fs::read(outside.join("sentinel")).unwrap(), b"untouched");
        }
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
    }
    #[test]
    fn root_walk_and_fixed_key_do_not_learn_trust() {
        let tree = Tree::new("root");
        let private = tree.child("private");
        symlink(&private, tree.0.join("alias")).unwrap();
        assert!(target(Path::new("/")).is_err());
        assert!(target(Path::new("relative")).is_err());
        assert!(target(&tree.0.join("alias")).is_err());
        assert!(target(&tree.0.join("alias/child")).is_err());
        fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(target(&private).is_err());
        assert!(verify(b"untrusted key", 13, CANDIDATE_KEY_SHA256).is_err());
    }
}
