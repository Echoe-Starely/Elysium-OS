//! Fixed package preparation in a dedicated, single-threaded process.
use super::{Configuration, Prepared, allocate_locked};
use crate::{
    package_artifacts::PreparedArtifacts,
    package_candidate_prepare::{self, Candidate, Recovery},
    package_candidate_resources::open_directory,
    package_candidate_worker::Paths,
    package_coordinator::Preparation,
    package_preflight::Action,
    package_transaction::Plan,
    package_workspace_mount::private::Namespace,
};
use serde::Serialize;
use std::{
    fs, io,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::Path,
};

// Only called for the candidate image just created by this invocation. Never
// empties an existing candidate: the formatter's sole empty directory is the
// only removable object, and unlinkat(AT_REMOVEDIR) refuses nonempty content.
fn fresh_candidate(root: &Path) -> io::Result<()> {
    let pin = open_directory(root)?;
    let names = fs::read_dir(root)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    if names.len() != 1 || names[0] != "lost+found" {
        return Err(io::Error::other("unexpected fresh candidate contents"));
    }
    let lost = open_directory(&root.join("lost+found"))?;
    if lost.metadata()?.dev() != pin.metadata()?.dev()
        || fs::read_dir(root.join("lost+found"))?.next().is_some()
    {
        return Err(io::Error::other("unexpected formatter directory contents"));
    }
    if unsafe { libc::unlinkat(pin.as_raw_fd(), c"lost+found".as_ptr(), libc::AT_REMOVEDIR) } != 0 {
        return Err(io::Error::last_os_error());
    }
    pin.set_permissions(fs::Permissions::from_mode(0o700))?;
    pin.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    fn fixture() -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "mounted-fresh-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }
    #[test]
    fn fresh_formatter_directory_is_removed_only_when_empty() {
        let root = fixture();
        fs::create_dir(root.join("lost+found")).unwrap();
        fresh_candidate(&root).unwrap();
        assert!(fs::read_dir(&root).unwrap().next().is_none());
        assert_eq!(fs::metadata(&root).unwrap().mode() & 0o7777, 0o700);
        fs::remove_dir(root).unwrap();
    }
    #[test]
    fn unexpected_candidate_contents_are_preserved() {
        let root = fixture();
        let lost = root.join("lost+found");
        fs::create_dir(&lost).unwrap();
        fs::write(lost.join("retained"), b"evidence").unwrap();
        assert!(fresh_candidate(&root).is_err());
        assert_eq!(fs::read(lost.join("retained")).unwrap(), b"evidence");
        fs::remove_file(lost.join("retained")).unwrap();
        fs::remove_dir(&lost).unwrap();
        symlink("missing", &lost).unwrap();
        assert!(fresh_candidate(&root).is_err());
        assert_eq!(fs::read_link(&lost).unwrap(), Path::new("missing"));
        fs::remove_file(&lost).unwrap();
        fs::write(root.join("retained"), b"evidence").unwrap();
        assert!(fresh_candidate(&root).is_err());
        assert_eq!(fs::read(root.join("retained")).unwrap(), b"evidence");
        fs::remove_file(root.join("retained")).unwrap();
        fs::remove_dir(root).unwrap();
    }
}

/// Existing empty private directories selected by the service. The original
/// journal must remain outside both roots; this API never relocates its lock.
#[derive(Clone, Copy)]
pub struct Mountpoints<'a> {
    pub recovery: &'a Path,
    pub candidate: &'a Path,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparationReport {
    pub scope: &'static str,
    pub allocation: Prepared,
    pub candidate: Candidate,
    pub recovery: Recovery,
    pub workspaces_unmounted: bool,
    pub transaction_finalized: bool,
    pub can_execute: bool,
}

/// Consume the original configuration, allocate/assign both new images, mount
/// them privately, build the fixed runtime tree and authenticated inputs, and
/// bind the complete candidate/service baseline in the original journal.
///
/// Caller must exclude source writers. Namespace entry is permanent until this
/// dedicated process exits. No payload runs, no Applying transition occurs,
/// and returned diagnostics cannot reopen or authorize an execution scope.
/// Every error poisons Preparation and retains allocations and partial content.
pub fn prepare_install(
    preparation: &mut Preparation<'_>,
    selected: Configuration,
    mounts: Mountpoints<'_>,
    artifacts: &PreparedArtifacts,
) -> io::Result<PreparationReport> {
    prepare_candidate(
        preparation,
        selected,
        mounts,
        Action::Install,
        Some(artifacts),
    )
}
pub fn prepare_upgrade(
    preparation: &mut Preparation<'_>,
    selected: Configuration,
    mounts: Mountpoints<'_>,
    artifacts: &PreparedArtifacts,
) -> io::Result<PreparationReport> {
    prepare_candidate(
        preparation,
        selected,
        mounts,
        Action::Upgrade,
        Some(artifacts),
    )
}

pub(crate) fn prepare_removal(
    preparation: &mut Preparation<'_>,
    selected: Configuration,
    mounts: Mountpoints<'_>,
) -> io::Result<PreparationReport> {
    prepare_candidate(preparation, selected, mounts, Action::Remove, None)
}

fn build_candidate(
    preparation: &mut Preparation<'_>,
    plan: &Plan,
    mounts: Mountpoints<'_>,
    artifacts: Option<&PreparedArtifacts>,
) -> io::Result<Candidate> {
    let snapshot = mounts.recovery.join("source-snapshot");
    match (plan.action, artifacts) {
        (Action::Remove, None) => {
            package_candidate_prepare::build_removal(plan, &snapshot, mounts.candidate)
        }
        (Action::Install, Some(artifacts)) => package_candidate_prepare::build_install(
            preparation,
            artifacts,
            &snapshot,
            mounts.candidate,
        ),
        (Action::Upgrade, Some(artifacts)) => package_candidate_prepare::build_upgrade(
            preparation,
            artifacts,
            &snapshot,
            mounts.candidate,
        ),
        _ => Err(io::Error::other("workspace preparation inputs differ")),
    }
}

fn prepare_candidate(
    preparation: &mut Preparation<'_>,
    mut selected: Configuration,
    mounts: Mountpoints<'_>,
    action: Action,
    artifacts: Option<&PreparedArtifacts>,
) -> io::Result<PreparationReport> {
    preparation.prepare_resources(|preparation, plan| {
        if let Some(artifacts) = artifacts {
            artifacts.verify_plan(plan).map_err(io::Error::other)?;
        }
        if plan.action != action {
            return Err(io::Error::other("workspace preparation action differs"));
        }
        crate::package_candidate_entry::validate_plan(plan)?;
        let paths = Paths {
            recovery_catalog: &selected.paths[0],
            recovery_images: &selected.paths[1],
            recovery_root: mounts.recovery,
            candidate_catalog: &selected.paths[2],
            candidate_images: &selected.paths[3],
            candidate_root: mounts.candidate,
        };
        paths.validate()?;
        let pins = [mounts.recovery, mounts.candidate]
            .map(open_directory)
            .into_iter()
            .collect::<io::Result<Vec<_>>>()?;
        for (path, pin) in [mounts.recovery, mounts.candidate].into_iter().zip(&pins) {
            if pin.metadata()?.mode() & 0o7777 != 0o700 || fs::read_dir(path)?.next().is_some() {
                return Err(io::Error::other("fresh empty private mountpoint required"));
            }
        }
        // Refuse a multithreaded service before any allocation. The caller keeps
        // its original native/coordinator locks throughout this namespace scope.
        let mut namespace = Namespace::enter()?;
        let allocation = allocate_locked(preparation, plan, &mut selected)?;
        let paths = Paths {
            recovery_catalog: &selected.paths[0],
            recovery_images: &selected.paths[1],
            recovery_root: mounts.recovery,
            candidate_catalog: &selected.paths[2],
            candidate_images: &selected.paths[3],
            candidate_root: mounts.candidate,
        };
        let result = selected
            .recovery
            .with_recovery_plan(&plan.digest(), |recovery_image| {
                selected
                    .candidate
                    .with_candidate_plan(&plan.digest(), |candidate_image| {
                        namespace.with_fresh_workspace_pair(
                            recovery_image,
                            mounts.recovery,
                            candidate_image,
                            mounts.candidate,
                            |_, _| {
                                let recovery_root = open_directory(mounts.recovery)?;
                                recovery_root.set_permissions(fs::Permissions::from_mode(0o700))?;
                                recovery_root.sync_all()?;
                                fresh_candidate(mounts.candidate)?;
                                let candidate =
                                    build_candidate(preparation, plan, mounts, artifacts)?;
                                let recovery = package_candidate_prepare::bind_mounted(
                                    preparation,
                                    plan,
                                    paths,
                                    recovery_image,
                                    candidate_image,
                                )?;
                                Ok((candidate, recovery))
                            },
                        )
                    })
            });
        // Also recheck on phase failure. Covered inodes must become the original
        // named empty mountpoints again; nothing automatically deletes evidence.
        for (path, pin) in [mounts.recovery, mounts.candidate].into_iter().zip(&pins) {
            let expected = pin.metadata()?;
            let actual = open_directory(path)?.metadata()?;
            if (expected.dev(), expected.ino()) != (actual.dev(), actual.ino())
                || fs::read_dir(path)?.next().is_some()
            {
                return Err(io::Error::other("preparation mountpoint identity changed"));
            }
        }
        let (candidate, recovery) = result?;
        // Registry scopes deliberately poison on a phase error. Scanning that
        // poisoned registry would replace the original capacity/I/O error with
        // a generic reopen error. Only reobserve after a successful phase.
        selected.observe(None)?;
        Ok(PreparationReport {
            scope: if action == Action::Remove {
                "privatelyMountedRemovalPreparationOnly"
            } else {
                "privatelyMountedInstallationPreparationOnly"
            },
            allocation,
            candidate,
            recovery,
            workspaces_unmounted: true,
            transaction_finalized: false,
            can_execute: false,
        })
    })
}
