//! Borrowed original-candidate observation. No importable release or live authority.
use super::*;
use crate::{
    package_candidate_script_policy::OrdinarySelection,
    package_candidate_state::CandidateState,
    package_transaction::{Record, State as TransactionState},
};

fn database(root: &File) -> io::Result<String> {
    with_state_file(
        root,
        "lib/apk/db/installed",
        32 * 1024 * 1024,
        |file, size| {
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(size as usize)
                .map_err(|_| io::Error::from_raw_os_error(libc::ENOMEM))?;
            file.take(size + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 != size {
                return Err(invalid("publication database changed"));
            }
            String::from_utf8(bytes).map_err(invalid)
        },
    )
}

/// Valid only while the original Session retains its locks and read-only mount.
/// Active preparation is restricted to the original selected payload parent.
pub struct FileRelease<'scope> {
    plan: &'scope Plan,
    candidate: &'scope Path,
    pub(super) selection: &'scope OrdinarySelection,
    installed: File,
    installed_root: PathBuf,
    installed_parent: Identity,
    identity: Identity,
    owner: u32,
    members: Vec<(Image, Image)>,
    provenance: ReleaseBinding,
}

impl FileRelease<'_> {
    pub(crate) fn select(plan: &Plan) -> io::Result<OrdinarySelection> {
        OrdinarySelection::capture(plan, &database(&open_directory(Path::new("/"))?)?)
    }
}
impl<'scope> FileRelease<'scope> {
    pub(crate) fn capture(
        plan: &'scope Plan,
        candidate: &'scope Path,
        admitted: &'scope Record,
        selection: &'scope OrdinarySelection,
    ) -> io::Result<Self> {
        Self::capture_at(plan, candidate, admitted, selection, Path::new("/"))
    }
    fn capture_at(
        plan: &'scope Plan,
        candidate: &'scope Path,
        admitted: &'scope Record,
        selection: &'scope OrdinarySelection,
        installed: &Path,
    ) -> io::Result<Self> {
        if plan_digest(plan)? != selection.plan_sha256
            || admitted.plan != *plan
            || admitted.state != TransactionState::Applying
            || admitted.workload.is_none()
        {
            return Err(invalid("ordinary release differs from original admission"));
        }
        let before = CandidateState::capture(installed)?;
        let after = CandidateState::capture(candidate)?;
        before.assess_upgrade(&after, plan)?;
        if before.observed_hash("lib/apk/db/installed") != Some(selection.database_sha256.as_str())
        {
            return Err(invalid("ordinary release source database changed"));
        }
        let pin = open_directory(candidate)?;
        let source = open_directory(installed)?;
        let text = database(&pin)?;
        let candidate_database_sha256 = digest(text.as_bytes());
        if after.observed_hash("lib/apk/db/installed") != Some(candidate_database_sha256.as_str()) {
            return Err(invalid("ordinary release candidate database changed"));
        }
        crate::package_installed_scope::exact_upgrade_files(plan, &text, true, &selection.owned)
            .map_err(invalid)?;
        drop(text);
        // APK's own .list remains package-accounting material, never a payload leaf.
        let list = &selection.package_list;
        let (original_list, _) = Image::read(&source, &list.path, FILE_BYTES)
            .map_err(|err| invalid(format!("installed package list {}: {err}", list.path)))?;
        let (image, _) = Image::read(&pin, &list.path, FILE_BYTES)
            .map_err(|err| invalid(format!("candidate package list {}: {err}", list.path)))?;
        check_spec(&image, list.mode, list.mtime, list.bytes, &list.sha256)?;
        let mut members = vec![];
        for spec in &selection.files {
            let (old, _) = Image::read(&source, &spec.path, FILE_BYTES)
                .map_err(|err| invalid(format!("installed file {}: {err}", spec.path)))?;
            let (new, _) = Image::read(&pin, &spec.path, FILE_BYTES)
                .map_err(|err| invalid(format!("candidate file {}: {err}", spec.path)))?;
            check_spec(&new, spec.mode, spec.mtime, spec.bytes, &spec.sha256)?;
            members.push((old, new));
        }
        Ok(Self {
            plan,
            candidate,
            selection,
            installed: source,
            installed_root: installed.into(),
            installed_parent: Identity::of(&open_directory(&installed.join(parent(selection)?))?)?,
            identity: Identity::of(&pin)?,
            owner: std::process::id(),
            members,
            provenance: ReleaseBinding {
                admitted_record_sha256: admitted.digest(),
                artifact_sha256: selection.artifact_sha256.clone(),
                installed_database_sha256: selection.database_sha256.clone(),
                candidate_database_sha256,
                accounting: Some(AccountingBinding {
                    original_state_sha256: before.accounting_sha256(),
                    candidate_state_sha256: after.accounting_sha256(),
                    original_list_sha256: original_list.sha256,
                    candidate_list_sha256: image.sha256,
                }),
            },
        })
    }
    pub(super) fn validate(&self, root: &Root, plan: &Plan) -> io::Result<()> {
        if self.owner != std::process::id()
            || self.plan != plan
            || self.identity != root.identity
            || root.path != self.candidate
        {
            return Err(invalid("ordinary release candidate binding changed"));
        }
        Ok(())
    }
    pub(super) fn path(&self, name: &str) -> Option<&str> {
        self.selection
            .files
            .iter()
            .find(|file| file.path.rsplit('/').next() == Some(name))
            .map(|file| file.path.as_str())
    }
    pub(super) fn binding(&self) -> ReleaseBinding {
        self.provenance.clone()
    }
    pub(super) fn check(&self, name: &str, before: &Image, after: &Image) -> io::Result<()> {
        let index = self
            .selection
            .files
            .iter()
            .position(|file| file.path.rsplit('/').next() == Some(name))
            .ok_or_else(|| invalid("ordinary release member missing"))?;
        let (expected_before, expected_after) = &self.members[index];
        // Private reconstruction has a new inode. Its original bytes/attributes
        // must still match the installed source; the original candidate inode is exact.
        if !before.same_content(expected_before) || after != expected_after {
            return Err(invalid("ordinary release file binding differs"));
        }
        Ok(())
    }
    pub fn prepare_private(&self, target: &Path, journal: &Path) -> io::Result<Publication> {
        Publication::prepare_bound(
            target,
            self.candidate,
            journal,
            self.plan,
            self.names(),
            Inputs::Ordinary(self),
        )
    }
    pub(crate) fn prepare_active(&self, journal: &Path) -> io::Result<Publication> {
        self.prepare_active_selected(journal, false)
    }
    fn prepare_active_selected(&self, journal: &Path, joint: bool) -> io::Result<Publication> {
        self.prepare_active_mode(journal, joint, false)
    }
    fn prepare_active_mode(
        &self,
        journal: &Path,
        joint: bool,
        boot: bool,
    ) -> io::Result<Publication> {
        let parent = parent(self.selection)?;
        let current = open_directory(&self.installed_root)?;
        if Identity::of(&current)? != Identity::of(&self.installed)?
            || Identity::of(&open_directory(&self.installed_root.join(&parent))?)?
                != self.installed_parent
        {
            return Err(invalid("installed root identity changed"));
        }
        let mut names = self.names();
        let records = if joint {
            joint::extend_names(&mut names)?;
            self.accounting_records()?
        } else {
            vec![]
        };
        let inputs = if joint {
            Inputs::ActiveJoint(self, &records, boot)
        } else {
            Inputs::Active(self)
        };
        Publication::prepare_bound(
            &self.installed_root.join(parent),
            self.candidate,
            journal,
            self.plan,
            names,
            inputs,
        )
    }
    pub(super) fn source_root(&self) -> &Path {
        &self.installed_root
    }
    pub(super) fn package(&self) -> &str {
        &self.plan.package
    }
    pub(crate) fn publish_active(
        &self,
        journal: &Path,
        adapter: &mut impl crate::package_activation::Service,
        bind: impl FnOnce(&Publication) -> io::Result<()>,
    ) -> io::Result<Report> {
        self.stage_active_selected(journal, adapter, bind, false, false)?
            .apply_active(adapter)
    }
    pub(crate) fn stage_active_joint(
        &self,
        journal: &Path,
        adapter: &mut impl crate::package_activation::Service,
        bind: impl FnOnce(&Publication) -> io::Result<()>,
    ) -> io::Result<Publication> {
        self.stage_active_selected(journal, adapter, bind, true, false)
    }
    pub(crate) fn stage_active_joint_for_boot(
        &self,
        journal: &Path,
        adapter: &mut impl crate::package_activation::Service,
        bind: impl FnOnce(&Publication) -> io::Result<()>,
    ) -> io::Result<Publication> {
        self.stage_active_selected(journal, adapter, bind, true, true)
    }
    fn stage_active_selected(
        &self,
        journal: &Path,
        adapter: &mut impl crate::package_activation::Service,
        bind: impl FnOnce(&Publication) -> io::Result<()>,
        joint: bool,
        boot: bool,
    ) -> io::Result<Publication> {
        adapter.stop()?;
        let mut prepared = None;
        let result: io::Result<()> = (|| {
            adapter.prepare_switch("original", &self.provenance.artifact_sha256)?;
            prepared = Some(if joint {
                self.prepare_active_mode(journal, true, boot)?
            } else {
                self.prepare_active(journal)?
            });
            let publication = prepared.as_mut().unwrap();
            bind(publication)?;
            Ok(())
        })();
        if result.is_err() {
            adapter.stop()?;
            if let Some(publication) = &mut prepared {
                publication.restore()?;
            }
            adapter.start("original")?;
            adapter.check_health("original")?;
        }
        result?;
        Ok(prepared.unwrap())
    }
    pub(super) fn check_active_original(&self, name: &str, image: &Image) -> io::Result<()> {
        let index = self
            .selection
            .files
            .iter()
            .position(|file| file.path.rsplit('/').next() == Some(name))
            .ok_or_else(|| invalid("active release member missing"))?;
        if *image != self.members[index].0 {
            return Err(invalid("active original inode or attributes changed"));
        }
        Ok(())
    }
    fn names(&self) -> Vec<String> {
        self.selection
            .files
            .iter()
            .map(|f| f.path.rsplit('/').next().unwrap().to_owned())
            .collect()
    }
    /// Prepare payload files and the five APK records in one private directory.
    /// The original file names and records remain available until the joint window is confirmed.
    pub(crate) fn prepare_joint_private(
        &self,
        target: &Path,
        journal: &Path,
    ) -> io::Result<Publication> {
        let mut names = self.names();
        joint::extend_names(&mut names)?;
        let records = self.accounting_records()?;
        Publication::prepare_bound(
            target,
            self.candidate,
            journal,
            self.plan,
            names,
            Inputs::Joint(self, &records),
        )
    }
    fn accounting_records(&self) -> io::Result<Vec<joint::JointMember>> {
        let candidate = open_directory(self.candidate)?;
        if Identity::of(&candidate)? != self.identity {
            return Err(invalid("ordinary release candidate binding changed"));
        }
        joint::capture(
            &self.installed,
            &candidate,
            &self.selection.package_list.path,
            &self.provenance,
        )
    }
    pub fn report(&self) -> serde_json::Value {
        serde_json::json!({"schemaVersion":1,"scope":"originalStoppedCandidateOrdinaryPayloadOnly",
            "planId":format!("tx-{}",self.plan.digest()),"release":self.provenance,
            "files":self.selection.files.len(),"payloadBytes":self.selection.files.iter().map(|f| f.bytes).sum::<u64>(),
            "readOnly":true,"canExecute":false,"sourceWritersExcluded":false,"transactionFinalized":false})
    }
}

pub(super) fn active_parent(parent: &str) -> bool {
    parent == "usr/lib"
        || ["usr/lib/", "usr/share/"]
            .iter()
            .any(|prefix| parent.strip_prefix(prefix).is_some_and(name))
}

pub(super) fn parent(selection: &OrdinarySelection) -> io::Result<String> {
    let first = selection
        .files
        .first()
        .ok_or_else(|| invalid("active payload missing"))?;
    let (parent, _) = first
        .path
        .rsplit_once('/')
        .ok_or_else(|| invalid("active parent missing"))?;
    if !active_parent(parent)
        || selection
            .files
            .iter()
            .any(|file| file.path.rsplit_once('/').map(|p| p.0) != Some(parent))
    {
        return Err(invalid("active payload parent differs"));
    }
    Ok(parent.into())
}

impl ReleaseBinding {
    /// The native APK lock must remain held by the original coordinator.
    pub(crate) fn verify_original_accounting(&self, plan: &Plan) -> io::Result<()> {
        self.verify_accounting_at(plan, Path::new("/"))
    }

    fn verify_accounting_at(&self, plan: &Plan, root: &Path) -> io::Result<()> {
        plan_digest(plan)?;
        let observed = CandidateState::capture(root)?;
        if observed.observed_hash("lib/apk/db/installed")
            != Some(self.installed_database_sha256.as_str())
        {
            return Err(invalid(
                "original APK installed database differs from file publication",
            ));
        }
        if let Some(expected) = &self.accounting {
            if observed.accounting_sha256() != expected.original_state_sha256 {
                return Err(invalid(
                    "original APK accounting differs from file publication",
                ));
            }
            let path = format!("lib/apk/packages/{}.list", plan.package);
            let (list, _) = Image::read(&open_directory(root)?, &path, FILE_BYTES)?;
            if list.sha256 != expected.original_list_sha256 {
                return Err(invalid(
                    "original APK package list differs from file publication",
                ));
            }
        }
        Ok(())
    }
}
pub(super) fn check_spec(
    image: &Image,
    mode: u32,
    mtime: u64,
    bytes: u64,
    hash: &str,
) -> io::Result<()> {
    if image.mode != mode
        || image.modified != mtime
        || image.nanos != 0
        || image.bytes != bytes
        || image.sha256 != hash
    {
        return Err(invalid(
            "ordinary release differs from authenticated payload",
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "package_file_release_tests.rs"]
mod tests;
