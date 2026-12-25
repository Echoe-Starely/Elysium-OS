//! Fixed native APK destinations belonging to one original ordinary upgrade.
use super::*;
use std::borrow::Cow;

const PARENTS: [&str; 3] = ["lib/apk/db", "etc/apk", "lib/apk/packages"];

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Accounting {
    package: String,
    parents: Vec<Parent>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Parent {
    identity: Identity,
    mode: u32,
    flags: u32,
}

impl Accounting {
    pub(super) fn rebind_devices(&mut self, device: u64) {
        for parent in &mut self.parents {
            parent.identity.device = device;
        }
    }
    pub(super) fn capture(root: &Path, package: &str) -> io::Result<(Self, Vec<Root>)> {
        let roots = open_parents(root)?;
        let parents = roots
            .iter()
            .map(|r| Parent {
                identity: r.identity,
                mode: r.mode,
                flags: r.flags,
            })
            .collect();
        Ok((
            Self {
                package: package.into(),
                parents,
            },
            roots,
        ))
    }

    pub(super) fn validate(&self, target: Identity) -> io::Result<()> {
        let mut ids = BTreeSet::from([target]);
        if !name(&self.package)
            || self.parents.len() != PARENTS.len()
            || self.parents.iter().any(|p| {
                p.identity.device != target.device
                    || p.identity.inode == 0
                    || !ids.insert(p.identity)
                    || !matches!(p.mode, 0o700 | 0o755)
                    || p.flags & !NOATIME != 0
            })
        {
            return Err(invalid("invalid active APK directory binding"));
        }
        Ok(())
    }

    pub(super) fn open(&self, root: &Path, target: Identity) -> io::Result<Vec<Root>> {
        self.validate(target)?;
        let roots = open_parents(root)?;
        self.verify(&roots)?;
        Ok(roots)
    }

    pub(super) fn verify(&self, roots: &[Root]) -> io::Result<()> {
        if roots.len() != self.parents.len() {
            return Err(invalid("active APK directory count differs"));
        }
        for (root, expected) in roots.iter().zip(&self.parents) {
            root.validate()?;
            if root.identity != expected.identity
                || root.mode != expected.mode
                || root.flags != expected.flags
            {
                return Err(invalid(
                    "active APK directory identity or attributes changed",
                ));
            }
        }
        Ok(())
    }

    fn member(&self, name: &str) -> Option<(usize, String)> {
        let (parent, leaf) = match name {
            "apk-record-installed" => (0, "installed"),
            "apk-record-scripts" => (0, "scripts.tar.gz"),
            "apk-record-triggers" => (0, "triggers"),
            "apk-record-world" => (1, "world"),
            "apk-record-list" => return Some((2, format!("{}.list", self.package))),
            _ => return None,
        };
        Some((parent, leaf.into()))
    }
}

fn open_parents(root: &Path) -> io::Result<Vec<Root>> {
    PARENTS
        .iter()
        .map(|p| Root::open_accounting(&root.join(p)))
        .collect()
}

pub(super) fn installed_root(target: &Path, parent: &str) -> io::Result<PathBuf> {
    if !target.is_absolute() || !target.ends_with(parent) {
        return Err(invalid("active parent differs from installed root"));
    }
    let mut root = target;
    for _ in Path::new(parent).components() {
        root = root
            .parent()
            .ok_or_else(|| invalid("active installed root missing"))?;
    }
    Ok(root.into())
}

pub(super) fn destination<'a>(
    name: &'a str,
    target: &'a Root,
    extra: &'a [Root],
    accounting: Option<&Accounting>,
) -> (&'a Root, Cow<'a, str>) {
    if let Some(accounting) = accounting
        && let Some((index, leaf)) = accounting.member(name)
    {
        return (&extra[index], Cow::Owned(leaf));
    }
    (target, Cow::Borrowed(name))
}

pub(super) fn fresh(
    target: &Root,
    candidate: &Root,
    journal: &Root,
    extra: &[Root],
    accounting: Option<&Accounting>,
    names: &[String],
) -> io::Result<()> {
    let roots: Vec<_> = [target, candidate, journal]
        .into_iter()
        .chain(extra)
        .collect();
    let mut ids = BTreeSet::new();
    for (index, root) in roots.iter().enumerate() {
        if !ids.insert(root.identity)
            || roots[..index]
                .iter()
                .any(|r| root.path.starts_with(&r.path) || r.path.starts_with(&root.path))
        {
            return Err(invalid("overlapping publication roots"));
        }
    }
    if !journal.names()?.is_empty() {
        return Err(invalid("publication journal is not fresh"));
    }
    for root in std::iter::once(target).chain(extra) {
        let entries = root.names()?;
        let added = names
            .iter()
            .filter(|n| destination(n, target, extra, accounting).0.identity == root.identity)
            .count();
        if entries.iter().any(|n| n.starts_with(PREFIX))
            || entries.len() + added > root.entry_limit()
        {
            return Err(invalid("publication roots are not fresh"));
        }
    }
    Ok(())
}

impl Publication {
    pub(crate) fn verify_finalizable(&self, after: bool) -> io::Result<()> {
        if self.manifest.active_accounting.is_none()
            || !(if after {
                matches!(self.state.phase, Phase::Applied | Phase::Committed)
            } else {
                self.state.phase == Phase::Restored
            })
        {
            return Err(invalid("active joint file selection is not finalizable"));
        }
        self.verify(
            after,
            matches!(self.state.phase, Phase::Committed | Phase::Restored),
        )
    }

    pub(crate) fn live_application(&self) -> bool {
        self.live_applied && self.state.phase == Phase::Applied
    }

    /// The caller holds the original store and has durably verified Succeeded.
    pub(crate) fn commit_terminal(
        &mut self,
        terminal: &crate::package_transaction::Record,
    ) -> io::Result<()> {
        if terminal.state != crate::package_transaction::State::Succeeded
            || terminal.plan.digest() != self.manifest.plan_sha256
        {
            return Err(invalid("original successful decision required"));
        }
        self.verify_finalizable(true)?;
        if self.state.phase == Phase::Applied {
            self.advance(Phase::Committed)?;
        }
        self.live_applied = false;
        self.cleanup(true)
    }

    pub(crate) fn selected_release(&self, after: bool) -> io::Result<String> {
        if after {
            Ok(self
                .manifest
                .release
                .as_ref()
                .ok_or_else(|| invalid("active source missing"))?
                .artifact_sha256
                .clone())
        } else {
            Ok("original".into())
        }
    }
    pub(crate) fn apply_active(
        &mut self,
        adapter: &mut impl crate::package_activation::Service,
    ) -> io::Result<Report> {
        match self.apply_active_outcome(adapter)? {
            crate::package_activation::Outcome::Activated => self.report(),
            crate::package_activation::Outcome::RolledBack { cause } => Err(invalid(cause)),
        }
    }

    pub(crate) fn apply_active_outcome(
        &mut self,
        adapter: &mut impl crate::package_activation::Service,
    ) -> io::Result<crate::package_activation::Outcome> {
        let candidate = self
            .manifest
            .release
            .as_ref()
            .ok_or_else(|| invalid("active source missing"))?
            .artifact_sha256
            .clone();
        let result = (|| {
            self.apply()?;
            adapter.start(&candidate)?;
            adapter.check_health(&candidate)?;
            adapter.sync_switch(&candidate)?;
            adapter.check_health(&candidate)?;
            self.verify(true, false)?;
            self.report()
        })();
        if let Err(error) = result {
            adapter.stop()?;
            self.restore()?;
            adapter.start("original")?;
            adapter.check_health("original")?;
            self.verify(false, true)?;
            return Ok(crate::package_activation::Outcome::RolledBack {
                cause: error.to_string(),
            });
        }
        Ok(crate::package_activation::Outcome::Activated)
    }

    pub(crate) fn verify_restored(&self) -> io::Result<()> {
        if self.state.phase != Phase::Restored {
            return Err(invalid("original file restoration is incomplete"));
        }
        self.verify(false, true)
    }
    pub(super) fn location(&self, index: usize) -> (&Root, Cow<'_, str>) {
        destination(
            &self.manifest.members[index].name,
            &self.target,
            &self.extra_targets,
            self.manifest.active_accounting.as_ref(),
        )
    }

    pub(crate) fn verify_restore_accounting(&self, plan: &Plan) -> io::Result<()> {
        if self.manifest.active_accounting.is_some() {
            for (index, member) in self.manifest.members.iter().enumerate() {
                if joint::accounting_slot(&member.name) {
                    self.orientation(index, self.state.phase == Phase::Restored)
                        .map_err(|e| {
                            invalid(format!(
                                "active APK accounting differs from file publication: {e}"
                            ))
                        })?;
                }
            }
            return Ok(());
        }
        self.manifest
            .release
            .as_ref()
            .ok_or_else(|| invalid("file publication source missing"))?
            .verify_original_accounting(plan)
    }

    pub(super) fn verify_active_recovery_scope(&self, plan: &Plan) -> io::Result<()> {
        let Some(accounting) = &self.manifest.active_accounting else {
            return Ok(());
        };
        if accounting.package != plan.package {
            return Err(invalid("active APK package differs from original plan"));
        }
        let index = self
            .manifest
            .members
            .iter()
            .position(|m| m.name == "apk-record-installed")
            .ok_or_else(|| invalid("active original database missing"))?;
        let member = &self.manifest.members[index];
        let (root, leaf) = self.location(index);
        let (image, bytes) =
            Image::read(&root.file, &leaf, self.manifest.file_limit(&member.name))?;
        let committed = self.state.phase == Phase::Committed;
        let bytes = if image == member.before && !committed {
            bytes
        } else if image == member.after {
            if committed {
                bytes
            } else {
                let (image, bytes) = Image::read(
                    &root.file,
                    &self.manifest.temporary(index),
                    self.manifest.file_limit(&member.name),
                )?;
                if image != member.before {
                    return Err(invalid("active original database inode differs"));
                }
                bytes
            }
        } else {
            return Err(invalid(
                "active installed database changed outside publication",
            ));
        };
        let text = String::from_utf8(bytes).map_err(invalid)?;
        let selection = if committed {
            crate::package_candidate_script_policy::OrdinarySelection::capture_committed(
                plan, &text,
            )?
        } else {
            crate::package_candidate_script_policy::OrdinarySelection::capture(plan, &text)?
        };
        let source = self
            .manifest
            .release
            .as_ref()
            .ok_or_else(|| invalid("active source missing"))?;
        let expected_database = if committed {
            &source.candidate_database_sha256
        } else {
            &source.installed_database_sha256
        };
        if *expected_database != selection.database_sha256
            || source.artifact_sha256 != selection.artifact_sha256
            || self
                .manifest
                .active_parent
                .as_ref()
                .map(|p| p.path.as_str())
                != Some(release::parent(&selection)?.as_str())
        {
            return Err(invalid(
                "active recovered selection differs from signed source",
            ));
        }
        let payload: Vec<_> = self
            .manifest
            .members
            .iter()
            .filter(|m| !joint::accounting_slot(&m.name))
            .collect();
        if payload.len() != selection.files.len() {
            return Err(invalid("active recovered payload count differs"));
        }
        for spec in &selection.files {
            let member = payload
                .iter()
                .find(|m| spec.path.rsplit('/').next() == Some(m.name.as_str()))
                .ok_or_else(|| invalid("active recovered payload member differs"))?;
            release::check_spec(
                &member.after,
                spec.mode,
                spec.mtime,
                spec.bytes,
                &spec.sha256,
            )?;
        }
        Ok(())
    }
}
