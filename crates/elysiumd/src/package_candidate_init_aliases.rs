//! Fixed readonly aliases copied only from original-worker init seals.
//! The profile owns publication; only original policy objects select a body.
use super::{
    init_installed::Bodies,
    init_targets::{Targets, validate_sealed},
};
#[path = "package_candidate_init_relocate.rs"]
mod relocate;
use crate::package_candidate_inputs::ChildMount;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    ffi::CString,
    fs::File,
    io,
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, fs::FileExt},
    },
    path::{Path, PathBuf},
};
pub(crate) const DESTINATION: &str = "/i";
const MAX_FILES: usize = 16;
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileReport {
    pub origin: &'static str,
    pub package: String,
    pub version: String,
    pub path: String,
    pub alias: String,
    pub source_mode: u32,
    pub source_bytes: usize,
    pub source_sha256: String,
    pub recipe: &'static str,
    pub bytes: usize,
    pub sha256: String,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub baseline_sha256: String,
    pub destination: &'static str,
    pub files: Vec<FileReport>,
    pub directories: Vec<String>,
    pub total_bytes: usize,
    pub readonly: bool,
    pub noexec: bool,
    pub can_execute: bool,
}
pub(crate) struct View {
    owner: u32,
    root: PathBuf,
    files: Vec<File>,
    report: Report,
}
fn invalid() -> io::Error {
    io::Error::other("candidate readonly init aliases differ")
}
fn absent(root: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(root.join("i")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(invalid()),
    }
}
fn alias(path: &str, phase: &str) -> io::Result<String> {
    let basename = path.rsplit('/').next().ok_or_else(invalid)?;
    Ok(if path.starts_with("/etc/init.d/") {
        format!("/i/{phase}/{basename}")
    } else {
        format!("/i/{phase}/l/{basename}")
    })
}
fn directories(files: &[FileReport]) -> io::Result<Vec<String>> {
    let mut dirs = BTreeSet::from(["/i".to_string(), "/i/o".into(), "/i/t".into()]);
    let mut paths = BTreeSet::new();
    for file in files {
        if !paths.insert(file.alias.clone()) {
            return Err(invalid());
        }
        let parent = Path::new(&file.alias)
            .parent()
            .and_then(Path::to_str)
            .ok_or_else(invalid)?;
        if !["/i/o", "/i/t", "/i/o/l", "/i/t/l"].contains(&parent) {
            return Err(invalid());
        }
        dirs.insert(parent.into());
    }
    if paths.iter().any(|p| dirs.contains(p)) {
        return Err(invalid());
    }
    Ok(dirs.into_iter().collect())
}
impl View {
    pub(super) fn capture(
        root: &Path,
        plan: &str,
        baseline: &str,
        targets: &Targets,
        installed: &Bodies,
    ) -> io::Result<Self> {
        targets.validate(plan, baseline)?;
        installed.validate(plan, baseline)?;
        if root == Path::new("/")
            || !root.is_absolute()
            || targets.report().files.len() + installed.report().files.len() > MAX_FILES
        {
            return Err(invalid());
        }
        absent(root)?;
        let mut copies = Vec::new();
        let mut files = Vec::new();
        for (file, e) in installed.items() {
            copies.push(file.try_clone()?);
            files.push(FileReport {
                origin: "installedBaseline",
                package: e.package.clone(),
                version: e.version.clone(),
                path: e.path.clone(),
                alias: alias(&e.path, "o")?,
                source_mode: e.mode,
                source_bytes: e.bytes,
                source_sha256: e.sha256.clone(),
                recipe: "identity",
                bytes: e.bytes,
                sha256: e.sha256.clone(),
            });
        }
        for (file, e) in targets.items() {
            copies.push(file.try_clone()?);
            files.push(FileReport {
                origin: "authenticatedTarget",
                package: e.package.clone(),
                version: e.version.clone(),
                path: e.path.clone(),
                alias: alias(&e.path, "t")?,
                source_mode: e.mode,
                source_bytes: e.bytes,
                source_sha256: e.sha256.clone(),
                recipe: "identity",
                bytes: e.bytes,
                sha256: e.sha256.clone(),
            });
        }
        relocate::complete(&files)?;
        for (file, e) in copies.iter_mut().zip(&mut files) {
            let mut raw = vec![0; e.source_bytes];
            file.read_exact_at(&mut raw, 0)?;
            if format!("{:x}", Sha256::digest(&raw)) != e.source_sha256 {
                return Err(invalid());
            }
            let phase = if e.origin == "installedBaseline" {
                "o"
            } else {
                "t"
            };
            let (body, recipe) = relocate::body(&e.package, &e.version, &e.path, phase, &raw)?;
            e.recipe = recipe;
            e.bytes = body.len();
            e.sha256 = format!("{:x}", Sha256::digest(&body));
            *file = super::init_targets::seal_body(&body)?;
        }
        let report = Report {
            scope: "fixedReadonlyInitAndReviewedLibraryAliasPolicyOnly",
            plan_sha256: plan.into(),
            baseline_sha256: baseline.into(),
            destination: DESTINATION,
            total_bytes: files.iter().map(|f| f.bytes).sum(),
            directories: directories(&files)?,
            files,
            readonly: true,
            noexec: true,
            can_execute: false,
        };
        let value = Self {
            owner: std::process::id(),
            root: root.into(),
            files: copies,
            report,
        };
        value.validate(plan, baseline)?;
        Ok(value)
    }
    pub(super) fn report(&self) -> &Report {
        &self.report
    }
    pub(super) fn validate(&self, plan: &str, baseline: &str) -> io::Result<()> {
        if self.owner != std::process::id()
            || self.report.plan_sha256 != plan
            || self.report.baseline_sha256 != baseline
            || self.files.len() != self.report.files.len()
            || self.report.can_execute
            || !self.report.readonly
            || !self.report.noexec
        {
            return Err(invalid());
        }
        for (file, e) in self.files.iter().zip(&self.report.files) {
            validate_sealed(file, e.bytes)?;
        }
        Ok(())
    }
    pub(super) fn apply(&self, profile: &mut serde_json::Value, volume: &Path) -> io::Result<()> {
        self.validate(&self.report.plan_sha256, &self.report.baseline_sha256)?;
        absent(&self.root)?;
        let mounts = profile["mounts"].as_array_mut().ok_or_else(invalid)?;
        if mounts.iter().any(|m| m["destination"] == DESTINATION) {
            return Err(invalid());
        }
        mounts.push(serde_json::json!({"destination":DESTINATION,"source":volume.join("init-bodies"),"type":"bind","options":["bind","ro","nosuid","nodev","noexec"]}));
        if !profile["annotations"]["org.elysium.candidate-init"].is_null() {
            return Err(invalid());
        }
        profile["annotations"]["org.elysium.candidate-init"] =
            serde_json::to_string(&self.report)?.into();
        Ok(())
    }
    pub(super) fn child(&self, volume: &Path) -> io::Result<Child> {
        self.validate(&self.report.plan_sha256, &self.report.baseline_sha256)?;
        let root = volume.join("init-bodies");
        let name = |p: &Path| CString::new(p.as_os_str().as_bytes()).map_err(io::Error::other);
        let mut entries = Vec::new();
        for (file, e) in self.files.iter().zip(&self.report.files) {
            let relative = e.alias.strip_prefix("/i/").ok_or_else(invalid)?;
            let target = name(&root.join(relative))?;
            entries.push((
                ChildMount::new(target.clone(), file.as_raw_fd(), e.bytes as u64),
                target,
            ));
        }
        Ok(Child {
            directories: self
                .report
                .directories
                .iter()
                .map(|d| {
                    let path = if d == "/i" {
                        root.clone()
                    } else {
                        root.join(d.strip_prefix("/i/").ok_or_else(invalid)?)
                    };
                    name(&path)
                })
                .collect::<io::Result<_>>()?,
            entries,
        })
    }
    pub(super) fn select(&self, path: &str, action: &str) -> io::Result<FileReport> {
        self.validate(&self.report.plan_sha256, &self.report.baseline_sha256)?;
        let origin = match action {
            "enable" => "authenticatedTarget",
            "disable" => "installedBaseline",
            _ => return Err(invalid()),
        };
        let path = if path.starts_with("//etc/init.d/") {
            &path[1..]
        } else if path.starts_with("/etc/init.d/") {
            path
        } else {
            return Err(invalid());
        };
        self.report
            .files
            .iter()
            .find(|e| e.path == path && e.origin == origin)
            .cloned()
            .ok_or_else(invalid)
    }
}
pub(crate) struct Child {
    directories: Vec<CString>,
    entries: Vec<(ChildMount, CString)>,
}
impl Child {
    pub(crate) fn count_inodes(
        &self,
        count: &mut crate::package_candidate_runtime::Inodes,
    ) -> io::Result<()> {
        count.directories(self.directories.len())?;
        for (entry, _) in &self.entries {
            entry.count_runtime_file(count)?;
        }
        Ok(())
    }
    pub(crate) fn copy(&self) -> io::Result<()> {
        for dir in &self.directories {
            if unsafe { libc::mkdir(dir.as_ptr(), 0o700) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        for (entry, target) in &self.entries {
            entry.copy()?;
            if unsafe { libc::chmod(target.as_ptr(), 0o400) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        for dir in self.directories.iter().rev() {
            if unsafe { libc::chmod(dir.as_ptr(), 0o500) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        sync::atomic::{AtomicUsize, Ordering},
    };
    const BODY: &[u8] = b"#!/bin/sh /etc/rc.common\nSTART=19\n";
    struct Fixture {
        root: PathBuf,
        targets: Targets,
        installed: Bodies,
    }
    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!(
                "elysium-init-alias-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            fs::create_dir_all(root.join("etc/init.d")).unwrap();
            fs::write(root.join("etc/init.d/demo"), BODY).unwrap();
            fs::set_permissions(
                root.join("etc/init.d/demo"),
                fs::Permissions::from_mode(0o755),
            )
            .unwrap();
            let plan:crate::package_transaction::Plan=serde_json::from_value(serde_json::json!({"action":"remove","package":"demo","beforeFingerprint":"a".repeat(64),"changes":[{"action":"remove","package":"demo","fromVersion":"1-r1","toVersion":null}]})).unwrap();
            let database = format!(
                "P:demo\nV:1-r1\nA:all\nC:X1{}\nf:S\nF:etc/init.d\nR:demo\nZ:Q1{}\n",
                "01".repeat(20),
                STANDARD.encode(&Sha256::digest(BODY)[..20])
            );
            let targets = Targets::capture(&plan, &"b".repeat(64)).unwrap();
            let installed = Bodies::capture(&root, &plan, &"b".repeat(64), &database).unwrap();
            Self {
                root,
                targets,
                installed,
            }
        }
        fn view(&self) -> io::Result<View> {
            View::capture(
                &self.root,
                &self.targets.report().plan_sha256,
                &"b".repeat(64),
                &self.targets,
                &self.installed,
            )
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            for dir in [
                "volume/init-bodies/o",
                "volume/init-bodies/t",
                "volume/init-bodies",
                "volume",
            ] {
                let _ = fs::set_permissions(self.root.join(dir), fs::Permissions::from_mode(0o700));
            }
            fs::remove_dir_all(&self.root).unwrap();
        }
    }
    #[test]
    fn init_aliases_copy_original_seals_and_select_only_transaction_owned_offline_actions() {
        let f = Fixture::new();
        let view = f.view().unwrap();
        let entry = view.select("//etc/init.d/demo", "disable").unwrap();
        assert_eq!(entry.alias, "/i/o/demo");
        assert_eq!(entry.origin, "installedBaseline");
        for (path, action) in [
            ("/etc/init.d/demo", "enable"),
            ("/etc/init.d/demo", "start"),
            ("/etc/init.d/other", "disable"),
            ("///etc/init.d/demo", "disable"),
            ("etc/init.d/demo", "disable"),
        ] {
            assert!(view.select(path, action).is_err());
        }
        fs::write(f.root.join("etc/init.d/demo"), b"changed mutable body").unwrap();
        view.validate(&view.report.plan_sha256, &"b".repeat(64))
            .unwrap();
        let volume = f.root.join("volume");
        fs::create_dir(&volume).unwrap();
        view.child(&volume).unwrap().copy().unwrap();
        assert_eq!(fs::read(volume.join("init-bodies/o/demo")).unwrap(), BODY);
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            fs::metadata(volume.join("init-bodies/o/demo"))
                .unwrap()
                .mode()
                & 0o7777,
            0o400
        );
        assert_eq!(
            fs::metadata(volume.join("init-bodies")).unwrap().mode() & 0o7777,
            0o500
        );
        let mut profile = serde_json::json!({"mounts":[],"annotations":{}});
        view.apply(&mut profile, &volume).unwrap();
        assert_eq!(
            profile["mounts"][0]["options"],
            serde_json::json!(["bind", "ro", "nosuid", "nodev", "noexec"])
        );
        assert!(view.apply(&mut profile, &volume).is_err());
    }
    #[test]
    fn reviewed_mwan3_aliases_require_complete_owned_library_chain_and_safe_directory_shape() {
        let f = Fixture::new();
        let plan:crate::package_transaction::Plan=serde_json::from_value(serde_json::json!({"action":"install","package":"mwan3","beforeFingerprint":"a".repeat(64),"changes":[{"action":"install","package":"mwan3","fromVersion":null,"toVersion":"2.12.0-r3"}]})).unwrap();
        let targets = Targets::capture(&plan, &"b".repeat(64)).unwrap();
        let installed = Bodies::capture(&f.root, &plan, &"b".repeat(64), "").unwrap();
        let view = View::capture(
            &f.root,
            &plan.digest(),
            &"b".repeat(64),
            &targets,
            &installed,
        )
        .unwrap();
        assert_eq!(view.report.files.len(), 3);
        assert_eq!(view.report.directories, ["/i", "/i/o", "/i/t", "/i/t/l"]);
        let init = view.select("/etc/init.d/mwan3", "enable").unwrap();
        assert_eq!(init.source_bytes, 2589);
        assert_ne!(init.sha256, init.source_sha256);
        assert_eq!(init.recipe, relocate::RECIPE);
        assert!(view.select("/lib/mwan3/mwan3.sh", "enable").is_err());
        let mut incomplete = view.report.files.clone();
        incomplete.retain(|e| e.path != "/lib/mwan3/common.sh");
        assert!(relocate::complete(&incomplete).is_err());
        let mut collision = view.report.files.clone();
        collision[0].alias = "/i/t/l".into();
        assert!(directories(&collision).is_err());
        let volume = f.root.join("volume");
        fs::create_dir(&volume).unwrap();
        view.child(&volume).unwrap().copy().unwrap();
        for e in &view.report.files {
            let body = fs::read(
                volume
                    .join("init-bodies")
                    .join(e.alias.strip_prefix("/i/").unwrap()),
            )
            .unwrap();
            assert_eq!(format!("{:x}", Sha256::digest(&body)), e.sha256);
        }
        fs::set_permissions(
            volume.join("init-bodies/t/l"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }
    #[test]
    fn init_aliases_refuse_reserved_paths_or_wrong_original_bindings_before_publication() {
        let f = Fixture::new();
        symlink("/etc", f.root.join("i")).unwrap();
        assert!(f.view().is_err());
        fs::remove_file(f.root.join("i")).unwrap();
        fs::create_dir(f.root.join("i")).unwrap();
        assert!(f.view().is_err());
        fs::remove_dir(f.root.join("i")).unwrap();
        let mut view = f.view().unwrap();
        assert!(view.validate(&"c".repeat(64), &"b".repeat(64)).is_err());
        assert!(
            view.validate(&view.report.plan_sha256, &"c".repeat(64))
                .is_err()
        );
        view.owner = view.owner.wrapping_add(1);
        assert!(view.child(&f.root).is_err());
    }
}
