//! Trusted worker workspace assembly, not package authorization or activation.
//! The original parent retains preparation, journal and guardian ownership.
use crate::{
    package_candidate_tree::Observation,
    package_native_lock::NativeApkLock,
    package_workload_handoff::Context,
    package_workspace_mount::{self, Receipt, private::Namespace},
    package_workspace_registry::Registry,
};
use std::{
    fs::File,
    io,
    path::{Component, Path},
};

/// Service-selected existing paths. No provisioning, formatting or environment lookup.
#[derive(Clone, Copy)]
pub struct Paths<'a> {
    pub recovery_catalog: &'a Path,
    pub recovery_images: &'a Path,
    pub recovery_root: &'a Path,
    pub candidate_catalog: &'a Path,
    pub candidate_images: &'a Path,
    pub candidate_root: &'a Path,
}
impl Paths<'_> {
    pub(crate) fn validate(&self) -> io::Result<()> {
        let paths = [
            self.recovery_catalog,
            self.recovery_images,
            self.recovery_root,
            self.candidate_catalog,
            self.candidate_images,
            self.candidate_root,
        ];
        for (index, path) in paths.iter().enumerate() {
            if !path.is_absolute()
                || *path == Path::new("/")
                || path
                    .components()
                    .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
                || path
                    .as_os_str()
                    .as_encoded_bytes()
                    .split(|b| *b == b'/')
                    .any(|part| part == b".")
                || paths[..index]
                    .iter()
                    .any(|other| path.starts_with(other) || other.starts_with(path))
            {
                return Err(io::Error::other(
                    "distinct absolute worker workspace paths required",
                ));
            }
        }
        Ok(())
    }
}

/// Consumed by one run. Namespace membership remains private until process exit.
pub struct Worker<'a> {
    context: &'a Context,
    paths: Paths<'a>,
    namespace: Namespace,
}
pub struct Completed<T> {
    pub value: T,
    pub recovery_mount: Receipt,
    pub candidate_mount: Receipt,
    pub baseline: Observation,
}
impl<'a> Worker<'a> {
    /// Dedicated single-thread process only. An independent parent must retain
    /// the original native preparation lock; contention alone does not prove its owner.
    pub fn enter(context: &'a Context, paths: Paths<'a>) -> io::Result<Self> {
        paths.validate()?;
        context.verify_worker()?;
        context.admit_memory()?;
        if NativeApkLock::acquire()
            .err()
            .is_none_or(|e| e.kind() != io::ErrorKind::WouldBlock)
        {
            return Err(io::Error::other(
                "worker requires retained native preparation lock",
            ));
        }
        Ok(Self {
            context,
            paths,
            namespace: Namespace::enter()?,
        })
    }
    /// Trusted callbacks only. Catalogs/images stay locked through candidate unmount.
    /// Recovery identity is rechecked before releasing either catalog.
    /// Callback errors also stop the original payload before candidate unmount.
    pub fn run<T>(
        mut self,
        operation: impl FnOnce(&File, &Receipt) -> io::Result<T>,
    ) -> io::Result<Completed<T>> {
        self.context.verify_worker()?;
        let digest = self.context.plan().digest();
        let paths = self.paths;
        let mut recovery = Registry::open(paths.recovery_catalog, paths.recovery_images)?;
        recovery.with_recovery_plan(&digest, |recovery_image| {
            let before = package_workspace_mount::verify(recovery_image, paths.recovery_root)?;
            let mut candidate =
                Registry::open_candidate(paths.candidate_catalog, paths.candidate_images)?;
            let result = candidate.with_candidate_plan(&digest, |image| {
                self.namespace.with_candidate_mount(
                    image,
                    paths.candidate_root,
                    false,
                    |root, mounted| {
                        self.context.verify_worker()?;
                        self.context.admit_memory()?;
                        let baseline = self.context.verify_candidate_baseline(root)?;
                        let outcome = operation(image, mounted);
                        // Preserve the callback error only after cleanup and identity
                        // checks succeed. Cleanup errors must never look like completion.
                        self.context.stop_payload()?;
                        self.context.verify_worker()?;
                        outcome.map(|value| (value, mounted.clone(), baseline))
                    },
                )
            });
            let after = package_workspace_mount::verify(recovery_image, paths.recovery_root)?;
            if before != after {
                return Err(io::Error::other("worker recovery mount identity changed"));
            }
            self.context.verify_worker()?;
            let (value, candidate_mount, baseline) = result?;
            Ok(Completed {
                value,
                recovery_mount: after,
                candidate_mount,
                baseline,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn paths(root: &str) -> Paths<'_> {
        Paths {
            recovery_catalog: Path::new("/service/recovery-catalog"),
            recovery_images: Path::new("/disk/recovery-images"),
            recovery_root: Path::new("/work/recovery"),
            candidate_catalog: Path::new("/service/candidate-catalog"),
            candidate_images: Path::new("/disk/candidate-images"),
            candidate_root: Path::new(root),
        }
    }
    #[test]
    fn worker_layout_rejects_relative_ambiguous_and_overlapping_paths() {
        assert!(paths("/work/candidate").validate().is_ok());
        for path in [
            "work/candidate",
            "/",
            "/work/./candidate",
            "/work/../candidate",
            "/work/recovery/child",
            "/service",
            "/disk/candidate-images",
        ] {
            assert!(paths(path).validate().is_err(), "{path}");
        }
    }
}
