//! Read-only per-file predicate owned by a freshly prepared script Policy.
//! Does not find/stop processes or authorize execution. Callers must bind the
//! actual APK child and interpreter, and prevent execution until it succeeds.
use super::{Hook, MAX_SCRIPT, Policy};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, MetadataExt},
    },
};

const SEALS: i32 = libc::F_SEAL_SEAL
    | libc::F_SEAL_SHRINK
    | libc::F_SEAL_GROW
    | libc::F_SEAL_WRITE
    | libc::F_SEAL_FUTURE_WRITE
    | libc::F_SEAL_EXEC;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedScriptFile {
    pub scope: &'static str,
    pub plan_sha256: String,
    pub expected: Hook,
    pub device: u64,
    pub inode: u64,
    pub seals: i32,
    pub can_execute: bool,
}
fn invalid() -> io::Error {
    io::Error::other("script memfd does not match prepared body policy")
}
fn label(h: &Hook) -> String {
    format!(
        "/memfd:lib/apk/exec/{}-{}.{} (deleted)",
        h.package, h.version, h.hook
    )
}
fn stamp(m: &std::fs::Metadata) -> (u64, u64, u64, u32, u32, u32, i64, i64, i64, i64) {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.mode(),
        m.uid(),
        m.gid(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
impl Policy {
    /// Check a held, actual script descriptor against this opaque policy's
    /// installed or authenticated target identities. No caller-supplied hashes
    /// or parsed report can create a Policy. This is not an execution permit.
    pub fn check_script_memfd(
        &self,
        file: &File,
        package: &str,
        kind: &str,
    ) -> io::Result<VerifiedScriptFile> {
        let mut identities = BTreeMap::<String, &Hook>::new();
        for h in self
            .report
            .installed
            .affected_hooks
            .iter()
            .chain(&self.report.installed.trigger_hooks)
            .chain(&self.report.target_hooks)
        {
            if h.bytes > MAX_SCRIPT
                || h.sha256.len() != 64
                || !h
                    .sha256
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                || !super::HOOKS.contains(&h.hook.as_str())
                || [&h.package, &h.version].into_iter().any(|s| {
                    s.is_empty()
                        || s.len() > 255
                        || s.bytes()
                            .any(|c| !c.is_ascii_alphanumeric() && !b"._+~-".contains(&c))
                })
            {
                return Err(invalid());
            }
            if let Some(old) = identities.insert(label(h), h)
                && (old.bytes != h.bytes || old.sha256 != h.sha256 || old.origin != h.origin)
            {
                return Err(invalid());
            }
        }
        let actual = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
        let h = identities
            .get(actual.to_str().ok_or_else(invalid)?)
            .ok_or_else(invalid)?;
        if h.package != package || h.hook != kind {
            return Err(invalid());
        }
        let before = file.metadata()?;
        if !before.is_file()
            || before.nlink() != 0
            || before.len() != h.bytes as u64
            || before.mode() & 0o7111 != 0o111
            || unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) } != SEALS
        {
            return Err(invalid());
        }
        let mut bytes = vec![0; h.bytes];
        file.read_exact_at(&mut bytes, 0)?;
        if format!("{:x}", Sha256::digest(&bytes)) != h.sha256
            || stamp(&before) != stamp(&file.metadata()?)
            || unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) } != SEALS
        {
            return Err(invalid());
        }
        Ok(VerifiedScriptFile {
            scope: "preparedScriptBodyOnly",
            plan_sha256: self.report.plan_sha256.clone(),
            expected: (*h).clone(),
            device: before.dev(),
            inode: before.ino(),
            seals: SEALS,
            can_execute: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        package_artifacts::Artifact, package_footprint::Footprint, package_transaction::Plan,
    };
    use std::{ffi::CString, io::Write, os::fd::FromRawFd};
    const OLD: &[u8] = b"#!/bin/sh\necho old\n";
    const NEW: &[u8] = b"#!/bin/sh\necho new\n";
    const TRIGGER: &[u8] = b"#!/bin/sh\necho trigger\n";
    fn policy() -> Policy {
        let plan:Plan=serde_json::from_value(serde_json::json!({"action":"upgrade","package":"demo","beforeFingerprint":"a".repeat(64),"changes":[{"action":"upgrade","package":"demo","fromVersion":"1-r1","toVersion":"2-r1"}]})).unwrap();
        let db = format!(
            "P:demo\nV:1-r1\nA:all\nC:X1{}\n\nP:observer\nV:3-r1\nA:all\nC:X1{}\n",
            "01".repeat(20),
            "02".repeat(20)
        );
        let mut tar = tar::Builder::new(vec![]);
        for (name, body) in [
            (format!("demo-1-r1.X1{}.pre-upgrade", "01".repeat(20)), OLD),
            (
                format!("observer-3-r1.X1{}.trigger", "02".repeat(20)),
                TRIGGER,
            ),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            tar.append_data(&mut header, name, body).unwrap();
        }
        let mut gzip = flate2::write::GzEncoder::new(vec![], flate2::Compression::default());
        gzip.write_all(&tar.into_inner().unwrap()).unwrap();
        let installed = super::super::inspect_installed(
            &plan,
            &db,
            &gzip.finish().unwrap(),
            &format!("X1{} /etc/*\n", "02".repeat(20)),
        )
        .unwrap();
        let mut targets = Footprint::new();
        let artifact = Artifact {
            name: "demo".into(),
            version: "2-r1".into(),
            filename: "demo.apk".into(),
            bytes: 1,
            sha256: "b".repeat(64),
        };
        targets.add(&artifact,&serde_json::json!({"info":{"name":"demo","version":"2-r1","installed-size":0},"paths":[],"scripts":{"post-upgrade":std::str::from_utf8(NEW).unwrap()}}).to_string()).unwrap();
        Policy::new(&plan, installed, &targets.packages, vec![]).unwrap()
    }
    fn file(name: &str, body: &[u8], seals: i32, flags: u32) -> File {
        let name = CString::new(name).unwrap();
        let fd = unsafe {
            libc::memfd_create(
                name.as_ptr(),
                flags | libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        assert!(fd >= 0);
        let mut f = unsafe { File::from_raw_fd(fd) };
        f.write_all(body).unwrap();
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) }, 0);
        f
    }
    #[test]
    fn checks_old_target_and_outside_plan_trigger_without_moving_offset_or_granting_execution() {
        let policy = policy();
        for (name, pkg, kind, body, origin) in [
            (
                "lib/apk/exec/demo-1-r1.pre-upgrade",
                "demo",
                "pre-upgrade",
                OLD,
                "installed",
            ),
            (
                "lib/apk/exec/demo-2-r1.post-upgrade",
                "demo",
                "post-upgrade",
                NEW,
                "authenticatedTarget",
            ),
            (
                "lib/apk/exec/observer-3-r1.trigger",
                "observer",
                "trigger",
                TRIGGER,
                "installed",
            ),
        ] {
            let f = file(name, body, SEALS, libc::MFD_EXEC);
            let position = unsafe { libc::lseek(f.as_raw_fd(), 0, libc::SEEK_CUR) };
            let verified = policy.check_script_memfd(&f, pkg, kind).unwrap();
            assert_eq!(verified.expected.origin, origin);
            assert_eq!(verified.expected.bytes, body.len());
            assert_eq!(verified.plan_sha256, policy.report.plan_sha256);
            assert!(!verified.can_execute);
            assert_eq!(verified.seals, 63);
            assert_eq!(verified.inode, f.metadata().unwrap().ino());
            assert_eq!(
                unsafe { libc::lseek(f.as_raw_fd(), 0, libc::SEEK_CUR) },
                position
            );
            assert_eq!(
                f.write_at(b"bad", 0).unwrap_err().raw_os_error(),
                Some(libc::EPERM)
            );
        }
    }
    #[test]
    fn rejects_wrong_body_version_name_environment_and_each_missing_seal() {
        let policy = policy();
        for (name, pkg, kind, body, seals) in [
            (
                "lib/apk/exec/demo-2-r1.post-upgrade",
                "demo",
                "post-upgrade",
                OLD,
                SEALS,
            ),
            (
                "lib/apk/exec/demo-3-r1.post-upgrade",
                "demo",
                "post-upgrade",
                NEW,
                SEALS,
            ),
            ("demo-2-r1.post-upgrade", "demo", "post-upgrade", NEW, SEALS),
            (
                "lib/apk/exec/demo-2-r1.post-upgrade",
                "other",
                "post-upgrade",
                NEW,
                SEALS,
            ),
            (
                "lib/apk/exec/demo-2-r1.post-upgrade",
                "demo",
                "pre-upgrade",
                NEW,
                SEALS,
            ),
            (
                "lib/apk/exec/demo-2-r1.post-upgrade",
                "demo",
                "post-upgrade",
                b"short".as_slice(),
                SEALS,
            ),
        ] {
            assert!(
                policy
                    .check_script_memfd(&file(name, body, seals, libc::MFD_EXEC), pkg, kind)
                    .is_err()
            );
        }
        // F_SEAL_EXEC implicitly adds WRITE/GROW/SHRINK/FUTURE_WRITE to an
        // executable inode. Omit EXEC as well to create each genuinely weak set.
        for bit in [1, 2, 4, 8, 16, 32] {
            let seals = SEALS & !bit & !libc::F_SEAL_EXEC;
            assert!(
                policy
                    .check_script_memfd(
                        &file(
                            "lib/apk/exec/demo-2-r1.post-upgrade",
                            NEW,
                            seals,
                            libc::MFD_EXEC
                        ),
                        "demo",
                        "post-upgrade"
                    )
                    .is_err()
            );
        }
        assert!(
            policy
                .check_script_memfd(
                    &file(
                        "lib/apk/exec/demo-2-r1.post-upgrade",
                        NEW,
                        SEALS,
                        libc::MFD_NOEXEC_SEAL
                    ),
                    "demo",
                    "post-upgrade"
                )
                .is_err()
        );
    }
    #[test]
    fn refuses_path_files_unregistered_triggers_and_conflicting_policy_identities() {
        let mut policy = policy();
        assert!(
            policy
                .check_script_memfd(
                    &File::open("/proc/self/exe").unwrap(),
                    "demo",
                    "post-upgrade"
                )
                .is_err()
        );
        let f = file(
            "lib/apk/exec/observer-3-r1.trigger",
            TRIGGER,
            SEALS,
            libc::MFD_EXEC,
        );
        policy.report.installed.trigger_hooks.clear();
        assert!(
            policy
                .check_script_memfd(&f, "observer", "trigger")
                .is_err()
        );
        let mut duplicate = policy.report.target_hooks[0].clone();
        duplicate.sha256 = "c".repeat(64);
        policy.report.target_hooks.push(duplicate);
        let f = file(
            "lib/apk/exec/demo-2-r1.post-upgrade",
            NEW,
            SEALS,
            libc::MFD_EXEC,
        );
        assert!(
            policy
                .check_script_memfd(&f, "demo", "post-upgrade")
                .is_err()
        );
    }
}
