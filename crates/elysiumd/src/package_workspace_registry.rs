//! Private persistent allocation catalog. No execution, mount, or garbage collection.
use crate::{
    package_transaction::{Plan, fingerprint},
    package_transaction_store::directory,
    package_workspace_image::{Receipt, ReservedImage, ext4, raw_file, read_private},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs::{self, File},
    io::{self, Write},
    os::fd::AsRawFd,
    path::Path,
};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Entry {
    schema_version: u8,
    reservation_id: String,
    manifest_sha256: String,
    bytes: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Role {
    Recovery,
    Candidate,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Identity {
    schema_version: u8,
    registry_id: String,
    role: Role,
}
fn read_registry_identity(dir: &File) -> io::Result<Identity> {
    let identity: Identity =
        serde_json::from_slice(&read_private(dir, c"registry.json")?).map_err(io::Error::other)?;
    if identity.schema_version != 1 || !fingerprint(&identity.registry_id) {
        return Err(invalid("invalid workspace registry identity"));
    }
    Ok(identity)
}

pub struct Registry {
    catalog: File,
    images: File,
    poisoned: bool,
    identity: Identity,
}
fn invalid(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Assignment {
    pub schema_version: u8,
    pub plan_sha256: String,
    pub reservation_id: String,
    pub manifest_sha256: String,
    pub bytes: u64,
}
#[derive(PartialEq, Eq)]
struct Snapshot {
    entries: BTreeMap<String, Entry>,
    assignments: BTreeMap<String, Assignment>,
}
fn names(
    dir: &File,
    prefix: &str,
    suffix: &str,
    allow_assignments: bool,
) -> io::Result<Vec<String>> {
    let mut result = Vec::new();
    let mut count = 0;
    for entry in fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))? {
        let name = entry?
            .file_name()
            .into_string()
            .map_err(|_| invalid("invalid catalog name"))?;
        count += 1;
        if count > if allow_assignments { 513 } else { 257 } {
            return Err(invalid("oversized workspace catalog"));
        }
        if name == "registry.json" {
            continue;
        }
        let matched = name
            .strip_prefix(prefix)
            .and_then(|n| n.strip_suffix(suffix));
        if let Some(id) = matched {
            if !fingerprint(id) || result.len() >= 256 {
                return Err(invalid("invalid catalog identity"));
            }
            result.push(id.into());
        } else if !allow_assignments
            || !["ws-", "tx-"].iter().any(|p| {
                name.strip_prefix(p)
                    .and_then(|n| n.strip_suffix(".json"))
                    .is_some_and(fingerprint)
            })
        {
            return Err(invalid("unknown workspace entry"));
        }
    }
    result.sort();
    Ok(result)
}
fn publish(dir: &File, name: &str, bytes: &[u8]) -> io::Result<()> {
    let name = CString::new(name).map_err(io::Error::other)?;
    let mut pending = raw_file(unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c".pending".as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    })?;
    pending.write_all(bytes)?;
    pending.sync_all()?;
    if unsafe {
        libc::linkat(
            dir.as_raw_fd(),
            c".pending".as_ptr(),
            dir.as_raw_fd(),
            name.as_ptr(),
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    dir.sync_all()?;
    if unsafe { libc::unlinkat(dir.as_raw_fd(), c".pending".as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    dir.sync_all()
}
impl Registry {
    /// Both roots must be fresh private directories under provisioned service parents.
    pub fn initialize(catalog: &Path, images: &Path) -> io::Result<Self> {
        Self::load(catalog, images, true, Role::Recovery)
    }
    pub fn open(catalog: &Path, images: &Path) -> io::Result<Self> {
        Self::load(catalog, images, false, Role::Recovery)
    }
    pub fn initialize_candidate(catalog: &Path, images: &Path) -> io::Result<Self> {
        Self::load(catalog, images, true, Role::Candidate)
    }
    pub fn open_candidate(catalog: &Path, images: &Path) -> io::Result<Self> {
        Self::load(catalog, images, false, Role::Candidate)
    }
    fn load(catalog: &Path, images: &Path, create: bool, role: Role) -> io::Result<Self> {
        let catalog = directory(catalog, create)?;
        let images = directory(images, create)?;
        ext4(&catalog)?;
        ext4(&images)?;
        if create {
            use crate::auth::SecureRandom;
            let mut random = [0; 32];
            crate::auth::SystemSecureRandom.fill(&mut random)?;
            let identity = Identity {
                schema_version: 1,
                registry_id: random.iter().map(|b| format!("{b:02x}")).collect(),
                role,
            };
            let bytes = serde_json::to_vec(&identity).map_err(io::Error::other)?;
            // Partial pair publication is never repaired or adopted implicitly.
            publish(&catalog, "registry.json", &bytes)?;
            publish(&images, "registry.json", &bytes)?;
        }
        let identity = read_registry_identity(&catalog)?;
        if identity.role != role || read_registry_identity(&images)? != identity {
            return Err(invalid("workspace role or root pair mismatch"));
        }
        let value = Self {
            catalog,
            images,
            poisoned: false,
            identity,
        };
        value.scan()?;
        Ok(value)
    }
    pub fn role(&self) -> Role {
        self.identity.role
    }
    /// Original configured roots only. Volume observations never authorize a
    /// write; the paired allocator reobserves under these retained locks.
    pub(crate) fn allocation_volumes(
        &self,
        catalog: &Path,
        images: &Path,
        plan: Option<&str>,
    ) -> io::Result<[crate::package_transaction_budget::Volume; 2]> {
        use std::os::unix::fs::MetadataExt;
        let snapshot = self.scan()?;
        if plan.is_some_and(|digest| {
            snapshot.assignments.contains_key(digest) || snapshot.entries.len() >= 256
        }) {
            return Err(invalid("workspace plan assigned or catalog full"));
        }
        for (path, original) in [(catalog, &self.catalog), (images, &self.images)] {
            let named = crate::package_candidate_resources::open_directory(path)?;
            let before = original.metadata()?;
            let after = named.metadata()?;
            if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
                return Err(invalid("configured workspace root changed"));
            }
        }
        [&self.catalog, &self.images]
            .map(|file| crate::package_transaction_budget::observe(file).map_err(invalid))
            .into_iter()
            .collect::<io::Result<Vec<_>>>()?
            .try_into()
            .map_err(|_| invalid("workspace volume observations missing"))
    }
    fn with_role_plan<T>(
        &mut self,
        role: Role,
        plan: &str,
        operation: impl FnOnce(&File) -> io::Result<T>,
    ) -> io::Result<T> {
        if self.identity.role != role {
            self.poisoned = true;
            return Err(invalid("workspace role does not permit operation"));
        }
        self.with_plan(plan, operation)
    }
    pub fn with_recovery_plan<T>(
        &mut self,
        plan: &str,
        operation: impl FnOnce(&File) -> io::Result<T>,
    ) -> io::Result<T> {
        self.with_role_plan(Role::Recovery, plan, operation)
    }
    pub fn with_candidate_plan<T>(
        &mut self,
        plan: &str,
        operation: impl FnOnce(&File) -> io::Result<T>,
    ) -> io::Result<T> {
        self.with_role_plan(Role::Candidate, plan, operation)
    }
    fn scan(&self) -> io::Result<Snapshot> {
        if self.poisoned {
            return Err(invalid("workspace catalog requires reopen"));
        }
        ext4(&self.catalog)?;
        ext4(&self.images)?;
        if read_registry_identity(&self.catalog)? != self.identity
            || read_registry_identity(&self.images)? != self.identity
        {
            return Err(invalid("workspace registry identity changed"));
        }
        let ids = names(&self.catalog, "ws-", ".json", true)?;
        if ids != names(&self.images, "ws-", "", false)? {
            return Err(invalid("orphan or missing workspace"));
        }
        let mut entries = BTreeMap::new();
        for id in ids {
            let name = CString::new(format!("ws-{id}.json")).map_err(io::Error::other)?;
            let entry: Entry = serde_json::from_slice(&read_private(&self.catalog, &name)?)
                .map_err(io::Error::other)?;
            if entry.schema_version != 1
                || entry.reservation_id != id
                || !fingerprint(&entry.manifest_sha256)
            {
                return Err(invalid("invalid workspace catalog identity"));
            }
            let image = self.image(&entry)?;
            image.verify_location(&self.images, &format!("ws-{id}"))?;
            entries.insert(id, entry);
        }
        let mut assignments = BTreeMap::new();
        let mut claimed = BTreeSet::new();
        for plan in names(&self.catalog, "tx-", ".json", true)? {
            let name = CString::new(format!("tx-{plan}.json")).map_err(io::Error::other)?;
            let binding: Assignment = serde_json::from_slice(&read_private(&self.catalog, &name)?)
                .map_err(io::Error::other)?;
            let entry = entries
                .get(&binding.reservation_id)
                .ok_or_else(|| invalid("assigned workspace missing"))?;
            if binding.schema_version != 1
                || binding.plan_sha256 != plan
                || binding.manifest_sha256 != entry.manifest_sha256
                || binding.bytes != entry.bytes
                || !claimed.insert(binding.reservation_id.clone())
            {
                return Err(invalid("invalid or duplicate workspace assignment"));
            }
            assignments.insert(plan, binding);
        }
        Ok(Snapshot {
            entries,
            assignments,
        })
    }
    fn image(&self, entry: &Entry) -> io::Result<ReservedImage> {
        let image = ReservedImage::open_at(
            &self.images,
            &format!("ws-{}", entry.reservation_id),
            &entry.manifest_sha256,
            &entry.reservation_id,
        )?;
        if image.receipt()?.bytes != entry.bytes {
            return Err(invalid("catalog allocation size mismatch"));
        }
        Ok(image)
    }
    pub fn inspect(&mut self) -> io::Result<Vec<Receipt>> {
        let result: io::Result<Vec<Receipt>> = (|| {
            self.scan()?
                .entries
                .values()
                .map(|entry| self.image(entry)?.receipt())
                .collect()
        })();
        result.inspect_err(|_| self.poisoned = true)
    }
    /// ID is generated by the trusted service, never supplied by an HTTP client.
    /// Partial publication is deliberately retained and blocks the next open.
    pub fn provision(&mut self, reservation_id: &str, bytes: u64) -> io::Result<Receipt> {
        let result = (|| {
            let before = self.scan()?;
            if !fingerprint(reservation_id)
                || before.entries.len() >= 256
                || before.entries.contains_key(reservation_id)
            {
                return Err(invalid("invalid or duplicate workspace request"));
            }
            let volume =
                crate::package_transaction_budget::observe(&self.catalog).map_err(invalid)?;
            if volume.available_bytes
                < crate::package_artifacts::FREE_FLOOR + 4 * volume.allocation_unit
                || volume.available_inodes < 132
            {
                return Err(invalid("insufficient catalog space"));
            }
            let image = ReservedImage::create_at(
                &self.images,
                &format!("ws-{reservation_id}"),
                bytes,
                reservation_id,
            )?;
            let receipt = image.receipt()?;
            let entry = Entry {
                schema_version: 1,
                reservation_id: reservation_id.into(),
                manifest_sha256: receipt.manifest_sha256.clone(),
                bytes,
            };
            publish(
                &self.catalog,
                &format!("ws-{reservation_id}.json"),
                &serde_json::to_vec(&entry).map_err(io::Error::other)?,
            )?;
            image.verify_location(&self.images, &format!("ws-{reservation_id}"))?;
            drop(image);
            let mut expected = before;
            expected.entries.insert(reservation_id.into(), entry);
            if self.scan()? != expected {
                return Err(invalid("catalog changed during allocation"));
            }
            Ok(receipt)
        })();
        result.inspect_err(|_| self.poisoned = true)
    }
    /// Immutable service-owned association; no package execution authorization.
    pub fn assign(&mut self, id: &str, plan: &Plan) -> io::Result<Assignment> {
        let result = (|| {
            plan.validate().map_err(invalid)?;
            let mut before = self.scan()?;
            let digest = plan.digest();
            if before.assignments.contains_key(&digest)
                || before.assignments.values().any(|a| a.reservation_id == id)
            {
                return Err(invalid("workspace or plan already assigned"));
            }
            let entry = before
                .entries
                .get(id)
                .ok_or_else(|| invalid("workspace not registered"))?;
            let binding = Assignment {
                schema_version: 1,
                plan_sha256: digest.clone(),
                reservation_id: id.into(),
                manifest_sha256: entry.manifest_sha256.clone(),
                bytes: entry.bytes,
            };
            let volume =
                crate::package_transaction_budget::observe(&self.catalog).map_err(invalid)?;
            if volume.available_bytes
                < crate::package_artifacts::FREE_FLOOR + 4 * volume.allocation_unit
                || volume.available_inodes < 132
            {
                return Err(invalid("insufficient assignment space"));
            }
            publish(
                &self.catalog,
                &format!("tx-{digest}.json"),
                &serde_json::to_vec(&binding).map_err(io::Error::other)?,
            )?;
            before.assignments.insert(digest, binding.clone());
            if self.scan()? != before {
                return Err(invalid("catalog changed during assignment"));
            }
            Ok(binding)
        })();
        result.inspect_err(|_| self.poisoned = true)
    }
    pub fn assignment(&mut self, plan: &str) -> io::Result<Assignment> {
        let result = self.scan().and_then(|snapshot| {
            snapshot
                .assignments
                .get(plan)
                .cloned()
                .ok_or_else(|| invalid("plan has no workspace"))
        });
        result.inspect_err(|_| self.poisoned = true)
    }
    pub fn with_plan<T>(
        &mut self,
        plan: &str,
        operation: impl FnOnce(&File) -> io::Result<T>,
    ) -> io::Result<T> {
        let result = (|| {
            let before = self.scan()?;
            let binding = before
                .assignments
                .get(plan)
                .ok_or_else(|| invalid("plan has no workspace"))?;
            let result = self.with_image(&binding.reservation_id, operation)?;
            if self.scan()? != before {
                return Err(invalid("assignment changed during operation"));
            }
            Ok(result)
        })();
        result.inspect_err(|_| self.poisoned = true)
    }
    /// All roots stay locked. Callback is trusted internal code, not a sandbox.
    pub fn with_image<T>(
        &mut self,
        id: &str,
        operation: impl FnOnce(&File) -> io::Result<T>,
    ) -> io::Result<T> {
        let result = (|| {
            let before = self.scan()?;
            let entry = before
                .entries
                .get(id)
                .ok_or_else(|| invalid("workspace not registered"))?;
            let mut image = self.image(entry)?;
            let result = image.with_image(operation)?;
            image.verify_location(&self.images, &format!("ws-{id}"))?;
            drop(image);
            if self.scan()? != before {
                return Err(invalid("catalog changed during operation"));
            }
            Ok(result)
        })();
        result.inspect_err(|_| self.poisoned = true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{FileExt, PermissionsExt, symlink},
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };
    const SIZE: u64 = 32 * 1024 * 1024;
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let base = std::env::var_os("ELYSIUM_BACKUP_TEST_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let path = base.join(format!(
                "workspace-registry-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
        fn catalog(&self) -> PathBuf {
            self.0.join("catalog")
        }
        fn images(&self) -> PathBuf {
            self.0.join("images")
        }
        fn create(&self) -> Registry {
            Registry::initialize(&self.catalog(), &self.images()).unwrap()
        }
        fn open(&self) -> io::Result<Registry> {
            Registry::open(&self.catalog(), &self.images())
        }
        fn entry(&self) -> PathBuf {
            self.catalog().join(format!("ws-{}.json", "a".repeat(64)))
        }
        fn image(&self) -> PathBuf {
            self.images().join(format!("ws-{}", "a".repeat(64)))
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn plan(name: &str) -> Plan {
        Plan {
            action: crate::package_preflight::Action::Install,
            package: name.into(),
            before_fingerprint: "d".repeat(64),
            changes: vec![crate::package_transaction::PlannedChange {
                action: crate::package_transaction::ChangeAction::Install,
                package: name.into(),
                from_version: None,
                to_version: Some("1-r0".into()),
            }],
        }
    }
    #[test]
    fn roles_persist_and_wrong_role_never_enters_callback() {
        for candidate in [false, true] {
            let f = Fixture::new();
            let mut r = if candidate {
                Registry::initialize_candidate(&f.catalog(), &f.images()).unwrap()
            } else {
                f.create()
            };
            let expected = if candidate {
                Role::Candidate
            } else {
                Role::Recovery
            };
            assert_eq!(r.role(), expected);
            let id = "a".repeat(64);
            let p = plan("sample");
            r.provision(&id, SIZE).unwrap();
            r.assign(&id, &p).unwrap();
            if candidate {
                r.with_candidate_plan(&p.digest(), |file| file.write_all_at(b"role", 0))
                    .unwrap();
            } else {
                r.with_recovery_plan(&p.digest(), |file| file.write_all_at(b"role", 0))
                    .unwrap();
            }
            drop(r);
            let wrong = if candidate {
                f.open()
            } else {
                Registry::open_candidate(&f.catalog(), &f.images())
            };
            assert!(wrong.is_err());
            let mut r = if candidate {
                Registry::open_candidate(&f.catalog(), &f.images()).unwrap()
            } else {
                f.open().unwrap()
            };
            assert_eq!(r.role(), expected);
            let mut called = false;
            let callback = |_: &File| {
                called = true;
                Ok(())
            };
            let result = if candidate {
                r.with_recovery_plan(&p.digest(), callback)
            } else {
                r.with_candidate_plan(&p.digest(), callback)
            };
            assert_eq!(
                result.unwrap_err().to_string(),
                "workspace role does not permit operation"
            );
            assert!(!called);
            assert!(r.inspect().is_err());
        }
    }

    #[test]
    fn empty_catalogs_cannot_be_paired_with_foreign_image_roots() {
        let a = Fixture::new();
        let b = Fixture::new();
        drop(a.create());
        drop(b.create());
        assert!(Registry::open(&a.catalog(), &b.images()).is_err());
        assert!(a.open().is_ok());
        assert!(b.open().is_ok());
        fs::remove_file(a.images().join("registry.json")).unwrap();
        assert!(a.open().is_err()); // No implicit upgrade or partial-publication repair.
        assert!(!a.images().join("registry.json").exists());
    }

    #[test]
    fn registry_identity_corruption_and_mid_operation_role_change_fail_closed() {
        for damage in [
            "role", "id", "unknown", "missing", "symlink", "mode", "callback",
        ] {
            let f = Fixture::new();
            let mut r = f.create();
            let marker = f.catalog().join("registry.json");
            if damage == "callback" {
                let id = "a".repeat(64);
                r.provision(&id, SIZE).unwrap();
                let p = plan("sample");
                r.assign(&id, &p).unwrap();
                assert!(
                    r.with_recovery_plan(&p.digest(), |_| {
                        let mut header =
                            r#"{"schemaVersion":1,"registryId":"ID","role":"candidate"}"#
                                .replace("ID", &"a".repeat(64));
                        header.push('\n');
                        fs::write(&marker, &header)?;
                        fs::write(f.images().join("registry.json"), header)?;
                        Ok(())
                    })
                    .is_err()
                );
                assert!(r.inspect().is_err());
                continue;
            }
            drop(r);
            match damage {
                "role" | "id" | "unknown" => {
                    let mut v: serde_json::Value =
                        serde_json::from_slice(&fs::read(&marker).unwrap()).unwrap();
                    match damage {
                        "role" => v["role"] = serde_json::json!("candidate"),
                        "id" => v["registryId"] = serde_json::json!("b".repeat(64)),
                        _ => v["unknown"] = serde_json::json!(true),
                    }
                    fs::write(&marker, serde_json::to_vec(&v).unwrap()).unwrap();
                }
                "missing" => fs::remove_file(&marker).unwrap(),
                "symlink" => {
                    fs::rename(&marker, f.0.join("old")).unwrap();
                    symlink(f.0.join("old"), &marker).unwrap();
                }
                _ => fs::set_permissions(&marker, fs::Permissions::from_mode(0o644)).unwrap(),
            }
            assert!(f.open().is_err(), "{damage}");
        }
    }

    #[test]
    fn assignment_roundtrip_selects_plan_and_rejects_rebinding() {
        let f = Fixture::new();
        let mut r = f.create();
        let id = "a".repeat(64);
        r.provision(&id, SIZE).unwrap();
        let p = plan("sample");
        let binding = r.assign(&id, &p).unwrap();
        assert_eq!(binding.reservation_id, id);
        r.with_plan(&p.digest(), |file| file.write_all_at(b"plan", 0))
            .unwrap();
        drop(r);
        let mut r = f.open().unwrap();
        assert_eq!(r.assignment(&p.digest()).unwrap(), binding);
        r.with_plan(&p.digest(), |file| {
            let mut bytes = [0; 4];
            file.read_exact_at(&mut bytes, 0)?;
            assert_eq!(&bytes, b"plan");
            Ok(())
        })
        .unwrap();
        assert!(r.assign(&id, &plan("other")).is_err());
        drop(r);
        let mut r = f.open().unwrap();
        let mut called = false;
        assert!(
            r.with_plan(&plan("other").digest(), |_| {
                called = true;
                Ok(())
            })
            .is_err()
        );
        assert!(!called);
        drop(r);
        assert!(f.open().unwrap().assign(&id, &p).is_err());
    }
    #[test]
    fn assignment_corruption_duplicate_claim_and_callback_tampering_rejected() {
        for damage in [
            "hash",
            "bytes",
            "id",
            "plan",
            "duplicate",
            "pending",
            "callback",
        ] {
            let f = Fixture::new();
            let mut r = f.create();
            let id = "a".repeat(64);
            let p = plan("sample");
            r.provision(&id, SIZE).unwrap();
            let mut binding = r.assign(&id, &p).unwrap();
            let file = f.catalog().join(format!("tx-{}.json", p.digest()));
            if damage == "callback" {
                assert!(
                    r.with_plan(&p.digest(), |_| {
                        fs::remove_file(&file)?;
                        Ok(())
                    })
                    .is_err()
                );
                assert!(r.inspect().is_err());
                continue;
            }
            drop(r);
            match damage {
                "hash" => binding.manifest_sha256 = "e".repeat(64),
                "bytes" => binding.bytes += 4096,
                "id" => binding.reservation_id = "b".repeat(64),
                "plan" => binding.plan_sha256 = "e".repeat(64),
                "duplicate" => {
                    binding.plan_sha256 = plan("other").digest();
                    let other = f.catalog().join(format!("tx-{}.json", binding.plan_sha256));
                    fs::write(&other, serde_json::to_vec(&binding).unwrap()).unwrap();
                    fs::set_permissions(other, fs::Permissions::from_mode(0o600)).unwrap();
                    assert!(f.open().is_err());
                    continue;
                }
                _ => {
                    fs::write(f.catalog().join(".pending"), b"partial").unwrap();
                }
            }
            fs::write(file, serde_json::to_vec(&binding).unwrap()).unwrap();
            assert!(f.open().is_err(), "{damage}");
        }
    }
    #[test]
    fn persistent_catalog_roundtrip_multiple_allocations_and_locks() {
        let f = Fixture::new();
        let mut r = f.create();
        let a = "a".repeat(64);
        let original = r.provision(&a, SIZE).unwrap();
        r.provision(&"b".repeat(64), SIZE).unwrap();
        assert!(f.open().is_err());
        r.with_image(&a, |file| {
            assert!(f.open().is_err());
            file.write_all_at(b"retained", 0)
        })
        .unwrap();
        drop(r);
        let mut r = f.open().unwrap();
        let receipts = r.inspect().unwrap();
        assert_eq!(receipts.len(), 2);
        assert_eq!(receipts[0].manifest_sha256, original.manifest_sha256);
        assert!(!receipts[0].can_execute);
        r.with_image(&a, |file| {
            let mut bytes = [0; 8];
            file.read_exact_at(&mut bytes, 0)?;
            assert_eq!(&bytes, b"retained");
            Ok(())
        })
        .unwrap();
        assert!(r.provision(&a, SIZE).is_err());
        assert!(r.inspect().is_err());
        drop(r);
        assert!(Registry::initialize(&f.catalog(), &f.images()).is_err());
        assert_eq!(f.open().unwrap().inspect().unwrap().len(), 2);
    }
    #[test]
    fn catalog_damage_orphan_missing_and_unsafe_entries_block_reopen() {
        for damage in [
            "hash", "size", "orphan", "missing", "pending", "symlink", "hardlink", "mode",
        ] {
            let f = Fixture::new();
            let mut r = f.create();
            r.provision(&"a".repeat(64), SIZE).unwrap();
            drop(r);
            match damage {
                "hash" | "size" => {
                    let mut entry: Entry =
                        serde_json::from_slice(&fs::read(f.entry()).unwrap()).unwrap();
                    if damage == "hash" {
                        entry.manifest_sha256 = "b".repeat(64);
                    } else {
                        entry.bytes += 4096;
                    }
                    fs::write(f.entry(), serde_json::to_vec(&entry).unwrap()).unwrap();
                }
                "orphan" => fs::remove_file(f.entry()).unwrap(),
                "missing" => fs::rename(f.image(), f.0.join("moved")).unwrap(),
                "pending" => fs::write(f.catalog().join(".pending"), b"partial").unwrap(),
                "symlink" => {
                    fs::rename(f.entry(), f.0.join("old")).unwrap();
                    symlink(f.0.join("old"), f.entry()).unwrap();
                }
                "hardlink" => fs::hard_link(f.entry(), f.0.join("alias")).unwrap(),
                _ => fs::set_permissions(f.entry(), fs::Permissions::from_mode(0o644)).unwrap(),
            }
            assert!(f.open().is_err(), "{damage}");
        }
    }
    #[test]
    fn operations_recheck_catalog_and_directory_identity_and_poison() {
        for damage in ["before", "after", "replace", "callback"] {
            let f = Fixture::new();
            let mut r = f.create();
            let id = "a".repeat(64);
            r.provision(&id, SIZE).unwrap();
            if damage == "before" {
                fs::write(f.entry(), b"{}").unwrap();
            }
            let mut called = false;
            assert!(
                r.with_image(&id, |_| {
                    called = true;
                    match damage {
                        "after" => fs::write(f.catalog().join(".pending"), b"partial")?,
                        "replace" => {
                            fs::rename(f.image(), f.0.join("old"))?;
                            fs::create_dir(f.image())?;
                        }
                        _ => return Err(io::Error::other("injected failure")),
                    }
                    Ok(())
                })
                .is_err()
            );
            assert_eq!(called, damage != "before");
            assert!(r.inspect().is_err());
        }
    }
}
