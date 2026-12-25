//! Explicit disposable OpenWrt test only; never part of default host tests.
use super::*;
use crate::{
    package_coordinator::Coordinator,
    package_native_lock::NativeApkLock,
    package_preflight::Action,
    package_transaction::{ChangeAction, Plan, PlannedChange, State},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt},
};

fn guard() -> PathBuf {
    assert_eq!(
        std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref(),
        Ok("disposable-qemu")
    );
    assert!(
        fs::read_to_string("/etc/openwrt_release")
            .unwrap()
            .contains("25.12.5")
    );
    let root = PathBuf::from(std::env::var_os("ELYSIUM_BACKUP_TEST_ROOT").unwrap());
    assert_eq!(root, Path::new("/root/package-pair-tests"));
    let meta = fs::symlink_metadata(&root).unwrap();
    assert!(meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o7777 == 0o700);
    let matching = fs::read_dir("/sys/block")
        .unwrap()
        .filter_map(Result::ok)
        .any(|e| {
            let p = e.path();
            if fs::read_to_string(p.join("serial"))
                .unwrap_or_default()
                .trim()
                != "ely-pair"
                || fs::read_to_string(p.join("size"))
                    .unwrap_or_default()
                    .trim()
                    != "524288"
            {
                return false;
            }
            let dev = fs::read_to_string(p.join("dev")).unwrap();
            dev.trim() == format!("{}:{}", libc::major(meta.dev()), libc::minor(meta.dev()))
        });
    assert!(matching, "original disposable paired-test volume required");
    root
}
struct Fixture {
    root: PathBuf,
}
impl Fixture {
    fn new(base: &Path, name: &str) -> Self {
        let root = base.join(name);
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let f = Self { root };
        drop(Registry::initialize(&f.path(0), &f.path(1)).unwrap());
        drop(Registry::initialize_candidate(&f.path(2), &f.path(3)).unwrap());
        f
    }
    fn path(&self, index: usize) -> PathBuf {
        self.root.join(
            [
                "recovery-catalog",
                "recovery-images",
                "candidate-catalog",
                "candidate-images",
            ][index],
        )
    }
    fn config(&self, requested: Sizes) -> Configuration {
        Configuration::open(
            Directories {
                recovery_catalog: &self.path(0),
                recovery_images: &self.path(1),
                candidate_catalog: &self.path(2),
                candidate_images: &self.path(3),
            },
            requested,
        )
        .unwrap()
    }
    fn coordinator(&self) -> Coordinator {
        Coordinator::initialize(&self.root.join("journal")).unwrap()
    }
    fn registry(&self, candidate: bool) -> Registry {
        if candidate {
            Registry::open_candidate(&self.path(2), &self.path(3)).unwrap()
        } else {
            Registry::open(&self.path(0), &self.path(1)).unwrap()
        }
    }
}
// Intentionally no Drop deletion: partial/successful images and all history stay
// in the disposable evidence disk for independent inspection after the test.
fn unbound(coordinator: &Coordinator, plan: &Plan) {
    let record = coordinator.current().unwrap();
    assert_eq!(record.plan.digest(), plan.digest());
    assert_eq!(record.state, State::Prepared);
    assert!(record.backup.is_none() && record.workload.is_none());
}
fn poisoned(scope: &mut Preparation<'_>, fixture: &Fixture) {
    assert_eq!(
        scope.validate().unwrap_err().to_string(),
        "preparation requires reopen"
    );
    assert_eq!(
        NativeApkLock::acquire().err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        Coordinator::open(&fixture.root.join("journal"))
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::WouldBlock
    );
}
struct Formatter {
    original: (u64, u64),
    restored: bool,
}
const PROGRAM: &str = "/usr/sbin/mkfs.ext4";
const RETAINED: &str = "/usr/sbin/mkfs.ext4.elysium-pair-original";
impl Formatter {
    fn fail_second() -> Self {
        assert!(fs::symlink_metadata(RETAINED).is_err());
        assert!(fs::symlink_metadata("/tmp/elysium-pair-formatter-once").is_err());
        let meta = fs::symlink_metadata(PROGRAM).unwrap();
        fs::rename(PROGRAM, RETAINED).unwrap();
        let guard = Self {
            original: (meta.dev(), meta.ino()),
            restored: false,
        };
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(PROGRAM)
            .unwrap();
        file.write_all(b"#!/bin/sh\nif [ ! -f /tmp/elysium-pair-formatter-once ]; then\n : > /tmp/elysium-pair-formatter-once\n exec /usr/sbin/mkfs.ext4.elysium-pair-original -t ext4 \"$@\"\nfi\nexit 73\n").unwrap();
        file.sync_all().unwrap();
        guard
    }
    fn restore(mut self) {
        fs::rename(RETAINED, PROGRAM).unwrap();
        self.restored = true;
        let meta = fs::symlink_metadata(PROGRAM).unwrap();
        assert_eq!(self.original, (meta.dev(), meta.ino()));
    }
}
impl Drop for Formatter {
    fn drop(&mut self) {
        if !self.restored {
            let _ = fs::rename(RETAINED, PROGRAM);
        }
    }
}

#[test]
#[ignore = "requires the explicitly selected disposable OpenWrt paired-workspace disk"]
fn actual_pair_allocation_failure_retention_and_plan_binding() {
    let base = guard();
    let before = crate::package_preflight::state().unwrap();
    let plan = Plan {
        action: Action::Install,
        package: "sample".into(),
        before_fingerprint: before.clone(),
        changes: vec![PlannedChange {
            action: ChangeAction::Install,
            package: "sample".into(),
            from_version: None,
            to_version: Some("1-r0".into()),
        }],
    };
    // Both individual requests fit; the pair cannot fit the 256MiB test volume.
    let shortage = Fixture::new(&base, "shortage");
    let request = Sizes {
        recovery_bytes: 128 * MIB,
        candidate_bytes: 128 * MIB,
    };
    let config = shortage.config(request);
    let observed = config.observe(None).unwrap();
    assert!(observed.iter().all(|v| v.available_bytes > 144 * MIB));
    let aggregate = capacity(request, observed).unwrap();
    assert!(!aggregate.known_budget_fits && aggregate.volumes.len() == 1);
    assert_eq!(
        aggregate.volumes[0].required_bytes,
        272 * MIB + 32 * observed[0].allocation_unit
    );
    let mut coordinator = shortage.coordinator();
    let mut scope = coordinator.prepare(plan.clone()).unwrap();
    assert_eq!(
        allocate(&mut scope, config).err().unwrap().to_string(),
        "insufficient paired workspace space"
    );
    poisoned(&mut scope, &shortage);
    for candidate in [false, true] {
        assert!(shortage.registry(candidate).inspect().unwrap().is_empty());
    }
    assert!(allocate(&mut scope, shortage.config(sizes())).is_err());
    drop(scope);
    unbound(&coordinator, &plan);
    drop(coordinator);

    // The old image-only requirement still fits, but its shared journal's
    // remaining bounded generations cannot fit alongside the two images.
    // Real allocation changes the free-space observation; no forged statvfs.
    let journal_shortage = Fixture::new(&base, "journal-shortage");
    let config = journal_shortage.config(sizes());
    let journal_registries = (0..4)
        .map(|index| fs::read(journal_shortage.path(index).join("registry.json")).unwrap())
        .collect::<Vec<_>>();
    let mut coordinator = journal_shortage.coordinator();
    let mut scope = coordinator.prepare(plan.clone()).unwrap();
    let journal_path = journal_shortage
        .root
        .join("journal")
        .join(format!("tx-{}", plan.digest()))
        .join("001.json");
    let journal_before = fs::read(&journal_path).unwrap();
    let journal_before_sha = format!("{:x}", Sha256::digest(&journal_before));
    let filler_path = journal_shortage.root.join("owned-space-injection.bin");
    let filler = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&filler_path)
        .unwrap();
    let before_fill = config.observe(None).unwrap();
    let old_requirement = capacity(sizes(), before_fill).unwrap().volumes[0].required_bytes;
    let fill_bytes = before_fill[0]
        .available_bytes
        .checked_sub(old_requirement + 64 * 1024)
        .unwrap();
    assert!(fill_bytes > 0 && fill_bytes <= i64::MAX as u64);
    use std::os::fd::AsRawFd;
    assert_eq!(
        unsafe { libc::posix_fallocate(filler.as_raw_fd(), 0, fill_bytes as i64) },
        0
    );
    filler.sync_all().unwrap();
    let observed = config.observe(None).unwrap();
    let image_only = capacity(sizes(), observed).unwrap();
    assert!(image_only.known_budget_fits);
    let journal = scope.journal_demand().unwrap();
    assert_eq!(journal.volume.device, observed[0].device);
    assert_eq!(journal.additional_inodes, 3);
    let combined = capacity_with_journal(sizes(), observed, journal).unwrap();
    assert!(!combined.known_budget_fits && combined.volumes.len() == 1);
    assert_eq!(
        allocate(&mut scope, config).err().unwrap().to_string(),
        "insufficient paired workspace space"
    );
    poisoned(&mut scope, &journal_shortage);
    for candidate in [false, true] {
        assert!(
            journal_shortage
                .registry(candidate)
                .inspect()
                .unwrap()
                .is_empty()
        );
    }
    for (index, original) in journal_registries.iter().enumerate() {
        let root = journal_shortage.path(index);
        let names = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(names, [std::ffi::OsString::from("registry.json")]);
        assert_eq!(fs::read(root.join("registry.json")).unwrap(), *original);
    }
    assert_eq!(fs::read(&journal_path).unwrap(), journal_before);
    assert_eq!(
        fs::read_dir(journal_path.parent().unwrap())
            .unwrap()
            .count(),
        1
    );
    drop(filler);
    fs::remove_file(&filler_path).unwrap(); // only this invocation's explicit injection
    drop(scope);
    unbound(&coordinator, &plan);
    drop(coordinator);

    // Replacing a named root never redirects an originally locked configuration.
    let moved = Fixture::new(&base, "retarget");
    let config = moved.config(sizes());
    let original = fs::metadata(moved.path(3)).unwrap();
    fs::rename(moved.path(3), moved.root.join("retained-candidate-images")).unwrap();
    fs::create_dir(moved.path(3)).unwrap();
    fs::set_permissions(moved.path(3), fs::Permissions::from_mode(0o700)).unwrap();
    assert_ne!(original.ino(), fs::metadata(moved.path(3)).unwrap().ino());
    let mut coordinator = moved.coordinator();
    let mut scope = coordinator.prepare(plan.clone()).unwrap();
    assert_eq!(
        allocate(&mut scope, config).err().unwrap().to_string(),
        "configured workspace root changed"
    );
    poisoned(&mut scope, &moved);
    assert!(moved.registry(false).inspect().unwrap().is_empty());
    assert!(Registry::open_candidate(&moved.path(2), &moved.path(3)).is_err());
    assert!(
        Registry::open_candidate(
            &moved.path(2),
            &moved.root.join("retained-candidate-images")
        )
        .unwrap()
        .inspect()
        .unwrap()
        .is_empty()
    );
    drop(scope);
    unbound(&coordinator, &plan);
    drop(coordinator);

    // Deliberately fail only the second actual formatter. Product code has no
    // caller command, fault flag, old ID or formatter option injection surface.
    let partial = Fixture::new(&base, "partial");
    let config = partial.config(sizes());
    let mut coordinator = partial.coordinator();
    let mut scope = coordinator.prepare(plan.clone()).unwrap();
    let formatter = Formatter::fail_second();
    let outcome = allocate(&mut scope, config);
    formatter.restore();
    assert!(
        outcome
            .err()
            .unwrap()
            .to_string()
            .contains("workspace formatter refused")
    );
    poisoned(&mut scope, &partial);
    let mut failed = Vec::new();
    for candidate in [false, true] {
        let mut registry = partial.registry(candidate);
        let receipts = registry.inspect().unwrap();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].bytes, 32 * MIB);
        assert!(receipts[0].allocated_bytes >= 32 * MIB);
        registry
            .with_image(&receipts[0].reservation_id, |file| {
                let mut raw = [0; 1024];
                file.read_exact_at(&mut raw, 1024)?;
                if candidate {
                    assert_eq!(raw, [0; 1024]);
                } else {
                    assert_eq!(raw[56..58], [0x53, 0xef]);
                }
                Ok(())
            })
            .unwrap();
        let catalog = partial.path(if candidate { 2 } else { 0 });
        assert!(!fs::read_dir(catalog).unwrap().any(|e| {
            e.unwrap()
                .file_name()
                .as_encoded_bytes()
                .starts_with(b"tx-")
        }));
        failed.push(serde_json::to_value(&receipts[0]).unwrap());
    }
    drop(scope);
    unbound(&coordinator, &plan);
    assert!(coordinator.reconcile().is_err());
    drop(coordinator);

    let success = Fixture::new(&base, "success");
    let config = success.config(sizes());
    assert_eq!(
        Registry::open(&success.path(0), &success.path(1))
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        Registry::open_candidate(&success.path(2), &success.path(3))
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    let mut coordinator = success.coordinator();
    let mut scope = coordinator.prepare(plan.clone()).unwrap();
    let report = allocate(&mut scope, config).unwrap();
    scope.validate().unwrap();
    assert_eq!(report.capacity.volumes.len(), 1);
    assert!(report.capacity.known_budget_fits);
    assert_eq!(report.recovery_assignment.plan_sha256, plan.digest());
    assert_eq!(report.candidate_assignment.plan_sha256, plan.digest());
    assert_ne!(
        report.recovery_assignment.reservation_id,
        report.candidate_assignment.reservation_id
    );
    for candidate in [false, true] {
        let mut registry = success.registry(candidate);
        let binding = registry.assignment(&plan.digest()).unwrap();
        assert_eq!(
            binding,
            if candidate {
                report.candidate_assignment.clone()
            } else {
                report.recovery_assignment.clone()
            }
        );
    }
    assert_eq!(
        allocate(&mut scope, success.config(sizes()))
            .err()
            .unwrap()
            .to_string(),
        "workspace plan assigned or catalog full"
    );
    poisoned(&mut scope, &success);
    for candidate in [false, true] {
        assert_eq!(success.registry(candidate).inspect().unwrap().len(), 1);
    }
    drop(scope);
    unbound(&coordinator, &plan);
    drop(coordinator);
    assert_eq!(crate::package_preflight::state().unwrap(), before);
    let proof: Value = json!({"status":"PASS", "scope":"disposablePairedWorkspacePreparationOnly",
        "checks": {"combinedShortageBeforeAllocation":true,"sharedVolumeSummedOnce":true,"rootRetargetRefused":true,
        "configurationLocksRetained":true,"scopePoisoned":true,"nativeLockRetained":true,"coordinatorLockRetained":true,
        "partialPairRetained":true,"failedPairUnassigned":true,"formatterRestored":true,"samePlanAssigned":true,
        "replayBeforeAllocation":true,"preparedHistoryUnbound":true,"packageStateUnchanged":true,
        "journalCombinedShortageBeforeAllocation":true,"journalImageOnlyStillFits":true,
        "journalPreparedBytesUnmodified":true,"journalOriginalLocksRetained":true},
        "journalShortage":{"imageOnly":image_only,"combined":combined,"preparedSha256":journal_before_sha,
            "registrySha256":journal_registries.iter().map(|b| format!("{:x}", Sha256::digest(b))).collect::<Vec<_>>(),
            "injectionBytes":fill_bytes,"originalPreparedRecords":1},
        "shortage":aggregate,"failedAllocations":failed,"success":report,"transactionFinalized":false,"canExecute":false});
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open("/root/package-pair-proof.json")
        .unwrap();
    output
        .write_all(&serde_json::to_vec(&proof).unwrap())
        .unwrap();
    output.sync_all().unwrap();
    // Ensure the record is readable as persisted bytes, not only an in-memory report.
    let mut bytes = Vec::new();
    File::open("/root/package-pair-proof.json")
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), proof);
}
