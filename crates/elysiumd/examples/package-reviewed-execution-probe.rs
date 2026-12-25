//! Explicit disposable-QEMU reviewed installation and private recovery only.
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(2);
}
#[cfg(target_os = "linux")]
fn main() {
    let args: Vec<_> = std::env::args().collect();
    if args
        .get(1)
        .is_some_and(|v| v.starts_with("resource-limits"))
    {
        resource_limits::run(&args).unwrap();
    } else {
        linux::run().unwrap();
    }
}

#[cfg(target_os = "linux")]
mod resource_limits {
    include!("support/package_workload_limits.rs");
}

#[cfg(target_os = "linux")]
mod linux {
    use elysiumd::{
        package_candidate_service::{Layout, RecoveryMode, Service},
        package_candidate_storage::Sizes,
        package_candidate_worker::Paths,
        package_coordinator::Coordinator,
        package_native_lock::NativeApkLock,
        package_preflight::{Action, Intent},
        package_transaction::State,
        package_transaction_store::Store,
        package_workspace_registry::Registry,
    };
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::{
        fs, io,
        os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        path::{Path, PathBuf},
    };
    const ROOT: &str = "/root/package-reviewed-execution-tests";
    fn invalid(s: &str) -> io::Error {
        io::Error::other(s)
    }
    fn guard() -> io::Result<()> {
        assert_eq!(
            std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref(),
            Ok("disposable-qemu")
        );
        let m = fs::symlink_metadata(ROOT)?;
        assert!(m.is_dir() && m.uid() == 0 && m.mode() & 0o7777 == 0o700);
        assert!(fs::read_dir("/sys/block")?.filter_map(Result::ok).any(|e| {
            let p = e.path();
            fs::read_to_string(p.join("serial"))
                .unwrap_or_default()
                .trim()
                == "ely-reviewed"
                && fs::read_to_string(p.join("size"))
                    .unwrap_or_default()
                    .trim()
                    == "1048576"
                && fs::read_to_string(p.join("dev")).unwrap_or_default().trim()
                    == format!("{}:{}", libc::major(m.dev()), libc::minor(m.dev()))
        }));
        Ok(())
    }
    fn root(name: &str) -> PathBuf {
        Path::new(ROOT).join(name)
    }
    pub(super) fn intent() -> Intent {
        Intent {
            action: Action::Install,
            package: "libxtables12".into(),
        }
    }
    pub(super) fn paths(p: &Path) -> [PathBuf; 7] {
        ["journal", "rc", "ri", "rr", "cc", "ci", "cr"].map(|n| p.join(n))
    }
    pub(super) fn create(p: &Path) -> io::Result<Service> {
        fs::create_dir(p)?;
        fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
        let dirs = paths(p);
        drop(Coordinator::initialize(&dirs[0])?);
        drop(Registry::initialize(&dirs[1], &dirs[2])?);
        drop(Registry::initialize_candidate(&dirs[4], &dirs[5])?);
        for d in [&dirs[3], &dirs[6]] {
            fs::create_dir(d)?;
            fs::set_permissions(d, fs::Permissions::from_mode(0o700))?;
        }
        Service::initialize(
            &p.join("config"),
            Layout {
                journal: &dirs[0],
                workspaces: Paths {
                    recovery_catalog: &dirs[1],
                    recovery_images: &dirs[2],
                    recovery_root: &dirs[3],
                    candidate_catalog: &dirs[4],
                    candidate_images: &dirs[5],
                    candidate_root: &dirs[6],
                },
            },
            Sizes {
                recovery_bytes: 192 * 1024 * 1024,
                candidate_bytes: 128 * 1024 * 1024,
            },
        )
    }
    fn save(name: &str, value: &Value) -> io::Result<()> {
        let p = root(name);
        fs::write(&p, serde_json::to_vec(value)?)?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600))?;
        fs::File::open(p)?.sync_all()?;
        fs::File::open(ROOT)?.sync_all()
    }
    fn detached() -> io::Result<()> {
        for e in fs::read_dir("/sys/block")? {
            if let Ok(p) = fs::read_to_string(e?.path().join("loop/backing_file")) {
                assert!(!p.contains("package-reviewed-execution-tests"));
            }
        }
        Ok(())
    }
    pub(super) fn native() -> io::Result<String> {
        let mut hash = Sha256::new();
        for p in [
            "/etc/openwrt_release",
            "/lib/apk/db/installed",
            "/lib/apk/db/scripts.tar.gz",
            "/lib/apk/db/triggers",
            "/etc/apk/world",
        ] {
            let b = fs::read(p)?;
            hash.update(p.as_bytes());
            hash.update((b.len() as u64).to_le_bytes());
            hash.update(b);
        }
        Ok(format!("{:x}", hash.finalize()))
    }
    pub fn run() -> io::Result<()> {
        guard()?;
        let args: Vec<_> = std::env::args().collect();
        assert_eq!(args.len(), 3);
        let id = &args[2];
        assert!(elysiumd::package_plan_review::valid_id(id));
        let digest = id.strip_prefix("tx-").unwrap();
        let p = root("accepted");
        let dirs = paths(&p);
        if args[1] == "reopen" {
            let seed: Value = serde_json::from_slice(&fs::read(root("seed.json"))?)?;
            assert_eq!(seed["planId"], *id);
            assert_ne!(
                seed["bootId"],
                fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim()
            );
            let before = native()?;
            let mut service = Service::open(&p.join("config"))?;
            assert_eq!(service.inspect()?, vec![(id.clone(), State::Applying)]);
            assert_eq!(
                service.reconcile_workloads()?,
                vec![(id.clone(), State::RecoveryRequired)]
            );
            let recovered = service.reconstruct(digest, RecoveryMode::Owned)?;
            assert_eq!(recovered.plan_sha256, digest);
            assert_eq!(
                recovered.restored.manifest_sha256,
                seed["prepared"]["recovery"]["receipt"]["manifestSha256"]
            );
            assert_eq!(
                service.inspect()?,
                vec![(id.clone(), State::RecoveryRequired)]
            );
            assert_eq!(
                service
                    .prepare_reviewed(intent(), id)
                    .err()
                    .unwrap()
                    .to_string(),
                "unresolved transaction blocks new work"
            );
            detached()?;
            assert_eq!(before, native()?);
            let proof = json!({"status":"PASS","scope":"reviewedIsolatedInstallPrivateRecoveryOnly","planId":id,"newKernel":true,"recordState":"recoveryRequired","recovered":recovered,"nativeUnmodified":true,"replayRejected":true,"loopsDetached":true,"liveRestore":false,"canExecute":false,"transactionFinalized":false});
            save("reopen.json", &proof)?;
            println!("{proof}");
            return Ok(());
        }
        let captured = args[1] == "execute-captured";
        assert!(args[1] == "execute" || captured);
        let before = native()?;
        // Deliberately corrupt only a new private test cache. No original APK
        // or package catalog is changed, and no allocation should occur.
        let refused = root("refused");
        let mut service = create(&refused)?;
        let bad = refused.join("bad-cache");
        fs::create_dir(&bad)?;
        fs::set_permissions(&bad, fs::Permissions::from_mode(0o700))?;
        let mut bytes = fs::read("/root/package-artifact-cache/libxtables12-1.8.10-r3.apk")?;
        bytes[0] ^= 1;
        fs::write(bad.join("libxtables12-1.8.10-r3.apk"), bytes)?;
        let mut session = service.prepare_reviewed(intent(), id)?;
        let refusal = session
            .prepare_frozen_update(&bad, &refused.join("staging"))
            .err()
            .unwrap()
            .to_string();
        assert_eq!(refusal, "artifactHashMismatch");
        assert!(session.validate().is_err());
        drop(session);
        assert!(service.inspect().is_err());
        drop(service);
        let service = Service::open(&refused.join("config"))?;
        assert_eq!(service.inspect()?, vec![(id.clone(), State::Prepared)]);
        for n in ["rc", "ri", "cc", "ci"] {
            let names = fs::read_dir(refused.join(n))?
                .map(|e| e.map(|e| e.file_name()))
                .collect::<io::Result<Vec<_>>>()?;
            assert_eq!(names, [std::ffi::OsString::from("registry.json")]);
        }
        drop(service);
        for (catalog, images, candidate) in [("rc", "ri", false), ("cc", "ci", true)] {
            assert_eq!(
                fs::read(refused.join(catalog).join("registry.json"))?,
                fs::read(refused.join(images).join("registry.json"))?
            );
            let mut registry = if candidate {
                Registry::open_candidate(&refused.join(catalog), &refused.join(images))?
            } else {
                Registry::open(&refused.join(catalog), &refused.join(images))?
            };
            assert!(registry.inspect()?.is_empty());
        }
        let record = Store::open(&refused.join("journal").join(id))?
            .latest()
            .clone();
        assert!(record.backup.is_none() && record.workload.is_none());
        let refusal = json!({"status":"PASS","error":refusal,"planId":id,"preparedRetained":true,"scopePoisoned":true,"allocationsAbsent":true,"bindingAbsent":true,"partialStageRetained":refused.join("staging").is_dir(),"canExecute":false});
        save("refused.json", &refusal)?;

        let mut service = create(&p)?;
        let mut session = service.prepare_reviewed(intent(), id)?;
        let prepared = session.prepare_frozen_update(
            Path::new("/root/package-artifact-cache"),
            &p.join("staging"),
        )?;
        session.validate()?;
        assert_eq!(prepared.allocation.plan_sha256, digest);
        assert_eq!(prepared.candidate.inputs.input_files, 8);
        assert_eq!(
            NativeApkLock::acquire().err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        detached()?;
        // The fixture explicitly enables only missing controllers. Product
        // startup still cannot enable them or provision arbitrary directories.
        let parent_before = fs::read_to_string("/sys/fs/cgroup/cgroup.subtree_control")?;
        let mut added = vec![];
        for n in ["cpu", "memory", "pids"] {
            if !parent_before.split_whitespace().any(|c| c == n) {
                fs::write("/sys/fs/cgroup/cgroup.subtree_control", format!("+{n}"))?;
                added.push(n);
            }
        }
        let cg = Path::new("/sys/fs/cgroup/elysium-packages");
        if !cg.exists() {
            fs::DirBuilder::new().mode(0o700).create(cg)?;
        }
        let own_before = fs::read_to_string(cg.join("cgroup.subtree_control"))?;
        fs::write(cg.join("cgroup.subtree_control"), b"+cpu +memory +pids")?;
        let source = fs::File::open("/tmp/package-review/elysiumd")?;
        let source_hash = format!(
            "{:x}",
            Sha256::digest(fs::read("/tmp/package-review/elysiumd")?)
        );
        let completed = if captured {
            // Private attack fixture only; never change the deployed product.
            let copy = p.join("runtime-source");
            let mut out = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o700)
                .open(&copy)?;
            io::copy(&mut source.try_clone()?, &mut out)?;
            out.sync_all()?;
            drop(out);
            let runtime = elysiumd::package_candidate_runtime::Runtime::capture(
                &fs::File::open(&copy)?,
                &source_hash,
                &source_hash,
            )?;
            fs::write(
                copy,
                b"private source replaced after original immutable capture",
            )?;
            session.run_captured_product(runtime)?
        } else {
            session.run_product(&source, &source_hash)?
        };
        let output = completed.output.map_err(io::Error::other)?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let supervisor: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(supervisor["workerSuccess"], true);
        let worker: Value = serde_json::from_str(
            supervisor["workerStdout"]
                .as_str()
                .ok_or_else(|| invalid("missing worker report"))?,
        )?;
        assert_eq!(
            worker["result"]["execution"]["assessment"]["installedChanges"],
            1
        );
        assert_eq!(worker["payloadStopped"], true);
        assert_eq!(worker["candidateUnmounted"], true);
        assert!(completed.report.kernel_quiescent);
        assert_eq!(completed.report.plan_sha256, digest);
        detached()?;
        assert!(
            fs::read_dir(&dirs[3])?.next().is_none() && fs::read_dir(&dirs[6])?.next().is_none()
        );
        drop(service);
        let service = Service::open(&p.join("config"))?;
        assert_eq!(service.inspect()?, vec![(id.clone(), State::Applying)]);
        drop(service);
        let record = Store::open(&dirs[0].join(id))?.latest().clone();
        assert_eq!(record.workload.as_ref(), Some(&completed.report.workload));
        elysiumd::package_workload::Quiescent::observe(&record)?.verify(&record)?;
        fs::write(
            cg.join(format!(
                "run-{}/cgroup.subtree_control",
                completed.report.workload.run_id
            )),
            b"-cpu -memory -pids",
        )?;
        for n in ["cpu", "memory", "pids"] {
            if !own_before.split_whitespace().any(|c| c == n) {
                fs::write(cg.join("cgroup.subtree_control"), format!("-{n}"))?;
            }
        }
        for n in added.iter().rev() {
            fs::write("/sys/fs/cgroup/cgroup.subtree_control", format!("-{n}"))?;
        }
        assert_eq!(before, native()?);
        let proof = json!({"status":"PASS","scope":"reviewedFrozenCandidateInstallationOnly","planId":id,"record":record,"prepared":prepared,"parent":completed.report,"supervisor":supervisor,"worker":worker,"refusal":refusal,"bootId":fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim(),"nativeSha256":before,"nativeUnmodified":true,"loopsDetached":true,"sameReviewedSession":true,"actualSignedInstall":true,"capturedRuntimeReused":captured,"sourceReplacedAfterCapture":captured,"liveInstall":false,"canExecute":false,"transactionFinalized":false});
        save("seed.json", &proof)?;
        println!("{proof}");
        Ok(())
    }
}
