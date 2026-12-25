// Original Service preparation refusal, before Applying, in a disposable VM.
// No forged record, executable token, active restore or public package route.
use super::*;
use elysiumd::package_candidate_service::RecoveryMode;
const LIMIT: u64 = 512 * 1024 * 1024;
const REMAINING: u64 = 56 * 1024 * 1024;
const PRODUCT: &str = "/tmp/package-review/elysiumd";
fn base() -> PathBuf {
    path("source-failure")
}
fn no_backing_loops() -> io::Result<()> {
    for entry in fs::read_dir("/sys/block")? {
        if let Ok(value) = fs::read_to_string(entry?.path().join("loop/backing_file")) {
            assert!(!value.contains("package-workload-limit-tests/source-failure"));
        }
    }
    Ok(())
}
fn verify_no_reconstruction(id: &str, expected: &str) -> io::Result<()> {
    let dirs = paths(&base());
    let mut registry = Registry::open(&dirs[1], &dirs[2])?;
    let mut namespace = Namespace::enter()?;
    registry.with_recovery_plan(&id[3..], |image| {
        namespace.with_mount(image, &dirs[3], |root, _| {
            assert_eq!(
                digest(&fs::read(root.join("backup/manifest.json"))?),
                expected
            );
            assert_eq!(
                fs::symlink_metadata(root.join(elysiumd::package_workspace_recovery::DESTINATION))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotFound
            );
            Ok(())
        })
    })
}
pub(super) fn manager(args: &[String]) -> io::Result<()> {
    assert_eq!(args.len(), 5);
    let id = &args[2];
    let expected = &args[3];
    let name = &args[4];
    assert!(
        name.starts_with("elysium-service-prepare-qa-")
            && name.rsplit('-').next().unwrap().parse::<u32>().unwrap() > 1
    );
    assert_eq!(
        fs::read_to_string("/proc/self/cgroup")?.trim(),
        format!("0::/{name}/manager")
    );
    let before = native()?;
    let p = base();
    let dirs = paths(&p);
    let mut service = create(&p)?; // Reuse the already validated 192/128MiB preparation pair.
    let mut session = service.prepare_reviewed(intent(), id)?;
    let prepared = session.prepare_frozen_update(
        Path::new("/root/package-artifact-cache"),
        &p.join("staging"),
    )?;
    session.validate()?;
    let original = fs::read(dirs[0].join(id).join("002.json"))?;
    let record: Value = serde_json::from_slice(&original)?;
    assert_eq!(record["record"]["state"], "prepared");
    assert!(record["record"]["workload"].is_null());
    assert!(!dirs[0].join(id).join("003.json").exists());
    let source = File::open(PRODUCT)?;
    let source_bytes = source.metadata()?.len();
    let parent = File::open(Path::new("/sys/fs/cgroup").join(name))?;
    let pressure_group = File::open(Path::new("/sys/fs/cgroup").join(name).join("pressure"))?;
    assert_eq!(read_control(&parent, c"memory.max")?, LIMIT.to_string());
    let used = read_control(&parent, c"memory.current")?
        .parse::<u64>()
        .map_err(io::Error::other)?;
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
    let pressure_bytes = ((LIMIT
        .checked_sub(used)
        .and_then(|n| n.checked_sub(REMAINING))
        .expect("preparation left no pressure headroom")
        / page)
        * page)
        .min(448 * 1024 * 1024);
    assert!(pressure_bytes >= 4096);
    let mut pressure = pressure_child_kind(
        &pressure_group,
        "resource-limits-service-preparation-pressure",
        pressure_bytes as usize,
    )?;
    let current = read_control(&parent, c"memory.current")?
        .parse::<u64>()
        .map_err(io::Error::other)?;
    let required = 64 * 1024 * 1024 + 2 * source_bytes.div_ceil(page) * page + 8192u64.div_ceil(page) * page;
    assert!(current < LIMIT && LIMIT - current < required);
    let error = session
        .run_product(&source, expected)
        .err()
        .expect("memory-starved Service unexpectedly ran product");
    let errno = error.raw_os_error();
    let error_text = error.to_string();
    let mut observed = json!({"status":"OBSERVED","scope":"originalServicePreApplyingMemoryRefusalOnly","planId":id,
        "prepared":prepared,"sourceBytes":source_bytes,"sourceSha256":expected,"pageBytes":page,"requiredFutureBytes":required,
        "qaParentMemoryMax":LIMIT,"pressureBytes":pressure_bytes,"observedCurrentBytes":current,"errno":errno,"error":error_text,
        "originalPreparedSha256":digest(&original),"nativeSha256":before,"canExecute":false,"transactionFinalized":false});
    save("service-preparation-memory-observed.json", &observed)?;
    assert_eq!(errno, Some(libc::ENOMEM));
    assert_eq!(fs::read(dirs[0].join(id).join("002.json"))?, original);
    assert!(!dirs[0].join(id).join("003.json").exists());
    assert!(service.inspect().is_err());
    drop(pressure.stdin.take());
    assert!(pressure.wait()?.success());
    no_backing_loops()?;
    for root in [&dirs[3], &dirs[6]] {
        assert!(fs::read_dir(root)?.next().is_none());
    }
    drop(service);
    drop(NativeApkLock::acquire()?);
    {
        let mut registry = Registry::open(&dirs[1], &dirs[2])?;
        let mut namespace = Namespace::enter()?;
        registry.with_recovery_plan(&id[3..], |image| {
            namespace.with_mount(image, &dirs[3], |root, _| {
                let manifest = fs::read(root.join("backup/manifest.json"))?;
                assert_eq!(
                    digest(&manifest),
                    record["record"]["backup"]["manifestSha256"]
                );
                save_bytes("service-preparation-backup-manifest.json", &manifest)
            })
        })?;
        drop(Registry::open_candidate(&dirs[4], &dirs[5])?);
    }
    no_backing_loops()?;
    let mut reopened = Service::open(&p.join("config"))?;
    assert_eq!(reopened.inspect()?, vec![(id.clone(), State::Prepared)]);
    // The original unowned-history API cancels only this Prepared history. It
    // neither stops nor adopts unrelated owned groups from adjacent regressions.
    assert_eq!(reopened.reconcile()?, vec![(id.clone(), State::Cancelled)]);
    assert!(
        reopened
            .reconstruct(&id[3..], RecoveryMode::Unowned)
            .is_err()
    );
    drop(reopened);
    verify_no_reconstruction(
        id,
        record["record"]["backup"]["manifestSha256"]
            .as_str()
            .unwrap(),
    )?;
    let journal = Store::open(&dirs[0].join(id))?;
    assert_eq!(journal.latest().state, State::Cancelled);
    assert!(journal.latest().workload.is_none());
    let cancelled = journal.latest().clone();
    drop(journal);
    assert_eq!(fs::read(dirs[0].join(id).join("002.json"))?, original);
    assert!(!dirs[0].join(id).join("004.json").exists());
    let mut replay = Service::open(&p.join("config"))?;
    assert!(replay.prepare_reviewed(intent(), id).is_err());
    drop(replay);
    let events = read_control(&parent, c"memory.events")?;
    assert!(events.lines().any(|s| s == "oom 0") && events.lines().any(|s| s == "oom_kill 0"));
    assert_eq!(before, native()?);
    no_backing_loops()?;
    observed["status"] = "PASS".into();
    observed["cancelledRecord"] = serde_json::to_value(cancelled)?;
    observed["memoryEventsRaw"] = events.into();
    observed["originalPreparedUnmodified"] = true.into();
    observed["noApplyingHistory"] = true.into();
    observed["poisonedLiveServiceRejected"] = true.into();
    observed["pressureExitedAndReaped"] = true.into();
    observed["nativeLockReleased"] = true.into();
    observed["roleLocksReleased"] = true.into();
    observed["workspacesUnmounted"] = true.into();
    observed["noBackingLoops"] = true.into();
    observed["nativeUnmodified"] = true.into();
    observed["explicitUnownedCancellation"] = true.into();
    observed["reconstructionRejected"] = true.into();
    observed["reconstructionAbsent"] = true.into();
    observed["replayRejected"] = true.into();
    observed["productLimitsModified"] = false.into();
    observed["packageMutation"] = false.into();
    save("service-preparation-memory.json", &observed)?;
    println!("{observed}");
    Ok(())
}
pub(super) fn capture(id: &str) -> io::Result<Value> {
    let controls = fs::read_to_string("/sys/fs/cgroup/cgroup.subtree_control")?;
    let added = !controls.split_whitespace().any(|n| n == "memory");
    if added {
        fs::write("/sys/fs/cgroup/cgroup.subtree_control", b"+memory")?;
    }
    let name = format!("elysium-service-prepare-qa-{}", std::process::id());
    let group = Path::new("/sys/fs/cgroup").join(&name);
    let manager = group.join("manager");
    let pressure = group.join("pressure");
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&group)?;
    fs::write(group.join("memory.max"), LIMIT.to_string())?;
    fs::write(group.join("memory.swap.max"), b"0")?;
    fs::write(group.join("cgroup.subtree_control"), b"+memory")?;
    for path in [&manager, &pressure] {
        fs::DirBuilder::new().mode(0o700).create(path)?;
    }
    let member = control(&File::open(&manager)?, c"cgroup.procs", true)?;
    let expected = digest(&fs::read(PRODUCT)?);
    let mut command = Command::new("/proc/self/exe");
    command.args([
        "resource-limits-service-preparation-manager",
        id,
        &expected,
        &name,
    ]);
    unsafe {
        command.pre_exec(move || {
            if libc::write(member.as_raw_fd(), b"0".as_ptr().cast(), 1) == 1 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        });
    }
    let output = command.output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let proof: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(proof["status"], "PASS");
    for path in [&manager, &pressure, &group] {
        fs::remove_dir(path)?;
    }
    if added {
        fs::write("/sys/fs/cgroup/cgroup.subtree_control", b"-memory")?;
    }
    Ok(proof)
}
pub(super) fn reopen(id: &str) -> io::Result<Value> {
    let proof: Value = serde_json::from_slice(&fs::read(path("service-preparation-memory.json"))?)?;
    assert_eq!(proof["planId"], id);
    let before = native()?;
    assert_eq!(proof["nativeSha256"], before);
    let mut recovery = RecoveryService::open(&base().join("config"))?;
    assert_eq!(recovery.inspect()?, vec![(id.into(), State::Cancelled)]);
    assert_eq!(
        recovery.reconcile_workloads()?,
        vec![(id.into(), State::Cancelled)]
    );
    assert!(recovery.reconstruct(&id[3..]).is_err());
    drop(recovery);
    let mut service = Service::open(&base().join("config"))?;
    assert!(service.prepare_reviewed(intent(), id).is_err());
    drop(service);
    verify_no_reconstruction(
        id,
        proof["prepared"]["recovery"]["receipt"]["manifestSha256"]
            .as_str()
            .unwrap(),
    )?;
    assert_eq!(before, native()?);
    no_backing_loops()?;
    let result = json!({"status":"PASS","scope":"originalCancelledPreparationNewKernelOnly","planId":id,
        "recordState":"cancelled","noApplyingHistory":true,"reconstructionRejected":true,"replayRejected":true,
        "nativeUnmodified":true,"liveRestore":false,"canExecute":false,"transactionFinalized":false});
    save("service-preparation-reopen.json", &result)?;
    Ok(result)
}
