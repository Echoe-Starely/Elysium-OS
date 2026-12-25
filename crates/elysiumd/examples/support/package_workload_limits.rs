// Disposable fixture: original reviewed preparation, real cgroup mutations and
// private recovery. No production fault parameter or synthetic journal binding.
use super::linux::{create, intent, native, paths};
use elysiumd::{
    package_candidate_service::{RecoveryService, Service},
    package_candidate_worker::{Paths, Worker},
    package_native_lock::NativeApkLock,
    package_transaction::{Plan, State},
    package_transaction_store::Store,
    package_workload::{Candidate, Quiescent},
    package_workload_handoff::{Context, Handoff},
    package_workspace_mount::private::Namespace,
    package_workspace_registry::Registry,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    ffi::CStr,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};
const ROOT: &str = "/root/package-workload-limit-tests";
fn invalid(s: &str) -> io::Error {
    io::Error::other(s)
}
fn guard() -> io::Result<()> {
    assert_eq!(
        std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref(),
        Ok("disposable-qemu")
    );
    assert!(fs::read_to_string("/etc/openwrt_release")?.contains("25.12.5"));
    let m = fs::symlink_metadata(ROOT)?;
    assert!(m.is_dir() && m.uid() == 0 && m.mode() & 0o7777 == 0o700);
    assert!(fs::read_dir("/sys/block")?.filter_map(Result::ok).any(|e| {
        let p = e.path();
        fs::read_to_string(p.join("serial"))
            .unwrap_or_default()
            .trim()
            == "ely-limits"
            && fs::read_to_string(p.join("size"))
                .unwrap_or_default()
                .trim()
                == "1572864"
            && fs::read_to_string(p.join("dev")).unwrap_or_default().trim()
                == format!("{}:{}", libc::major(m.dev()), libc::minor(m.dev()))
    }));
    Ok(())
}
fn path(name: &str) -> PathBuf {
    Path::new(ROOT).join(name)
}
fn save(name: &str, value: &Value) -> io::Result<()> {
    save_bytes(name, &serde_json::to_vec(value)?)
}
fn save_bytes(name: &str, bytes: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path(name))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    File::open(ROOT)?.sync_all()
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn control(group: &File, name: &CStr, write: bool) -> io::Result<File> {
    let fd = unsafe {
        libc::openat(
            group.as_raw_fd(),
            name.as_ptr(),
            (if write {
                libc::O_WRONLY
            } else {
                libc::O_RDONLY
            }) | libc::O_NOFOLLOW
                | libc::O_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn read_control(group: &File, name: &CStr) -> io::Result<String> {
    let mut s = String::new();
    control(group, name, false)?
        .take(129)
        .read_to_string(&mut s)?;
    if s.len() > 128 {
        return Err(invalid("fixture control text too long"));
    }
    Ok(s.trim().into())
}
fn change(group: &File, name: &CStr, value: &[u8]) -> io::Result<()> {
    control(group, name, true)?.write_all(value)
}
fn denied<T>(result: io::Result<T>) {
    match result {
        Err(e) => assert_eq!(e.raw_os_error(), Some(libc::EPERM)),
        Ok(_) => panic!("resource drift admitted execution"),
    }
}
fn touch() -> Command {
    let mut c = Command::new("/bin/busybox");
    c.args(["touch", path("unexpected-side-effect").to_str().unwrap()]);
    c
}
fn dummy(payload: &File) -> io::Result<Child> {
    let member = control(payload, c"cgroup.procs", true)?;
    let mut c = Command::new("/bin/busybox");
    c.args(["sleep", "90"])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        c.pre_exec(move || {
            loop {
                let n = libc::write(member.as_raw_fd(), b"0".as_ptr().cast(), 1);
                if n == 1 {
                    return Ok(());
                }
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
        });
    }
    c.spawn()
}
const PRESSURE_BYTES: usize = 192 * 1024 * 1024;
fn pressure_process(pressure_bytes: usize) -> io::Result<()> {
    let mut bytes = vec![0u8; pressure_bytes];
    for (i, page) in bytes.chunks_mut(4096).enumerate() {
        page[0] = (i % 251 + 1) as u8;
    }
    println!("{}", json!({"status":"READY","bytes":bytes.len(),"pid":std::process::id()}));
    io::stdout().flush()?;
    let mut end = [0u8;1];
    let _ = io::stdin().read(&mut end)?;
    std::hint::black_box(&bytes);
    Ok(())
}
fn pressure_child(worker: &File) -> io::Result<Child> {
    pressure_child_kind(worker, "resource-limits-memory-pressure", PRESSURE_BYTES)
}
fn pressure_child_kind(worker: &File, mode: &str, expected_bytes: usize) -> io::Result<Child> {
    let member=control(worker,c"cgroup.procs",true)?;
    let mut command=Command::new("/proc/self/exe");
    command.arg(mode).stdin(Stdio::piped()).stdout(Stdio::piped());
    if mode == "resource-limits-service-preparation-pressure" { command.arg(expected_bytes.to_string()); }
    unsafe {command.pre_exec(move || {
        let n=libc::write(member.as_raw_fd(),b"0".as_ptr().cast(),1);
        if n==1 {Ok(())} else {Err(io::Error::last_os_error())}
    });}
    let mut child=command.spawn()?;
    use std::io::BufRead;
    let mut text=String::new();
    std::io::BufReader::new(child.stdout.take().unwrap()).read_line(&mut text)?;
    let ready:Value=serde_json::from_str(&text)?;
    assert_eq!(ready["status"],"READY");assert_eq!(ready["bytes"],expected_bytes);
    assert_eq!(ready["pid"],child.id());
    assert!(child.try_wait()?.is_none());
    Ok(child)
}
fn memory_denied<T>(result: io::Result<T>) {
    match result {
        Err(e)=>assert_eq!(e.raw_os_error(),Some(libc::ENOMEM)),
        Ok(_)=>panic!("known future execution data admitted without memory headroom"),
    }
}
fn memory_pressure_check(plan:&Plan,scope:&mut Candidate<'_>,observer:&Context,pins:&[File;3],journal:&Path,original:&[u8])->io::Result<Value> {
    let mut late_direct=touch();scope.configure(&mut late_direct)?;
    let mut late_forward=touch();observer.forward(&mut late_forward,true)?;
    let mut waiting=Command::new("/proc/self/exe");
    waiting.args(["resource-limits-memory-worker",&plan.digest()]).stdin(Stdio::piped()).stdout(Stdio::piped());
    observer.forward(&mut waiting,true)?;
    let mut worker=waiting.spawn()?;
    let mut pressure=pressure_child(&pins[1])?;
    let current=read_control(&pins[0],c"memory.current")?.parse::<u64>().map_err(io::Error::other)?;
    assert!(current>=PRESSURE_BYTES as u64);
    assert_eq!(read_control(&pins[0],c"memory.max")?,"536870912");
    assert_eq!(read_control(&pins[2],c"memory.max")?,"268435456");
    memory_denied(scope.configure(&mut touch()));
    memory_denied(observer.forward(&mut touch(),true));
    memory_denied(late_direct.output());memory_denied(late_forward.output());
    observer.forward(&mut Command::new("/bin/false"),false)?;
    worker.stdin.take().unwrap().write_all(b"1")?;
    let output=worker.wait_with_output()?;assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
    let actual_worker:Value=serde_json::from_slice(&output.stdout)?;
    assert_eq!(actual_worker["status"],"PASS");assert_eq!(actual_worker["refusalErrno"],libc::ENOMEM);
    assert_eq!(fs::read(journal.join("003.json"))?,original);
    assert!(!path("unexpected-side-effect").exists());
    drop(pressure.stdin.take());assert!(pressure.wait()?.success());
    let mut released=touch();scope.configure(&mut released)?; // Check only; do not execute a retry.
    let service=File::open("/sys/fs/cgroup/elysium-packages")?;
    let ancestor_original=read_control(&service,c"memory.max")?;
    let ancestor_current=read_control(&service,c"memory.current")?.parse::<u64>().map_err(io::Error::other)?;
    let ancestor_limit=ancestor_current.checked_add(64*1024*1024).unwrap();
    let mut late_ancestor=touch();observer.forward(&mut late_ancestor,true)?;
    change(&service,c"memory.max",ancestor_limit.to_string().as_bytes())?;
    memory_denied(scope.configure(&mut touch()));memory_denied(observer.forward(&mut touch(),true));
    memory_denied(late_ancestor.output());
    observer.forward(&mut Command::new("/bin/false"),false)?;
    assert_eq!(fs::read(journal.join("003.json"))?,original);
    assert!(!path("unexpected-side-effect").exists());
    change(&service,c"memory.max",ancestor_original.as_bytes())?;
    assert_eq!(read_control(&service,c"memory.max")?,ancestor_original);

    Ok(json!({"status":"PASS","scope":"actualOriginalRunMemoryPressureAdmissionOnly","pressureBytes":PRESSURE_BYTES,"observedCurrentBytes":current,
        "requiredFutureBytes":397410304u64,"parentMemoryMax":"536870912","payloadMemoryMax":"268435456","limitsModified":false,
        "configureErrno":libc::ENOMEM,"forwardErrno":libc::ENOMEM,"lateDirectErrno":libc::ENOMEM,"lateForwardErrno":libc::ENOMEM,
        "actualInheritedWorker":actual_worker,"stopObserverForwardable":true,"sideEffectAbsent":true,"originalJournalUnmodified":true,
        "pressureProcessExitedAndReaped":true,"releasedHeadroomReadmittedWithoutExecution":true,
        "ancestor":{"originalMax":ancestor_original,"observedCurrentBytes":ancestor_current,"temporaryLimitBytes":ancestor_limit,"configureErrno":libc::ENOMEM,"forwardErrno":libc::ENOMEM,"lateForwardErrno":libc::ENOMEM,"originalLimitRestored":true,"sideEffectAbsent":true},"packageMutation":false,"canExecute":false}))
}
fn memory_worker(args:&[String])->io::Result<()> {
    assert_eq!(args.len(),7);
    let context=Context::receive_inherited(&args[2],&args[3..])?;
    let mut start=[0u8;1];io::stdin().read_exact(&mut start)?;
    let dirs=paths(&path("accepted"));
    memory_denied(Worker::enter(&context,worker_paths(&dirs)));
    context.verify()?;
    println!("{}",json!({"status":"PASS","scope":"inheritedOriginalWorkerMemoryRefusalOnly","planSha256":args[2],"refusalErrno":libc::ENOMEM,"identityStillValid":true,"canExecute":false}));
    Ok(())
}
fn worker_paths(dirs: &[PathBuf; 7]) -> Paths<'_> {
    Paths {
        recovery_catalog: &dirs[1],
        recovery_images: &dirs[2],
        recovery_root: &dirs[3],
        candidate_catalog: &dirs[4],
        candidate_images: &dirs[5],
        candidate_root: &dirs[6],
    }
}
fn matrix(
    plan: &Plan,
    scope: &mut Candidate<'_>,
    journal: &Path,
) -> io::Result<(Value, Quiescent)> {
    let record = scope.admitted_record()?;
    let pins = scope.sandbox_handles()?;
    let parent_id = (pins[0].metadata()?.dev(), pins[0].metadata()?.ino());
    let original = fs::read(journal.join("003.json"))?;
    let mut observer_command = Command::new("/bin/false");
    let _handoff = Handoff::observer(plan, scope, &mut observer_command)?;
    let handles = observer_command
        .get_args()
        .map(|s| s.to_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(handles.len(), 4);
    // This fixture is a dedicated single-thread manager. Consume only the real
    // inherited handles retained by the original Handoff's Command, not JSON.
    let observer = Context::observer_inherited(&plan.digest(), &handles)?;
    observer.verify()?;
    let mut payload = dummy(&pins[2])?;
    assert!(payload.try_wait()?.is_none());
    let member = fs::read_to_string(format!("/proc/{}/cgroup", payload.id()))?;
    assert_eq!(member.trim(), format!("0::{}", observer.payload_path()?));
    let memory = memory_pressure_check(plan, scope, &observer, &pins, journal, &original)?;
    let cases: [(bool, &CStr, &[u8], &[u8]); 8] = [
        (false, c"pids.max", b"128", b"129"),
        (false, c"memory.max", b"536870912", b"536875008"),
        (false, c"memory.swap.max", b"0", b"4096"),
        (false, c"cpu.max", b"20000 100000", b"30000 100000"),
        (true, c"pids.max", b"64", b"65"),
        (true, c"memory.max", b"268435456", b"268439552"),
        (true, c"memory.swap.max", b"0", b"4096"),
        (true, c"cpu.max", b"100000 100000", b"90000 100000"),
    ];
    let mut rows = vec![];
    let mut progress = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path("progress.jsonl"))?;
    for (payload_branch, name, expected, changed) in cases {
        let group = if payload_branch { &pins[2] } else { &pins[0] };
        assert_eq!(
            read_control(group, name)?,
            std::str::from_utf8(expected).unwrap()
        );
        let mut late_direct = touch();
        scope.configure(&mut late_direct)?;
        let mut late_forward = touch();
        observer.forward(&mut late_forward, true)?;
        change(group, name, changed)?;
        assert_eq!(
            read_control(group, name)?,
            std::str::from_utf8(changed).unwrap()
        );
        observer.verify()?;
        assert_eq!(
            parent_id,
            (pins[0].metadata()?.dev(), pins[0].metadata()?.ino())
        );
        denied(scope.configure(&mut touch()));
        denied(observer.forward(&mut touch(), true));
        denied(late_direct.output());
        denied(late_forward.output());
        let mut stop_only = Command::new("/bin/false");
        observer.forward(&mut stop_only, false)?;
        let mut guardian = Command::new("/bin/false");
        let _stop_handoff = Handoff::observer(plan, scope, &mut guardian)?;
        assert_eq!(fs::read(journal.join("003.json"))?, original);
        assert!(!path("unexpected-side-effect").exists());
        let row = json!({"role":if payload_branch{"payload"}else{"parent"},"control":name.to_str().unwrap(),
            "original":std::str::from_utf8(expected).unwrap(),"observed":read_control(group,name)?,
            "configureErrno":libc::EPERM,"forwardErrno":libc::EPERM,"lateDirectErrno":libc::EPERM,"lateForwardErrno":libc::EPERM,
            "sameParentIdentity":true,"originalJournalUnmodified":true,"stopObserverForwardable":true,"newStopHandoffPrepared":true,"sideEffectAbsent":true});
        progress.write_all(&serde_json::to_vec(&row)?)?;
        progress.write_all(b"\n")?;
        progress.sync_all()?;
        rows.push(row);
        // QA alone restores this one control to exercise the next case. No
        // production refusal path changes controls or retries the operation.
        change(group, name, expected)?;
    }
    let mut child = Command::new("/proc/self/exe");
    child.args([
        "resource-limits-worker",
        &plan.digest(),
        &payload.id().to_string(),
    ]);
    observer.forward(&mut child, true)?;
    let output = child.output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let worker: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(worker["status"], "PASS");
    assert_eq!(worker["planSha256"], plan.digest());
    let status = payload.wait()?;
    assert_eq!(status.signal(), Some(libc::SIGKILL));
    assert_eq!(read_control(&pins[2], c"memory.max")?, "268439552");
    denied(scope.configure(&mut touch()));
    denied(observer.forward(&mut touch(), true));
    let mut cleanup_pressure = pressure_child(&pins[1])?;
    let pressure_at_stop = read_control(&pins[0], c"memory.current")?.parse::<u64>().map_err(io::Error::other)?;
    assert!(pressure_at_stop >= PRESSURE_BYTES as u64);
    let proof = observer.stop_owned()?;
    assert_eq!(cleanup_pressure.wait()?.signal(), Some(libc::SIGKILL));
    proof.verify(&record)?;
    scope.quiesce()?.verify(&record)?;
    assert_eq!(read_control(&pins[0], c"cgroup.freeze")?, "1");
    assert!(
        read_control(&pins[0], c"cgroup.events")?
            .lines()
            .any(|s| s == "populated 0")
    );
    assert_eq!(read_control(&pins[2], c"memory.max")?, "268439552");
    assert_eq!(fs::read(journal.join("003.json"))?, original);
    Ok((
        json!({"record":record,"controls":rows,"worker":worker,"memoryAdmission":memory,
        "memoryPressureAtStopBytes":pressure_at_stop,"memoryPressureKilledAndReaped":true,"originalApplyingSha256":digest(&original),
        "payloadPid":payload.id(),"payloadTerminalStatus":status.into_raw(),"payloadSignal":9,"payloadReaped":true,
        "parentFrozenEmpty":true,"policyStillChangedAfterStop":true,"sameOriginalCandidate":true}),
        proof,
    ))
}
fn worker(args: &[String]) -> io::Result<()> {
    assert_eq!(args.len(), 8);
    let plan = &args[2];
    let pid: u32 = args[3].parse().unwrap();
    assert!(pid > 1);
    let context = Context::receive_inherited(plan, &args[4..])?;
    let dirs = paths(&path("accepted"));
    let _worker = Worker::enter(&context, worker_paths(&dirs))?;
    let member = fs::read_to_string("/proc/self/cgroup")?;
    assert!(member.trim().ends_with("/worker"));
    let payload = File::open(format!("/sys/fs/cgroup{}", context.payload_path()?))?;
    assert_eq!(
        fs::read_to_string(format!("/proc/{pid}/cgroup"))?.trim(),
        format!("0::{}", context.payload_path()?)
    );
    assert_eq!(read_control(&payload, c"memory.max")?, "268435456");
    change(&payload, c"memory.max", b"268439552")?;
    denied(Worker::enter(&context, worker_paths(&dirs)));
    context.verify()?;
    assert!(context.stop_owned().is_err()); // A worker cannot become its guardian.
    context.stop_payload()?;
    context.verify()?;
    assert_eq!(read_control(&payload, c"memory.max")?, "268439552");
    println!(
        "{}",
        json!({"status":"PASS","scope":"actualInheritedWorkerLimitCheckOnly","planSha256":plan,
        "pid":std::process::id(),"membership":member.trim(),"refusalErrno":libc::EPERM,"identityStillValid":true,
        "originalPayloadStopped":true,"policyStillChanged":true,"helperSha256":digest(&fs::read("/proc/self/exe")?),"canExecute":false})
    );
    Ok(())
}
fn seed(id: &str) -> io::Result<()> {
    let service_preparation = service_preparation_memory::capture(id)?;
    let before = native()?;
    let p = path("accepted");
    let dirs = paths(&p);
    let mut service = create(&p)?;
    let mut session = service.prepare_reviewed(intent(), id)?;
    let prepared = session.prepare_frozen_update(
        Path::new("/root/package-artifact-cache"),
        &p.join("staging"),
    )?;
    session.validate()?;
    assert_eq!(
        NativeApkLock::acquire().err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    let cg = Path::new("/sys/fs/cgroup/elysium-packages");
    let parent_before = fs::read_to_string("/sys/fs/cgroup/cgroup.subtree_control")?;
    let mut added = vec![];
    for name in ["cpu", "memory", "pids"] {
        if !parent_before.split_whitespace().any(|s| s == name) {
            fs::write("/sys/fs/cgroup/cgroup.subtree_control", format!("+{name}"))?;
            added.push(name)
        }
    }
    if !cg.exists() {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(cg)?;
    }
    let own_before = fs::read_to_string(cg.join("cgroup.subtree_control"))?;
    fs::write(cg.join("cgroup.subtree_control"), b"+cpu +memory +pids")?;
    let preparation_memory = preparation_memory::capture(id, &dirs[0].join(id))?;
    let (checks, proof) = session.with_original(|preparation, selected| {
        let mut registry = Registry::open(selected.recovery_catalog, selected.recovery_images)?;
        let mut namespace = Namespace::enter()?;
        registry.with_recovery_plan(id.strip_prefix("tx-").unwrap(), |image| {
            namespace.with_mount(image, selected.recovery_root, |root, _| {
                save_bytes(
                    "backup-manifest.json",
                    &fs::read(root.join("backup/manifest.json"))?,
                )?;
                preparation.with_owned_candidate(
                    &root.join("backup"),
                    &root.join("service-baseline"),
                    |plan, scope| {
                        assert_eq!(format!("tx-{}", plan.digest()), id);
                        matrix(plan, scope, &dirs[0].join(id))
                    },
                )
            })
        })
    })?;
    drop(service);
    let mut journal = Store::open(&dirs[0].join(id))?;
    let applying = journal.latest().clone();
    assert_eq!(applying.state, State::Applying);
    proof.verify(&applying)?;
    journal.reconcile_quiescent(&proof)?;
    let recovered = journal.latest().clone();
    assert_eq!(recovered.state, State::RecoveryRequired);
    drop(journal);
    let run = recovered.workload.as_ref().unwrap();
    fs::write(
        cg.join(format!("run-{}/cgroup.subtree_control", run.run_id)),
        b"-cpu -memory -pids",
    )?;
    for name in ["cpu", "memory", "pids"] {
        if !own_before.split_whitespace().any(|s| s == name) {
            fs::write(cg.join("cgroup.subtree_control"), format!("-{name}"))?
        }
    }
    for name in added.iter().rev() {
        fs::write("/sys/fs/cgroup/cgroup.subtree_control", format!("-{name}"))?;
    }
    assert_eq!(before, native()?);
    let result = json!({"status":"PASS","scope":"reviewedOriginalResourceLimitAdmissionOnly","planId":id,
        "bootId":fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim(),"nativeSha256":before,
        "prepared":prepared,"checks":checks,"preparationMemory":preparation_memory,"servicePreparationMemory":service_preparation,"record":recovered,"originalStoreReconciledWithQuiescence":true,
        "nativeUnmodified":true,"packageMutation":false,"canExecute":false,"transactionFinalized":false});
    save("proof.json", &result)?;
    println!("{result}");
    Ok(())
}
fn reopen(id: &str) -> io::Result<()> {
    let seed: Value = serde_json::from_slice(&fs::read(path("proof.json"))?)?;
    assert_eq!(seed["planId"], id);
    let before = native()?;
    assert_eq!(seed["nativeSha256"], before);
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    assert_ne!(seed["bootId"], boot.trim());
    let config = path("accepted/config");
    let mut service = RecoveryService::open(&config)?;
    assert_eq!(
        service.inspect()?,
        vec![(id.into(), State::RecoveryRequired)]
    );
    service.reconcile_workloads()?;
    let recovered = service.reconstruct(id.strip_prefix("tx-").unwrap())?;
    assert_eq!(
        serde_json::to_value(&recovered)?["restored"]["manifestSha256"],
        seed["prepared"]["recovery"]["receipt"]["manifestSha256"]
    );
    assert!(
        service
            .reconstruct(id.strip_prefix("tx-").unwrap())
            .is_err()
    );
    drop(service);
    let mut service = Service::open(&config)?;
    assert!(service.prepare_reviewed(intent(), id).is_err());
    drop(service);
    assert_eq!(before, native()?);
    let result = json!({"status":"PASS","scope":"resourceLimitDriftNewKernelPrivateRecoveryOnly","planId":id,
        "newKernel":true,"originalBootId":seed["bootId"],"bootId":boot.trim(),"recovered":recovered,
        "recordState":"recoveryRequired","replayRejected":true,"repeatReconstructionRefused":true,"nativeUnmodified":true,
        "liveRestore":false,"canExecute":false,"transactionFinalized":false});
    let mut result=result;
    result["servicePreparationMemory"]=service_preparation_memory::reopen(id)?;
    save("reopen.json", &result)?;
    println!("{result}");
    Ok(())
}
pub(super) fn run(args: &[String]) -> io::Result<()> {
    guard()?;
    if args.get(1).is_some_and(|s| s == "resource-limits-service-preparation-manager") { return service_preparation_memory::manager(args); }
    if args.get(1).is_some_and(|s| s == "resource-limits-service-preparation-pressure") {
        assert_eq!(args.len(),3);let bytes:usize=args[2].parse().unwrap();assert!((4096..=448*1024*1024).contains(&bytes));return pressure_process(bytes);
    }
    if args.get(1).is_some_and(|s| s == "resource-limits-memory-pressure") { return pressure_process(PRESSURE_BYTES); }
    if args.get(1).is_some_and(|s| s == "resource-limits-preparation-pressure") { return pressure_process(64*1024*1024); }
    if args.get(1).is_some_and(|s| s == "resource-limits-preparation-source") { return preparation_memory::source(args); }
    if args.get(1).is_some_and(|s| s == "resource-limits-memory-worker") { return memory_worker(args); }
    if args.get(1).is_some_and(|s| s == "resource-limits-worker") {
        return worker(args);
    }
    assert_eq!(args.len(), 3);
    assert!(elysiumd::package_plan_review::valid_id(&args[2]));
    match args[1].as_str() {
        "resource-limits" => seed(&args[2]),
        "resource-limits-reopen" => reopen(&args[2]),
        _ => Err(invalid("unknown resource fixture mode")),
    }
}

mod preparation_memory { include!("package_preparation_memory.rs"); }

mod service_preparation_memory { include!("package_service_preparation_memory.rs"); }
