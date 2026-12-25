//! Actual QEMU boot-boundary ownership recovery, independent of APK fixture tree.
use elysiumd::{
    package_coordinator::Coordinator,
    package_service_state::{Snapshot, store::Stored},
    package_transaction::{Plan, State},
    package_transaction_store::Store,
    package_workload::{Quiescent, Workload},
};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, PermissionsExt},
    },
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
const ROOT: &str = "/root/package-owned-reboot";
const GROUP: &str = "/sys/fs/cgroup/elysium-packages";
fn check(ok: bool, s: &str) -> io::Result<()> {
    if ok { Ok(()) } else { Err(io::Error::other(s)) }
}
fn guard() -> io::Result<()> {
    check(
        std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref() == Ok("disposable-qemu"),
        "disposable reboot guest required",
    )
}
fn provision() -> io::Result<()> {
    fs::create_dir(GROUP)?;
    fs::set_permissions(GROUP, fs::Permissions::from_mode(0o700))
}
pub fn seed() -> Result<Value, String> {
    seed_inner().map_err(|e| e.to_string())
}
fn seed_inner() -> io::Result<Value> {
    guard()?;
    let _controls =
        super::resources::Controllers::enable_for_disposable_guest().map_err(io::Error::other)?;
    if super::owned_execution::enabled() {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(GROUP)?;
        check(
            meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o7777 == 0o700,
            "existing owned service root untrusted",
        )?;
    } else {
        provision()?;
    }
    fs::write(
        format!("{GROUP}/cgroup.subtree_control"),
        b"+cpu +memory +pids",
    )?;
    fs::DirBuilder::new().mode(0o700).create(ROOT)?;
    let root = Path::new(ROOT);
    let plan: Plan = serde_json::from_value(
        json!({"action":"install","package":"sample","beforeFingerprint":"b".repeat(64),"changes":[{"action":"install","package":"sample","fromVersion":null,"toVersion":"2-r0"}]}),
    )?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(root.join("source"))?;
    fs::write(root.join("source/data"), b"before-reboot")?;
    let backup = elysiumd::package_candidate_tree::capture(
        &root.join("source"),
        &root.join("backup"),
        plan.digest(),
    )
    .map_err(io::Error::other)?;
    let snapshot = Snapshot::parse(&plan.digest(), b"{}").map_err(io::Error::other)?;
    let services = Stored::create(&root.join("services"), &snapshot).map_err(io::Error::other)?;
    let mut coordinator = Coordinator::initialize(&root.join("journal"))?;
    coordinator.begin(plan.clone())?;
    coordinator.bind_recovery(&backup, &services)?;
    drop(coordinator);
    drop(services);
    drop(backup);
    fs::write(root.join("plan.json"), serde_json::to_vec(&plan)?)?;
    let mut store = Store::open(&root.join("journal").join(format!("tx-{}", plan.digest())))?;
    let owned = Workload::create(&plan)?;
    let binding = owned.binding().clone();
    store.record_applying_with_workload(&plan.before_fingerprint, binding.clone())?;
    check(
        Quiescent::after_reboot(store.latest()).is_err(),
        "same boot proof admitted",
    )?;
    let disk = File::open(root)?;
    if unsafe { libc::syncfs(disk.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", "setsid /bin/sleep 300 & wait"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    owned.configure(&mut store, &mut command)?;
    let mut child = command.spawn()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let group = format!("{GROUP}/run-{}", binding.run_id);
    loop {
        check(child.try_wait()?.is_none(), "reboot workload exited")?;
        if fs::read_to_string(format!("{group}/cgroup.procs"))?
            .lines()
            .count()
            >= 2
        {
            break;
        }
        check(Instant::now() < deadline, "reboot descendants not present")?;
        std::thread::sleep(Duration::from_millis(10));
    }
    println!(
        "{}",
        json!({"scope":"disposableOwnedWorkloadBeforeReboot","workload":binding,"recordSha256":store.latest().digest(),"liveDescendants":true,"acknowledgedSync":true,"canExecute":false})
    );
    io::stdout().flush()?;
    // No destructors: journal/owner descriptors disappear, actual members and
    // controller settings survive until this test VM is forcibly terminated.
    unsafe {
        libc::_exit(77);
    }
}
pub fn recover() -> Result<Value, String> {
    recover_inner().map_err(|e| e.to_string())
}
fn recover_inner() -> io::Result<Value> {
    guard()?;
    let root = Path::new(ROOT);
    let plan: Plan = serde_json::from_slice(&fs::read(root.join("plan.json"))?)?;
    plan.validate().map_err(io::Error::other)?;
    let path = root.join("journal").join(format!("tx-{}", plan.digest()));
    let mut store = Store::open(&path)?;
    let original = store.latest().clone();
    let binding = original
        .workload
        .clone()
        .ok_or_else(|| io::Error::other("reboot ownership missing"))?;
    check(
        original.state == State::Applying && original.plan == plan,
        "reboot history not applying",
    )?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned();
    check(boot != binding.boot_id, "real kernel reboot missing")?;
    check(!Path::new(GROUP).exists(), "unexpected reboot service root")?;
    check(
        Quiescent::after_reboot(&original).is_err(),
        "unprovisioned root accepted",
    )?;
    provision()?;
    check(
        Workload::reopen(&original).is_err(),
        "old inode adopted in new boot",
    )?;
    check(
        store.reconcile_interruption().is_err(),
        "reboot journal bypassed kernel proof",
    )?;
    let group = format!("{GROUP}/run-{}", binding.run_id);
    fs::create_dir(&group)?;
    check(
        Quiescent::after_reboot(&original).is_err(),
        "conflicting new-boot group accepted",
    )?;
    check(
        Path::new(&group).is_dir(),
        "conflicting new group was removed",
    )?;
    fs::remove_dir(&group)?;
    let proof = Quiescent::after_reboot(&original)?;
    proof.verify(&original)?;
    fs::create_dir(&group)?;
    check(
        proof.verify(&original).is_err(),
        "proof ignored new conflicting group",
    )?;
    fs::remove_dir(&group)?;
    proof.verify(&original)?;
    drop(proof);
    drop(store);
    fs::remove_dir(GROUP)?;
    let startup = super::startup::after_reboot(root)?;
    let mut coordinator = Coordinator::open(&root.join("journal"))?;
    let receipt = coordinator.with_owned_recovery_inputs(
        &format!("tx-{}", plan.digest()),
        &root.join("backup"),
        &root.join("services"),
        |inputs| {
            check(
                Coordinator::open(&root.join("journal"))
                    .err()
                    .is_some_and(|e| e.kind() == io::ErrorKind::WouldBlock),
                "reboot recovery lost coordination",
            )?;
            check(
                Store::open(&path)
                    .err()
                    .is_some_and(|e| e.kind() == io::ErrorKind::WouldBlock),
                "reboot recovery lost journal",
            )?;
            inputs.reconstruct(&root.join("restored"))?;
            inputs.receipt()
        },
    )?;
    check(
        fs::read(root.join("restored/data"))? == b"before-reboot",
        "reboot restoration differs",
    )?;
    drop(coordinator);
    let store = Store::open(&path)?;
    check(
        store.latest().state == State::RecoveryRequired
            && store.latest().workload == Some(binding.clone()),
        "reboot lost immutable workload history",
    )?;
    check(
        !Path::new(&group).exists(),
        "reboot recovery created old workload",
    )?;
    let result = json!({"scope":"disposableOwnedWorkloadAfterReboot","bootId":boot,"workload":binding,
        "originalRecordSha256":original.digest(),"currentRecordSha256":store.latest().digest(),"unprovisionedRootRejected":true,
        "oldInodeNotAdopted":true,"conflictingGroupPreserved":true,"proofRevalidated":true,
        "coordinatorAndHistoryHeld":true,"preRebootFilesRestored":true,"productStartup":startup,"journalState":"recoveryRequired","receipt":receipt,"canExecute":false});
    drop(store);
    fs::remove_dir(GROUP)?;
    Ok(result)
}
