use super::*;
mod task {
    include!("package_service_task.rs");
}
pub(super) fn run_task(queued: bool) -> io::Result<()> {
    task::run(queued)
}
pub(super) fn run_native_task() -> io::Result<()> {
    task::run_native()
}
pub(super) fn receive_task_worker(args: &[String]) -> io::Result<()> {
    elysiumd::package_dispatch_transport::receive_active_inherited(args, task::run_worker)
}
use elysiumd::package_activation::{Activation, Outcome, RpcdRelease, Service};
use std::{
    ffi::{CStr, CString},
    io::Write,
    os::unix::{ffi::OsStrExt, process::CommandExt},
    process::{Child, Command, Stdio},
    ptr, thread,
    time::{Duration, Instant},
};

struct Daemon(Child);

impl Daemon {
    fn start(program: &Path, socket: &Path) -> io::Result<Self> {
        Self::spawn(&mut Command::new(program), socket)
    }

    fn spawn(command: &mut Command, socket: &Path) -> io::Result<Self> {
        command
            .arg("-s")
            .arg(socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(Self)
    }

    fn stop(&mut self) -> io::Result<()> {
        if self.0.try_wait()?.is_none() {
            self.0.kill()?;
            self.0.wait()?;
        }
        Ok(())
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

const ORIGINAL: &str = "original";
const SAMPLE: &str = "elysium_sample";
const CONFIG_FILES: [&str; 2] = ["rpcd", SAMPLE];
const MIGRATION: &str = "/etc/uci-defaults/50-migrate-rpcd-ubus-sock.sh";

pub(super) fn accounting() -> bool {
    std::env::var_os("ELYSIUM_RPCD_APK_STATE").as_deref() == Some("1".as_ref())
}

pub(super) fn finalizing() -> bool {
    std::env::var_os("ELYSIUM_RPCD_FINALIZE").as_deref() == Some("1".as_ref())
}

pub(super) fn failing_health() -> bool {
    std::env::var_os("ELYSIUM_RPCD_FAIL_HEALTH").as_deref() == Some("1".as_ref())
}

pub(super) fn installed_rpcd() -> io::Result<String> {
    use elysiumd::package_inventory::{PackageManager, parse_database};
    let database = fs::read_to_string("/lib/apk/db/installed")?;
    parse_database(PackageManager::Apk, &database)
        .map_err(io::Error::other)?
        .into_iter()
        .find(|package| package.name == "rpcd")
        .map(|package| package.version)
        .ok_or_else(|| io::Error::other("installed rpcd record missing"))
}

fn switch(
    activation: &Activation,
    release: &RpcdRelease,
    journal: &mut elysiumd::package_transaction_store::Store,
    service: &mut Rpcd,
) -> io::Result<Outcome> {
    if finalizing() {
        activation.switch_rpcd_transaction(release, journal, service)
    } else if accounting() {
        activation.switch_rpcd_with_apk(release, service)
    } else {
        activation.switch_rpcd(release, service)
    }
}

fn boot_id() -> io::Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned())
}

fn publish_evidence(root: &Path, name: &str, proof: &Value) -> io::Result<()> {
    let scratch = root.join(format!(".{name}-next"));
    let mut file = fs::File::create(&scratch)?;
    file.write_all(&serde_json::to_vec(proof)?)?;
    file.sync_all()?;
    fs::rename(&scratch, root.join(name))?;
    fs::File::open(root)?.sync_all()
}

fn config_hashes(root: &Path) -> io::Result<Value> {
    let hash = |name| fs::read(root.join(name)).map(|bytes| format!("{:x}", Sha256::digest(bytes)));
    Ok(json!({"rpcd":hash("rpcd")?,"sample":hash(SAMPLE)?}))
}

fn c_path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)
}

fn mount(source: Option<&CStr>, target: &CStr, flags: libc::c_ulong) -> io::Result<()> {
    if unsafe {
        libc::mount(
            source.map_or(ptr::null(), CStr::as_ptr),
            target.as_ptr(),
            ptr::null(),
            flags,
            ptr::null(),
        )
    } == 0
    {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

struct Rpcd {
    root: PathBuf,
    socket: PathBuf,
    process: Option<Daemon>,
    inject_health_failure: bool,
    starts: u32,
    trial: bool,
    boot_id: String,
    pause_before_commit: bool,
    original_apk_sha256: String,
}

impl Rpcd {
    fn executable(&self, release: &str) -> PathBuf {
        if release == ORIGINAL {
            PathBuf::from("/sbin/rpcd")
        } else {
            self.root.join(format!("rpcd-{release}"))
        }
    }

    fn module(&self, release: &str) -> PathBuf {
        if release == ORIGINAL {
            PathBuf::from("/usr/lib/rpcd/ucode.so")
        } else {
            self.root.join(format!("ucode-{release}.so"))
        }
    }

    fn configuration(&self, release: &str) -> PathBuf {
        self.root.join(format!("config-{release}"))
    }

    fn sync_configuration(&self, release: &str) -> io::Result<()> {
        let config = self.configuration(release);
        for name in CONFIG_FILES {
            fs::File::open(config.join(name))?.sync_all()?;
        }
        fs::File::open(config)?.sync_all()
    }

    fn running_executable(&self) -> PathBuf {
        PathBuf::from(format!(
            "/proc/{}/exe",
            self.process.as_ref().unwrap().0.id()
        ))
    }

    fn ubus(&self, object: &str, method: &str, payload: Value) -> io::Result<Value> {
        let result = elysiumd::package_command::capture(
            Command::new("/bin/ubus").arg("-s").arg(&self.socket).args([
                "-t",
                "1",
                "call",
                object,
                method,
                &payload.to_string(),
            ]),
            16384,
            Duration::from_secs(2),
            false,
        )
        .map_err(io::Error::other)?;
        if !result.status.success() {
            return Err(io::Error::other(format!(
                "private {object}.{method} failed: {}",
                String::from_utf8_lossy(&result.stderr)
            )));
        }
        if result.stdout.is_empty() {
            Ok(Value::Null)
        } else {
            Ok(serde_json::from_slice(&result.stdout)?)
        }
    }

    fn markers(&self, expected: &str) -> io::Result<()> {
        for config in CONFIG_FILES {
            let observed = self.ubus(
                "uci",
                "get",
                json!({"config":config,"section":"elysium_probe"}),
            )?;
            if observed["values"]["marker"] != expected {
                return Err(io::Error::other(format!(
                    "unexpected marker in {config}: {observed}"
                )));
            }
        }
        Ok(())
    }

    fn write_markers(&self, marker: &str) -> io::Result<()> {
        for config in CONFIG_FILES {
            self.ubus(
                "uci",
                "set",
                json!({"config":config,"section":"elysium_probe","values":{"marker":marker}}),
            )?;
            self.ubus("uci", "commit", json!({"config":config}))?;
        }
        self.markers(marker)
    }

    fn check_module(&self, release: &str) -> io::Result<()> {
        let module = fs::metadata(self.module(release))?;
        let pid = self.process.as_ref().unwrap().0.id();
        let maps = fs::read_to_string(format!("/proc/{pid}/maps"))?;
        let device = format!(
            "{:02x}:{:02x}",
            libc::major(module.dev()),
            libc::minor(module.dev())
        );
        let inode = module.ino().to_string();
        if !maps.lines().any(|line| {
            let mut fields = line.split_whitespace().skip(3);
            fields.next() == Some(device.as_str()) && fields.next() == Some(inode.as_str())
        }) {
            return Err(io::Error::other(
                "private rpcd did not map the expected ucode module",
            ));
        }
        Ok(())
    }
}

impl Service for Rpcd {
    fn stop(&mut self) -> io::Result<()> {
        if let Some(mut process) = self.process.take() {
            process.stop()?;
        }
        self.trial = false;
        Ok(())
    }

    fn prepare_switch(&mut self, active: &str, candidate: &str) -> io::Result<()> {
        assert!(self.process.is_none());
        let source = self.configuration(active);
        let target = self.configuration(candidate);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&target)?;
        for name in CONFIG_FILES {
            fs::copy(source.join(name), target.join(name))?;
        }
        self.trial = true;
        Ok(())
    }

    fn start(&mut self, release: &str) -> io::Result<()> {
        self.starts += 1;
        let scratch = self.root.join(format!(
            "run-{}-{}-{}",
            self.boot_id,
            std::process::id(),
            self.starts
        ));
        fs::DirBuilder::new().mode(0o700).create(&scratch)?;
        fs::create_dir(scratch.join("run"))?;
        let scratch = c_path(&scratch)?;
        let config = c_path(&self.configuration(release))?;
        let module = (release != ORIGINAL)
            .then(|| c_path(&self.module(release)))
            .transpose()?;
        let mut command = Command::new(self.executable(release));
        // The private bus stays outside the three mount targets. Both the
        // installed rpcd and candidate get their own UCI/runtime view.
        unsafe {
            command.pre_exec(move || {
                if libc::unshare(libc::CLONE_NEWNS) != 0 {
                    return Err(io::Error::last_os_error());
                }
                mount(None, c"/", libc::MS_REC | libc::MS_PRIVATE)?;
                mount(Some(&config), c"/etc/config", libc::MS_BIND)?;
                mount(Some(&scratch), c"/tmp", libc::MS_BIND)?;
                if let Some(module) = &module {
                    mount(Some(module), c"/usr/lib/rpcd/ucode.so", libc::MS_BIND)?;
                }
                Ok(())
            });
        }
        self.process = Some(Daemon::spawn(&mut command, &self.socket)?);
        Ok(())
    }

    fn check_health(&mut self, release: &str) -> io::Result<()> {
        if self.process.is_none() {
            return Err(io::Error::other("private rpcd is stopped"));
        }
        let observed = fs::metadata(self.running_executable())?;
        let expected = fs::metadata(self.executable(release))?;
        if (observed.dev(), observed.ino()) != (expected.dev(), expected.ino()) {
            return Err(io::Error::other("running rpcd executable differs"));
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if self.ubus("session", "list", json!({})).is_ok() {
                self.check_module(release)?;
                if self.trial {
                    self.markers("baseline")?;
                    if self.inject_health_failure {
                        self.write_markers("failed-candidate")?;
                        return Err(io::Error::other("injected candidate health failure"));
                    }
                    self.write_markers(if self.pause_before_commit {
                        "interrupted"
                    } else {
                        "committed"
                    })?;
                }
                return Ok(());
            }
            thread::sleep(Duration::from_millis(50));
        }
        Err(io::Error::other(
            "private rpcd did not answer a session RPC",
        ))
    }

    fn sync_switch(&mut self, candidate: &str) -> io::Result<()> {
        self.sync_configuration(candidate)?;
        if self.pause_before_commit {
            self.markers("interrupted")?;
            fs::File::open("/etc/config/rpcd")?.sync_all()?;
            fs::File::open("/etc/config")?.sync_all()?;
            let state: Value =
                serde_json::from_slice(&fs::read(self.root.join("activation.json"))?)?;
            assert_eq!(state["active"], ORIGINAL);
            assert_eq!(state["pending"], candidate);
            let apk_accounting = state.get("apk").is_some_and(Value::is_object);
            let proof = json!({
                "bootId":self.boot_id,
                "state":state,
                "candidateRelease":candidate,
                "originalFiles":config_hashes(&self.configuration(ORIGINAL))?,
                "candidateFiles":config_hashes(&self.configuration(candidate))?,
                "candidateServing":true,
                "apkAccounting":apk_accounting,
                "originalApkSha256":self.original_apk_sha256,
                "candidateApkSha256":native()?,
                "installedRpcd":installed_rpcd()?,
                "systemConfigSha256":format!("{:x}", Sha256::digest(fs::read("/etc/config/rpcd")?))
            });
            publish_evidence(&self.root, "before-commit.json", &proof)?;
            thread::sleep(Duration::from_secs(50));
            return Err(io::Error::other(
                "guest was not restarted during the pending switch",
            ));
        }
        self.trial = false;
        Ok(())
    }
}

fn private_service(root: PathBuf) -> io::Result<(Daemon, Rpcd)> {
    let socket = root.join("ubus.sock");
    let mut bus = Daemon::start(Path::new("/sbin/ubusd"), &socket)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !socket.exists() {
        if bus.0.try_wait()?.is_some() || Instant::now() >= deadline {
            return Err(io::Error::other("private ubus did not start"));
        }
        thread::sleep(Duration::from_millis(20));
    }
    let service = Rpcd {
        root,
        socket,
        process: None,
        inject_health_failure: true,
        starts: 0,
        trial: false,
        boot_id: boot_id()?,
        pause_before_commit: false,
        original_apk_sha256: native()?,
    };
    Ok((bus, service))
}

pub(super) fn verify(
    release: &RpcdRelease,
    journal: &mut elysiumd::package_transaction_store::Store,
) -> io::Result<Value> {
    let root = path("rpcd-release");
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    let (_bus, mut service) = private_service(root.clone())?;
    let original = service.configuration(ORIGINAL);
    fs::DirBuilder::new().mode(0o700).create(&original)?;
    let mut rpcd_config = fs::read("/etc/config/rpcd")?;
    let baseline = b"\nconfig sample 'elysium_probe'\n\toption marker 'baseline'\n";
    rpcd_config.extend_from_slice(baseline);
    fs::write(original.join("rpcd"), &rpcd_config)?;
    fs::write(original.join(SAMPLE), baseline)?;
    service.sync_configuration(ORIGINAL)?;
    let activation = Activation::open(&root)?;
    let original_apk = native()?;
    if accounting() {
        assert!(!Path::new(MIGRATION).exists());
    }
    activation.initialize(ORIGINAL)?;
    service.start(ORIGINAL)?;
    service.check_health(ORIGINAL)?;
    service.markers("baseline")?;
    if !finalizing() || failing_health() {
        assert_eq!(
            switch(&activation, release, journal, &mut service)?,
            Outcome::RolledBack {
                cause: "injected candidate health failure".into()
            }
        );
        assert_eq!(activation.active_release()?, ORIGINAL);
        assert_eq!(native()?, original_apk);
        if accounting() {
            assert!(!Path::new(MIGRATION).exists());
        }
        service.check_health(ORIGINAL)?;
        service.markers("baseline")?;
        let rejected = service.configuration(release.id());
        for name in CONFIG_FILES {
            assert!(fs::read_to_string(rejected.join(name))?.contains("failed-candidate"));
        }
        assert_eq!(fs::read(original.join("rpcd"))?, rpcd_config);
        assert_eq!(fs::read(original.join(SAMPLE))?, baseline);
        if finalizing() {
            assert_eq!(
                activation.finalize_transaction(journal, &mut service)?,
                State::RolledBack
            );
            let terminal = journal.latest().clone();
            assert_eq!(terminal.revision, 4);
            assert_eq!(
                activation.finalize_transaction(journal, &mut service)?,
                State::RolledBack
            );
            assert_eq!(journal.latest(), &terminal);
            assert!(switch(&activation, release, journal, &mut service).is_err());
            assert_eq!(native()?, original_apk);
            return Ok(
                json!({"release":release.id(),"apkAccounting":true,"installedRpcd":installed_rpcd()?,
            "rollbackConfigAndData":true,"rollbackApkRecords":true,"rollbackMigration":true,
            "transactionFinalized":true,"transaction":terminal,"idempotentFinalization":true,"terminalReuseRefused":true}),
            );
        }
    }
    service.inject_health_failure = false;
    service.pause_before_commit =
        std::env::var_os("ELYSIUM_RPCD_RESTART_TRIAL").as_deref() == Some("1".as_ref());
    assert_eq!(
        switch(&activation, release, journal, &mut service)?,
        Outcome::Activated
    );
    assert_eq!(activation.active_release()?, release.id());
    if accounting() {
        assert_eq!(installed_rpcd()?, "2026.07.19~e37ed9d8-r1");
        assert_ne!(native()?, original_apk);
        assert!(Path::new(MIGRATION).is_file());
    }
    service.markers("committed")?;
    let module = service.module(release.id());
    assert_eq!(
        format!("{:x}", Sha256::digest(fs::read(&module)?)),
        release.module_sha256()
    );
    assert_eq!(
        format!(
            "{:x}",
            Sha256::digest(fs::read(service.running_executable())?)
        ),
        release.executable_sha256()
    );
    assert_eq!(
        fs::metadata(service.executable(release.id()))?.mode() & 0o7777,
        0o500
    );
    drop(activation);
    let activation = Activation::open(&root)?;
    let selected = activation.start_committed(&mut service)?;
    assert_eq!(selected, release.id());
    service.markers("committed")?;
    assert_eq!(fs::read(original.join("rpcd"))?, rpcd_config);
    assert_eq!(fs::read(original.join(SAMPLE))?, baseline);
    let transaction = if finalizing() {
        // A stopped service cannot be finalized even with matching version state.
        service.stop()?;
        let before = journal.latest().clone();
        assert!(
            activation
                .finalize_transaction(journal, &mut service)
                .is_err()
        );
        assert_eq!(journal.latest(), &before);
        assert_eq!(activation.start_committed(&mut service)?, release.id());
        assert_eq!(
            activation.finalize_transaction(journal, &mut service)?,
            State::Succeeded
        );
        let terminal = journal.latest().clone();
        assert_eq!(
            activation.finalize_transaction(journal, &mut service)?,
            State::Succeeded
        );
        assert_eq!(journal.latest(), &terminal);
        Some(terminal)
    } else {
        None
    };
    let state: Value = serde_json::from_slice(&fs::read(root.join("activation.json"))?)?;
    publish_evidence(
        &root,
        "committed.json",
        &json!({
            "bootId":service.boot_id,
            "state":state,
            "candidateRelease":release.id(),
            "originalFiles":config_hashes(&original)?,
            "candidateFiles":config_hashes(&service.configuration(release.id()))?,
            "executableSha256":release.executable_sha256(),
            "moduleSha256":release.module_sha256(),
            "apkAccounting":accounting(),
            "originalApkSha256":original_apk,
            "candidateApkSha256":native()?,
            "installedRpcd":installed_rpcd()?
        }),
    )?;
    Ok(json!({
        "release":release.id(),
        "runningExecutableSha256":release.executable_sha256(),
        "runningModuleSha256":release.module_sha256(),
        "privateRpcdSessionCall":true,
        "candidateExecutableInodeVerified":true,
        "rollbackOriginalSessionCall":!finalizing(),
        "rollbackConfigAndData":!finalizing(),
        "cleanStateOnRetry":!finalizing(),
        "committedConfigAndDataOnRestart":true,
        "activationPersisted":true,
        "apkAccounting":accounting(),
        "installedRpcd":installed_rpcd()?,
        "rollbackApkRecords":accounting() && !finalizing(),
        "rollbackMigration":accounting() && !finalizing(),
        "transactionFinalized":finalizing(),
        "transaction":transaction,
        "idempotentFinalization":finalizing(),
        "unhealthyFinalizationRefused":finalizing()
    }))
}

pub(super) fn recover_after_boot() -> io::Result<()> {
    after_boot(false)
}

pub(super) fn resume_after_boot() -> io::Result<()> {
    after_boot(true)
}

fn after_boot(committed: bool) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt;

    guard()?;
    let root = path("rpcd-release");
    let before: Value = serde_json::from_slice(&fs::read(root.join(if committed {
        "committed.json"
    } else {
        "before-commit.json"
    }))?)?;
    let current_boot = boot_id()?;
    assert_ne!(before["bootId"], current_boot);
    let candidate = before["candidateRelease"].as_str().unwrap();
    assert!(elysiumd::package_transaction::fingerprint(candidate));
    let activation = Activation::open(&root)?;
    let state: Value = serde_json::from_slice(&fs::read(root.join("activation.json"))?)?;
    assert_eq!(state, before["state"]);
    let socket = root.join("ubus.sock");
    match fs::symlink_metadata(&socket) {
        Ok(metadata) if metadata.file_type().is_socket() => fs::remove_file(&socket)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        _ => {
            return Err(io::Error::other(
                "unexpected object at the private ubus socket",
            ));
        }
    }
    let (_bus, mut service) = private_service(root.clone())?;
    let transaction_id = state
        .get("transaction")
        .map(|_| activation.transaction_plan_sha256())
        .transpose()?;
    if transaction_id.is_some() {
        // Exercise ordinary startup reconciliation first: a pending candidate
        // becomes RecoveryRequired before verified release recovery can finalize.
        let recovery =
            elysiumd::package_recovery::StartupRecovery::open_with_workloads(&path("journal"))?;
        drop(recovery);
    }
    let active = if committed { candidate } else { ORIGINAL };
    assert_eq!(activation.start_committed(&mut service)?, active);
    service.markers(if committed { "committed" } else { "baseline" })?;
    assert_eq!(
        config_hashes(&service.configuration(ORIGINAL))?,
        before["originalFiles"]
    );
    assert_eq!(
        config_hashes(&service.configuration(candidate))?,
        before["candidateFiles"]
    );
    let transaction = if let Some(id) = transaction_id {
        let preview =
            elysiumd::package_preflight::local_preflight(elysiumd::package_preflight::Intent {
                action: elysiumd::package_preflight::Action::Upgrade,
                package: "rpcd".into(),
            });
        assert!(preview.state_fingerprint.is_none());
        assert!(preview.blockers.contains(&"catalogUnavailable"));
        assert!(!preview.can_execute);
        let mut journal = elysiumd::package_transaction_store::Store::open(
            &path("journal").join(format!("tx-{id}")),
        )?;
        let expected = if committed {
            State::Succeeded
        } else {
            State::RolledBack
        };
        assert_eq!(
            activation.finalize_transaction(&mut journal, &mut service)?,
            expected
        );
        let terminal = journal.latest().clone();
        if !committed {
            assert_eq!(terminal.revision, 5);
        }
        assert_eq!(
            activation.finalize_transaction(&mut journal, &mut service)?,
            expected
        );
        assert_eq!(journal.latest(), &terminal);
        Some(terminal)
    } else {
        None
    };
    let state: Value = serde_json::from_slice(&fs::read(root.join("activation.json"))?)?;
    assert_eq!(state["active"], active);
    assert!(state["pending"].is_null());
    if before["apkAccounting"] == true {
        assert_eq!(
            native()?,
            before[if committed {
                "candidateApkSha256"
            } else {
                "originalApkSha256"
            }]
        );
        assert!(!Path::new(MIGRATION).exists());
        assert_eq!(
            installed_rpcd()?,
            if committed {
                "2026.07.19~e37ed9d8-r1"
            } else {
                "2026.06.04~28faf640-r1"
            }
        );
        if !committed {
            assert_eq!(
                format!("{:x}", Sha256::digest(fs::read("/etc/config/rpcd")?)),
                before["systemConfigSha256"]
            );
        }
    }
    let executable = format!(
        "{:x}",
        Sha256::digest(fs::read(service.running_executable())?)
    );
    let module = format!("{:x}", Sha256::digest(fs::read(service.module(active))?));
    if committed {
        assert_eq!(executable, before["executableSha256"]);
        assert_eq!(module, before["moduleSha256"]);
    }
    publish_evidence(
        &root,
        "boot-recovery.json",
        &json!({
            "bootId":current_boot,
            "state":state,
            "originalConfigAndData":true,
            "candidateWritesIsolated":true,
            "originalServing":!committed,
            "committedServing":committed,
            "runningExecutableSha256":executable,
            "runningModuleSha256":module,
            "apkAccounting":before["apkAccounting"] == true,
            "installedRpcd":installed_rpcd()?,
            "activeApkSha256":native()?,
            "migrationConsumedOrRolledBack":before["apkAccounting"] == true,
            "uncommittedMigrationExcluded":!committed && before["apkAccounting"] == true,
            "transactionFinalized":transaction.is_some(),
            "freshExecutionRefusedWithoutCatalog":transaction.is_some(),
            "transaction":transaction,
            "idempotentFinalization":true
        }),
    )?;
    let deadline = Instant::now() + Duration::from_secs(45);
    while Instant::now() < deadline && !root.join("boot-probe-done").exists() {
        thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}
