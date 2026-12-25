//! Explicit disposable guest: real internal authorization through isolated APK.
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(2);
}
#[cfg(target_os = "linux")]
fn main() {
    linux::run().unwrap();
}
#[cfg(target_os = "linux")]
mod linux {
    use elysiumd::{
        auth::{
            AuthRequest, AuthenticationService, LocalAuthenticationService, PasswordCredential,
            SystemAuthClock, SystemSecureRandom,
        },
        package_candidate_service::{Layout, RecoveryMode, RecoveryService, Service},
        package_candidate_storage::Sizes,
        package_candidate_worker::Paths,
        package_coordinator::Coordinator,
        package_dispatch_transport::{DeliveryError, Launch},
        package_transaction::{Record, State},
        package_transaction_store::Store,
        package_workspace_registry::Registry,
    };
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::{
        fs, io,
        os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        path::{Path, PathBuf},
    };
    const ROOT: &str = "/root/package-dispatch-execution-tests";
    fn root(n: &str) -> PathBuf {
        Path::new(ROOT).join(n)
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
                == "ely-dispatch"
                && fs::read_to_string(p.join("size"))
                    .unwrap_or_default()
                    .trim()
                    == "1048576"
                && fs::read_to_string(p.join("dev")).unwrap_or_default().trim()
                    == format!("{}:{}", libc::major(m.dev()), libc::minor(m.dev()))
        }));
        Ok(())
    }
    fn create(n: &str) -> io::Result<PathBuf> {
        let p = root(n);
        fs::create_dir(&p)?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700))?;
        let d = ["journal", "rc", "ri", "rr", "cc", "ci", "cr"].map(|n| p.join(n));
        drop(Coordinator::initialize(&d[0])?);
        drop(Registry::initialize(&d[1], &d[2])?);
        drop(Registry::initialize_candidate(&d[4], &d[5])?);
        for p in [&d[3], &d[6]] {
            fs::create_dir(p)?;
            fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
        }
        let config = p.join("config");
        drop(Service::initialize(
            &config,
            Layout {
                journal: &d[0],
                workspaces: Paths {
                    recovery_catalog: &d[1],
                    recovery_images: &d[2],
                    recovery_root: &d[3],
                    candidate_catalog: &d[4],
                    candidate_images: &d[5],
                    candidate_root: &d[6],
                },
            },
            Sizes {
                recovery_bytes: 192 * 1024 * 1024,
                candidate_bytes: 128 * 1024 * 1024,
            },
        )?);
        Ok(config)
    }
    fn save(n: &str, v: &Value) -> io::Result<()> {
        let p = root(n);
        fs::write(&p, serde_json::to_vec(v)?)?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600))?;
        fs::File::open(p)?.sync_all()?;
        fs::File::open(ROOT)?.sync_all()
    }
    fn native() -> io::Result<String> {
        let mut h = Sha256::new();
        for p in [
            "/etc/openwrt_release",
            "/lib/apk/db/installed",
            "/lib/apk/db/scripts.tar.gz",
            "/lib/apk/db/triggers",
            "/etc/apk/world",
        ] {
            let b = fs::read(p)?;
            h.update(p.as_bytes());
            h.update((b.len() as u64).to_le_bytes());
            h.update(b);
        }
        Ok(format!("{:x}", h.finalize()))
    }
    fn root_capacity() -> io::Result<Value> {
        use std::os::fd::AsRawFd;
        let root = fs::File::open("/")?;
        let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::fstatvfs(root.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let stats = unsafe { stats.assume_init() };
        Ok(
            json!({"availableBytes":stats.f_bavail.checked_mul(stats.f_frsize).unwrap(),"availableInodes":stats.f_favail,"freeFloorBytes":elysiumd::package_artifacts::FREE_FLOOR}),
        )
    }
    fn request<'a>(path: &'a str, body: &'a [u8]) -> AuthRequest<'a> {
        AuthRequest {
            method: "POST",
            path,
            body,
            content_type: Some("application/json"),
            host: Some("router.local"),
            origin: Some("http://router.local"),
            cookie: None,
            csrf_token: None,
        }
    }

    fn reviewed_removal() -> io::Result<()> {
        use elysiumd::{
            package_plan_review::Review,
            package_preflight::{Action, Intent, local_preflight},
        };
        let before = native()?;
        let plan = Review::from_preflight(local_preflight(Intent {
            action: Action::Remove,
            package: "libxtables12".into(),
        }));
        let plan_id = plan.plan_id.ok_or_else(|| {
            io::Error::other(format!(
                "removal plan unavailable: {:?}",
                plan.preflight.blockers
            ))
        })?;
        assert_eq!(plan.preflight.changes.len(), 1);
        let auth = LocalAuthenticationService::new(
            PasswordCredential::load("/root/package-authorization/admin.json")
                .map_err(io::Error::other)?,
            SystemAuthClock,
            SystemSecureRandom,
            false,
        );
        let login = auth.handle(request(
            "/api/v1/auth/login",
            br#"{"username":"Elysium","password":"isolated-test-password-01"}"#,
        ));
        assert_eq!(login.status, 200);
        let cookie = login.headers[0].1.split(';').next().unwrap();
        let csrf = login.body["csrfToken"].as_str().unwrap();
        let body =
            serde_json::to_vec(&json!({"intent":plan.preflight.intent,"expectedPlanId":plan_id}))?;
        let authorized = AuthRequest {
            cookie: Some(cookie),
            csrf_token: Some(csrf),
            ..request("/api/v1/ecosystem/plan-review", &body)
        };
        let config = create("accepted")?;
        let cache = root("accepted/cache");
        fs::DirBuilder::new().mode(0o700).create(&cache)?;
        let product = "/tmp/package-review/elysiumd";
        let digest = format!("{:x}", Sha256::digest(fs::read(product)?));
        let launch = Launch::prepare_isolated(
            &fs::File::open(product)?,
            &digest,
            &config,
            &cache,
            &root("accepted"),
        )?;
        let receipt = launch
            .deliver(
                auth.prepare_package_dispatch(authorized)
                    .map_err(|err| io::Error::other(err.body.to_string()))?,
            )
            .map_err(|err| io::Error::other(format!("{err:?}")))?;
        let receipt = serde_json::to_value(receipt)?;
        assert_eq!(receipt["execution"]["removedChanges"], 1);
        assert_eq!(receipt["execution"]["installedChanges"], 0);
        assert!(fs::read_dir(&cache)?.next().is_none());
        assert!(!fs::read_dir(root("accepted"))?.any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("dispatch-stage-")
        }));
        let mut service = Service::open(&config)?;
        assert_eq!(service.inspect()?, vec![(plan_id.clone(), State::Applying)]);
        let stored = Store::open(&root("accepted/journal").join(&plan_id))?
            .latest()
            .clone();
        assert_eq!(
            serde_json::to_value(&stored.workload)?,
            receipt["execution"]["workload"]
        );
        elysiumd::package_workload::Quiescent::observe(&stored)?.verify(&stored)?;
        detached()?;
        assert_eq!(
            service.reconcile_workloads()?,
            vec![(plan_id.clone(), State::RecoveryRequired)]
        );
        let restored =
            service.reconstruct(plan_id.strip_prefix("tx-").unwrap(), RecoveryMode::Owned)?;
        assert_eq!(
            restored.restored.manifest_sha256,
            stored.backup.unwrap().manifest_sha256
        );
        assert_eq!(before, native()?);
        detached()?;
        let proof = json!({"status":"PASS","planId":plan_id,"receipt":receipt,"restored":restored,"nativeUnmodified":true,"artifactCacheEmpty":true});
        save("removal.json", &proof)?;
        println!("{proof}");
        Ok(())
    }
    fn attached_count() -> io::Result<usize> {
        use std::{collections::BTreeSet, os::fd::AsRawFd};
        // Linux LOOP_GET_STATUS64: compare the kernel backing device/inode.
        // A pathname rendered from another mount namespace is not an identity.
        #[repr(C)]
        struct LoopIdentity {
            device: u64,
            inode: u64,
            _rest: [u8; 216],
        }
        let mut images = BTreeSet::new();
        for path in [root("accepted/ri"), root("accepted/ci")] {
            let before = images.len();
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                let meta = entry.path().symlink_metadata()?;
                if entry.file_name() == "registry.json" && meta.is_file() {
                    continue;
                }
                if !meta.is_dir()
                    || !entry.file_name().to_str().is_some_and(|name| {
                        name.strip_prefix("ws-")
                            .is_some_and(elysiumd::package_transaction::fingerprint)
                    })
                {
                    return Err(io::Error::other("unexpected original reservation entry"));
                }
                let meta = entry.path().join("image.bin").symlink_metadata()?;
                if !meta.is_file() || !images.insert((meta.dev(), meta.ino())) {
                    return Err(io::Error::other("invalid original image identity"));
                }
            }
            if images.len() != before + 1 {
                return Err(io::Error::other("expected one original image per role"));
            }
        }
        if images.len() != 2 {
            return Err(io::Error::other("expected two original image identities"));
        }
        let mut count = 0;
        let mut devices = 0;
        for e in fs::read_dir("/sys/block")? {
            let entry = e?;
            let name = entry.file_name();
            let Some(index) = name.to_str().and_then(|s| s.strip_prefix("loop")) else {
                continue;
            };
            let index: u32 = index.parse().map_err(io::Error::other)?;
            devices += 1;
            if devices > 1024 {
                return Err(io::Error::other("loop inventory exceeds limit"));
            }
            if !entry.path().join("loop/backing_file").try_exists()? {
                continue;
            }
            let file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(format!("/dev/loop{index}"))?;
            let meta = file.metadata()?;
            if !meta.file_type().is_block_device()
                || libc::major(meta.rdev()) != 7
                || libc::minor(meta.rdev()) != index
            {
                return Err(io::Error::other("loop inventory node mismatch"));
            }
            let mut info: LoopIdentity = unsafe { std::mem::zeroed() };
            if unsafe { libc::ioctl(file.as_raw_fd(), 0x4c05, &mut info) } != 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::ENXIO) {
                    continue;
                }
                return Err(error);
            }
            count += usize::from(images.contains(&(info.device, info.inode)));
        }
        Ok(count)
    }
    fn detached() -> io::Result<()> {
        assert_eq!(attached_count()?, 0, "original private loops remain");
        Ok(())
    }
    fn await_detached() -> io::Result<u64> {
        use std::time::{Duration, Instant};
        let start = Instant::now();
        loop {
            let count = attached_count()?;
            if count == 0 {
                return u64::try_from(start.elapsed().as_millis()).map_err(io::Error::other);
            }
            if start.elapsed() >= Duration::from_secs(20) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("original private loops still attached: {count}"),
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    fn await_live_payload(id: &str, receiver: u32) -> io::Result<(Record, usize)> {
        use std::time::{Duration, Instant};
        let deadline = Instant::now() + Duration::from_secs(90);
        let journal = root("accepted").join("journal").join(id);
        loop {
            let running = fs::read_to_string(format!("/proc/{receiver}/status"))?;
            if running
                .lines()
                .any(|l| l.starts_with("State:") && l.contains('Z'))
            {
                return Err(io::Error::other(
                    "receiver exited before payload observation",
                ));
            }
            if let Ok(bytes) = fs::read(journal.join("003.json")) {
                let envelope: Value = serde_json::from_slice(&bytes)?;
                let record: Record = serde_json::from_value(envelope["record"].clone())?;
                if record.state == State::Applying
                    && !journal.join(".pending").exists()
                    && let Some(workload) = &record.workload
                {
                    workload.validate(&record.plan).map_err(io::Error::other)?;
                    assert_eq!(format!("tx-{}", record.plan.digest()), *id);
                    let procs = fs::read_to_string(format!(
                        "/sys/fs/cgroup/elysium-packages/run-{}/payload/cgroup.procs",
                        workload.run_id
                    ))
                    .unwrap_or_default();
                    let count = procs.lines().count();
                    if count > 0
                        && !running
                            .lines()
                            .any(|l| l.starts_with("State:") && l.contains('Z'))
                    {
                        return Ok((record, count));
                    }
                }
            }
            assert!(
                Instant::now() < deadline,
                "owned payload was not observed running"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    fn own_receipt_channel() -> io::Result<(fs::File, Value)> {
        use std::os::fd::{AsRawFd, FromRawFd};
        fn option(fd: i32, name: i32) -> io::Result<i32> {
            let mut value = 0;
            let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
            if unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    name,
                    (&mut value as *mut i32).cast(),
                    &mut len,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            assert_eq!(len as usize, std::mem::size_of_val(&value));
            Ok(value)
        }
        // Disposable, single-thread QA only: require exactly one owned private
        // packet socket. Never expose or replace a production transport handle.
        let mut candidates = Vec::new();
        let mut count = 0;
        for entry in fs::read_dir("/proc/self/fd")? {
            let fd: i32 = entry?
                .file_name()
                .to_str()
                .unwrap()
                .parse()
                .map_err(io::Error::other)?;
            count += 1;
            assert!(count <= 1024, "QA descriptor inventory too large");
            match option(fd, libc::SO_TYPE) {
                Err(e) if e.raw_os_error() == Some(libc::ENOTSOCK) => continue,
                Err(e) => return Err(e),
                Ok(kind) if kind != libc::SOCK_SEQPACKET => continue,
                Ok(_) => (),
            }
            assert_eq!(option(fd, libc::SO_DOMAIN)?, libc::AF_UNIX);
            candidates.push((fd, fs::metadata(format!("/proc/self/fd/{fd}"))?));
        }
        assert_eq!(
            candidates.len(),
            1,
            "unique original QA receipt channel required"
        );
        let (fd, original) = candidates.pop().unwrap();
        let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        if duplicate < 0 {
            return Err(io::Error::last_os_error());
        }
        let held = unsafe { fs::File::from_raw_fd(duplicate) };
        let meta = held.metadata()?;
        assert!(meta.file_type().is_socket());
        assert_eq!((meta.dev(), meta.ino()), (original.dev(), original.ino()));
        let mut peer = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of_val(&peer) as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                held.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut peer as *mut libc::ucred).cast(),
                &mut len,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        assert_eq!(len as usize, std::mem::size_of_val(&peer));
        assert_eq!(
            (peer.pid as u32, peer.uid, peer.gid),
            (std::process::id(), 0, 0)
        );
        let proof = json!({"scope":"disposableQaOwnedChannelOnly","channelDevice":meta.dev(),"channelInode":meta.ino(),"domain":"AF_UNIX","socketType":"SOCK_SEQPACKET","creatorPid":peer.pid,"shutdown":null,"shutdownSucceeded":false,"canExecute":false});
        Ok((held, proof))
    }
    fn break_own_receipt_channel() -> io::Result<(fs::File, Value)> {
        use std::os::fd::AsRawFd;
        let (held, mut proof) = own_receipt_channel()?;
        if unsafe { libc::shutdown(held.as_raw_fd(), libc::SHUT_RDWR) } != 0 {
            return Err(io::Error::last_os_error());
        }
        proof["shutdown"] = "SHUT_RDWR".into();
        proof["shutdownSucceeded"] = true.into();
        Ok((held, proof))
    }
    fn consume_qa_ack(channel: &fs::File, receiver: u32) -> io::Result<Value> {
        use std::{
            os::fd::AsRawFd,
            time::{Duration, Instant},
        };
        let deadline = Instant::now() + Duration::from_secs(240);
        loop {
            assert!(
                Instant::now() < deadline,
                "QA did not receive original completion ACK"
            );
            let mut bytes = [0u8; 2048];
            let mut control = [0usize; 16];
            let mut iov = libc::iovec {
                iov_base: bytes.as_mut_ptr().cast(),
                iov_len: bytes.len(),
            };
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = std::mem::size_of_val(&control) as _;
            let n = unsafe {
                libc::recvmsg(
                    channel.as_raw_fd(),
                    &mut msg,
                    libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
                )
            };
            if n < 0 {
                let error = io::Error::last_os_error();
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) {
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                }
                return Err(error);
            }
            let mut credentials = None;
            let mut refused = false;
            unsafe {
                let mut header = libc::CMSG_FIRSTHDR(&msg);
                while !header.is_null() {
                    let h = &*header;
                    if h.cmsg_level == libc::SOL_SOCKET && h.cmsg_type == libc::SCM_RIGHTS {
                        let count = (h.cmsg_len as usize)
                            .saturating_sub(libc::CMSG_LEN(0) as usize)
                            / std::mem::size_of::<i32>();
                        for i in 0..count {
                            libc::close(std::ptr::read_unaligned(
                                libc::CMSG_DATA(header).cast::<i32>().add(i),
                            ));
                        }
                        refused = true;
                    } else if h.cmsg_level == libc::SOL_SOCKET
                        && h.cmsg_type == libc::SCM_CREDENTIALS
                        && h.cmsg_len as usize
                            == libc::CMSG_LEN(std::mem::size_of::<libc::ucred>() as _) as usize
                        && credentials.is_none()
                    {
                        credentials = Some(std::ptr::read_unaligned(
                            libc::CMSG_DATA(header).cast::<libc::ucred>(),
                        ));
                    } else {
                        refused = true;
                    }
                    header = libc::CMSG_NXTHDR(&msg, header);
                }
            }
            assert!(
                n > 0 && !refused && msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) == 0,
                "original ACK framing refused"
            );
            let credentials =
                credentials.ok_or_else(|| io::Error::other("original ACK credentials missing"))?;
            assert_eq!(
                (credentials.pid as u32, credentials.uid, credentials.gid),
                (receiver, 0, 0)
            );
            let bytes = &bytes[..n as usize];
            let packet: Value = serde_json::from_slice(bytes)?;
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut raw_hex = String::with_capacity(bytes.len() * 2);
            for b in bytes {
                raw_hex.push(HEX[(b >> 4) as usize] as char);
                raw_hex.push(HEX[(b & 15) as usize] as char);
            }
            // Consumed once from the original receive queue; never forwarded
            // to Pending or used to construct any execution authority.
            return Ok(
                json!({"status":"DISCARDED","rawHex":raw_hex,"bytes":bytes.len(),"sha256":format!("{:x}",Sha256::digest(bytes)),"messageFlags":msg.msg_flags,"senderPid":credentials.pid,"senderUid":credentials.uid,"senderGid":credentials.gid,"packet":packet,"consumedByQa":true,"forwardedToPending":false,"canExecute":false}),
            );
        }
    }
    fn receiver_stat(pid: u32) -> io::Result<(String, char, u64, i32)> {
        let text = fs::read_to_string(format!("/proc/{pid}/stat"))?;
        assert!(text.starts_with(&format!("{pid} (")));
        let end = text
            .rfind(')')
            .ok_or_else(|| io::Error::other("invalid original receiver stat"))?;
        let fields: Vec<_> = text[end + 1..].split_whitespace().collect();
        assert!(fields.len() >= 50);
        assert_eq!(
            fields[1].parse::<u32>().map_err(io::Error::other)?,
            std::process::id()
        );
        // proc_pid_stat(5): fields 22 (starttime) and 52 (waitpid exit status).
        // Original Pending retains its unreaped Child throughout this read.
        let start = fields[19].parse().map_err(io::Error::other)?;
        let status = fields[49].parse().map_err(io::Error::other)?;
        let state = fields[0].chars().next().unwrap();
        Ok((text, state, start, status))
    }
    fn parent_exit(id: &str, before: &str) -> io::Result<()> {
        use std::{
            io::{Read, Write},
            os::fd::{AsRawFd, FromRawFd},
            process::{Child, Command, Stdio},
            time::{Duration, Instant},
        };
        struct Owner(Child);
        impl Drop for Owner {
            fn drop(&mut self) {
                if self.0.try_wait().ok().flatten().is_none() {
                    let _ = self.0.kill();
                    let _ = self.0.wait();
                }
            }
        }
        // This single-purpose QA observer can reap its own orphaned descendant.
        // No production process adopts workloads or signals a supplied PID.
        if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let stderr = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root("parent-owner-stderr.log"))?;
        let mut owner = Owner(
            Command::new(std::env::current_exe()?)
                .args(["owner-exit", id])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::from(stderr))
                .spawn()?,
        );
        let mut output = owner.0.stdout.take().unwrap();
        let flags = unsafe { libc::fcntl(output.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(output.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) }
                < 0
        {
            return Err(io::Error::last_os_error());
        }
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut line = Vec::new();
        loop {
            let mut byte = [0];
            match output.read(&mut byte) {
                Ok(1) if byte[0] == b'\n' => break,
                Ok(1) if line.len() < 512 => line.push(byte[0]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => {
                    return Err(io::Error::other(format!(
                        "owner readiness failed: {other:?}; {}",
                        fs::read_to_string(root("parent-owner-stderr.log"))?
                    )));
                }
            }
            if owner.0.try_wait()?.is_some() || Instant::now() >= deadline {
                return Err(io::Error::other("owner exited or readiness timed out"));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let ready: Value = serde_json::from_slice(&line)?;
        assert_eq!(ready["status"], "READY");
        assert_eq!(ready["planId"], id);
        assert_eq!(ready["ownerPid"], owner.0.id());
        let receiver =
            u32::try_from(ready["receiverPid"].as_u64().unwrap()).map_err(io::Error::other)?;
        let require_parent = || -> io::Result<()> {
            let status = fs::read_to_string(format!("/proc/{receiver}/status"))?;
            assert!(status.lines().any(|v| {
                v.strip_prefix("PPid:")
                    .is_some_and(|v| v.trim() == owner.0.id().to_string())
            }));
            assert!(
                !status
                    .lines()
                    .any(|v| v.starts_with("State:") && v.contains('Z'))
            );
            Ok(())
        };
        require_parent()?;
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, receiver, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let pidfd = unsafe { fs::File::from_raw_fd(fd as i32) };
        require_parent()?;
        let mut polling = libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(unsafe { libc::poll(&mut polling, 1, 0) }, 0);
        let observed: Value = serde_json::from_slice(&fs::read(root("parent-observed.json"))?)?;
        assert_eq!(observed["status"], "OBSERVED");
        assert_eq!(observed["planId"], id);
        assert_eq!(observed["ownerPid"], owner.0.id());
        assert_eq!(observed["receiverPid"], receiver);
        assert_eq!(observed["nativeDigestBefore"], before);
        let admitted: Record = serde_json::from_value(observed["admitted"].clone())?;
        assert_eq!(admitted.state, State::Applying);
        admitted
            .workload
            .as_ref()
            .unwrap()
            .validate(&admitted.plan)
            .map_err(io::Error::other)?;
        assert_eq!(format!("tx-{}", admitted.plan.digest()), id);
        // Owner deliberately exits after this handshake, with no Pending Drop.
        owner.0.stdin.take().unwrap().write_all(b"X")?;
        let deadline = Instant::now() + Duration::from_secs(20);
        let owner_status = loop {
            if let Some(status) = owner.0.try_wait()? {
                break status;
            }
            assert!(Instant::now() < deadline, "original owner did not exit");
            std::thread::sleep(Duration::from_millis(2));
        };
        assert_eq!(owner_status.code(), Some(73));
        let mut receiver_status = 0;
        loop {
            let polled = unsafe { libc::poll(&mut polling, 1, 0) };
            if polled < 0 {
                return Err(io::Error::last_os_error());
            }
            if polled == 1 && polling.revents == libc::POLLIN {
                let waited =
                    unsafe { libc::waitpid(receiver as i32, &mut receiver_status, libc::WNOHANG) };
                if waited == receiver as i32 {
                    break;
                }
                if waited < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            assert!(
                Instant::now() < deadline,
                "original receiver did not stop/reap"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(libc::WIFSIGNALED(receiver_status));
        assert_eq!(libc::WTERMSIG(receiver_status), libc::SIGKILL);
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Ok(proof) = elysiumd::package_workload::Quiescent::observe(&admitted) {
                proof.verify(&admitted)?;
                break;
            }
            assert!(
                Instant::now() < deadline,
                "parent-exit workload not quiescent"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        let loop_wait = await_detached()?;
        let config = root("accepted/config");
        let mut service = RecoveryService::open(&config)?;
        assert_eq!(service.inspect()?, vec![(id.to_owned(), State::Applying)]);
        assert_eq!(
            service.reconcile_workloads()?,
            vec![(id.to_owned(), State::RecoveryRequired)]
        );
        let recovered = service.reconstruct(&id[3..])?;
        assert_eq!(
            recovered.restored.manifest_sha256,
            admitted.backup.as_ref().unwrap().manifest_sha256
        );
        drop(service);
        let after = Store::open(&root("accepted/journal").join(id))?
            .latest()
            .clone();
        assert_eq!(after.state, State::RecoveryRequired);
        let mut service = Service::open(&config)?;
        assert!(
            service
                .prepare_reviewed(
                    elysiumd::package_preflight::Intent {
                        action: elysiumd::package_preflight::Action::Install,
                        package: "libxtables12".into(),
                    },
                    id
                )
                .is_err()
        );
        drop(service);
        detached()?;
        let cg = Path::new("/sys/fs/cgroup/elysium-packages");
        fs::write(
            cg.join(format!(
                "run-{}/cgroup.subtree_control",
                admitted.workload.as_ref().unwrap().run_id
            )),
            b"-cpu -memory -pids",
        )?;
        let own_before = observed["ownControllersBefore"].as_str().unwrap();
        for n in ["cpu", "memory", "pids"] {
            if !own_before.split_whitespace().any(|c| c == n) {
                fs::write(cg.join("cgroup.subtree_control"), format!("-{n}"))?;
            }
        }
        for n in observed["addedParentControllers"]
            .as_array()
            .unwrap()
            .iter()
            .rev()
        {
            let n = n.as_str().unwrap();
            assert!(["cpu", "memory", "pids"].contains(&n));
            fs::write("/sys/fs/cgroup/cgroup.subtree_control", format!("-{n}"))?;
        }
        assert_eq!(before, native()?);
        let proof = json!({"status":"PASS","scope":"authenticatedParentExitOnly","planId":id,"productSha256":observed["productSha256"],"ownerPid":owner.0.id(),"ownerExitCode":73,"ownerReaped":true,"ownerSkippedPendingDrop":true,"receiverPid":receiver,"receiverSignal":libc::WTERMSIG(receiver_status),"receiverReaped":true,"receiverPidfdObserved":true,"explicitReceiverSignalSent":false,"ackRead":false,"payloadProcessesObserved":observed["payloadProcessesObserved"],"admitted":admitted,"record":after,"originalKernelQuiescent":true,"sameKernelRecovery":true,"recovered":recovered,"replayRejected":true,"nativeUnmodified":true,"loopsDetached":true,"loopsDetachedBeforeRecovery":true,"loopIdentityCheck":"kernelDeviceAndInode","loopReleaseWaitMillis":loop_wait,"nativeRootCapacityBefore":observed["nativeRootCapacityBefore"],"liveRestore":false,"transactionFinalized":false,"canExecute":false,"bootId":fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim()});
        save("parent-exited.json", &proof)?;
        println!("{proof}");
        Ok(())
    }
    pub fn run() -> io::Result<()> {
        guard()?;
        if std::env::args().nth(1).as_deref() == Some("remove") {
            assert_eq!(std::env::args().count(), 2);
            return reviewed_removal();
        }
        let args: Vec<_> = std::env::args().collect();
        assert_eq!(args.len(), 3);
        let id = &args[2];
        assert!(elysiumd::package_plan_review::valid_id(id));
        let before = native()?;
        if args[1] == "parent-exit" {
            return parent_exit(id, &before);
        }
        if args[1] == "reopen" {
            let seed: Value = serde_json::from_slice(&fs::read(root("seed.json"))?)?;
            assert_eq!(seed["planId"], *id);
            assert_ne!(
                seed["bootId"],
                fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim()
            );
            let mut service = Service::open(&root("accepted").join("config"))?;
            assert_eq!(service.inspect()?, vec![(id.clone(), State::Applying)]);
            assert_eq!(
                service.reconcile_workloads()?,
                vec![(id.clone(), State::RecoveryRequired)]
            );
            let recovered = service.reconstruct(&id[3..], RecoveryMode::Owned)?;
            assert_eq!(
                recovered.restored.manifest_sha256,
                seed["record"]["backup"]["manifestSha256"]
            );
            let intent = elysiumd::package_preflight::Intent {
                action: elysiumd::package_preflight::Action::Install,
                package: "libxtables12".into(),
            };
            assert!(service.prepare_reviewed(intent, id).is_err());
            detached()?;
            assert_eq!(before, native()?);
            let proof = json!({"status":"PASS","scope":"authenticatedIsolatedCandidateOnly","planId":id,"newKernel":true,"recordState":"recoveryRequired","recovered":recovered,"replayRejected":true,"nativeUnmodified":true,"loopsDetached":true,"liveRestore":false,"transactionFinalized":false,"canExecute":false});
            save("reopen.json", &proof)?;
            println!("{proof}");
            return Ok(());
        }
        let owner_exit = args[1] == "owner-exit";
        let ack_early = args[1] == "ack-early";
        let ack_discard = args[1] == "ack-discard";
        let ack_loss = args[1] == "ack-loss" || ack_early || ack_discard;
        let interrupt = args[1] == "interrupt" || owner_exit || ack_loss;
        assert!(args[1] == "execute" || interrupt);
        let auth = LocalAuthenticationService::new(
            PasswordCredential::load("/root/package-authorization/admin.json")
                .map_err(io::Error::other)?,
            SystemAuthClock,
            SystemSecureRandom,
            false,
        );
        let login = auth.handle(request(
            "/api/v1/auth/login",
            br#"{"username":"admin","password":"isolated-test-password-01"}"#,
        ));
        assert_eq!(login.status, 200);
        let cookie = login.headers[0].1.split(';').next().unwrap().to_owned();
        let csrf = login.body["csrfToken"].as_str().unwrap().to_owned();
        let body = serde_json::to_vec(
            &json!({"intent":{"action":"install","package":"libxtables12"},"expectedPlanId":id}),
        )?;
        let authorized = AuthRequest {
            cookie: Some(&cookie),
            csrf_token: Some(&csrf),
            ..request("/api/v1/ecosystem/plan-review", &body)
        };
        let source = fs::File::open("/tmp/package-review/elysiumd")?;
        let digest = format!(
            "{:x}",
            Sha256::digest(fs::read("/tmp/package-review/elysiumd")?)
        );
        // Refuse a changed trusted cache before allocating any workspace.
        let config = create("changed-cache")?;
        let cache = root("changed-cache").join("cache");
        fs::create_dir(&cache)?;
        fs::set_permissions(&cache, fs::Permissions::from_mode(0o700))?;
        let launch =
            Launch::prepare_isolated(&source, &digest, &config, &cache, &root("changed-cache"))?;
        fs::rename(&cache, root("changed-cache").join("held-cache"))?;
        fs::create_dir(&cache)?;
        fs::set_permissions(&cache, fs::Permissions::from_mode(0o700))?;
        assert!(matches!(
            launch.deliver(auth.prepare_package_dispatch(authorized).unwrap()),
            Err(DeliveryError::Unconfirmed(_))
        ));
        let service = Service::open(&config)?;
        assert_eq!(service.inspect()?, vec![(id.clone(), State::Prepared)]);
        drop(service);
        for n in ["ri", "ci"] {
            assert_eq!(fs::read_dir(root("changed-cache").join(n))?.count(), 1);
        }
        let config = create("accepted")?;
        let private = root("accepted").join("runtime-source");
        let mut out = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o700)
            .open(&private)?;
        io::copy(&mut source.try_clone()?, &mut out)?;
        out.sync_all()?;
        drop(out);
        let cache = Path::new("/root/package-artifact-cache");
        let launch = Launch::prepare_isolated(
            &fs::File::open(&private)?,
            &digest,
            &config,
            cache,
            &root("accepted"),
        )?;
        fs::write(
            private,
            b"private source replaced after sealed receiver startup",
        )?;
        // QA alone explicitly provisions missing controller availability.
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
        let pid = launch.id();
        let root_capacity = root_capacity()?;
        save("capacity-before.json", &root_capacity)?;
        if interrupt {
            use std::{
                os::unix::process::ExitStatusExt,
                time::{Duration, Instant},
            };
            let pending = launch
                .initiate(auth.prepare_package_dispatch(authorized).unwrap())
                .unwrap();
            let (admitted, payload_count) = match await_live_payload(id, pending.id()) {
                Ok(observed) => observed,
                Err(error) => {
                    let outcome = match pending.complete() {
                        Ok(_) => "receiver completed before observation".to_owned(),
                        Err(refusal) => format!("{refusal:?}"),
                    };
                    panic!("{error}; {outcome}; nativeRootCapacity={root_capacity}");
                }
            };
            if owner_exit {
                use std::io::{Read, Write};
                save(
                    "parent-observed.json",
                    &json!({"status":"OBSERVED","planId":id,"ownerPid":std::process::id(),"receiverPid":pid,"admitted":admitted,"payloadProcessesObserved":payload_count,"ackRead":false,"productSha256":digest,"nativeDigestBefore":before,"nativeRootCapacityBefore":root_capacity,"ownControllersBefore":own_before,"addedParentControllers":added,"canExecute":false}),
                )?;
                println!(
                    "{}",
                    json!({"status":"READY","planId":id,"ownerPid":std::process::id(),"receiverPid":pid})
                );
                io::stdout().flush()?;
                let mut permission = [0];
                io::stdin().read_exact(&mut permission)?;
                assert_eq!(permission, *b"X");
                std::process::exit(73);
            }
            let mut channel_proof = None;
            let mut receiver_exit_code = None;
            let mut unconfirmed = None;
            let mut unconfirmed_wait_millis = None;
            let mut discarded_packet = None;
            let signal = if ack_loss {
                let (_, state, original_start, _) = receiver_stat(pid)?;
                assert_ne!(state, 'Z', "receiver completed before channel fault");
                let (held_channel, channel) = if ack_discard {
                    own_receipt_channel()?
                } else {
                    break_own_receipt_channel()?
                };
                save(
                    if ack_discard {
                        "ack-discard-observed.json"
                    } else if ack_early {
                        "ack-early-observed.json"
                    } else {
                        "ack-loss-observed.json"
                    },
                    &json!({"status":"OBSERVED","planId":id,"admitted":admitted,"payloadProcessesObserved":payload_count,"ownerPid":std::process::id(),"receiverPid":pid,"receiverStartTime":original_start,"channel":channel,"ackReceived":false,"canExecute":false}),
                )?;
                if ack_discard {
                    let discarded = consume_qa_ack(&held_channel, pid)?;
                    let packet = &discarded["packet"];
                    assert_eq!(packet["schemaVersion"], 1);
                    assert_eq!(packet["scope"], "isolatedReviewedCandidateStopped");
                    assert_eq!(packet["planId"], *id);
                    assert_eq!(packet["productSha256"], digest);
                    assert_eq!(packet["receiverPid"], pid);
                    assert_eq!(packet["canExecute"], false);
                    assert!(packet.get("refusal").is_none());
                    assert_eq!(
                        packet["execution"]["workload"],
                        serde_json::to_value(admitted.workload.as_ref().unwrap())?
                    );
                    assert_eq!(
                        packet["execution"]["admittedRecordSha256"],
                        admitted.digest()
                    );
                    assert_eq!(packet["execution"]["installedChanges"], 1);
                    for k in [
                        "kernelQuiescent",
                        "payloadStopped",
                        "candidateUnmounted",
                        "recoveryUnmounted",
                    ] {
                        assert_eq!(packet["execution"][k], true);
                    }
                    assert_eq!(packet["execution"]["transactionFinalized"], false);
                    assert_eq!(packet["execution"]["canExecute"], false);
                    save("ack-discarded.json", &discarded)?;
                    discarded_packet = Some(discarded);
                }
                if ack_early {
                    // Observe the original child after shutdown, then call the
                    // real API immediately; do not wait for natural completion.
                    let (stat, state, start, _) = receiver_stat(pid)?;
                    assert_eq!(start, original_start);
                    assert!(
                        state != 'Z' && state != 'X',
                        "receiver already stopped before immediate confirmation"
                    );
                    save(
                        "ack-early-before-complete.json",
                        &json!({"status":"OBSERVED","raw":stat,"receiverPid":pid,"ownerPid":std::process::id(),"startTime":original_start,"receiverState":state.to_string(),"channelAlreadyShutdown":true,"canExecute":false}),
                    )?;
                } else {
                    // Natural-exit case keeps Pending until the original,
                    // still-unreaped child is a zombie before calling complete.
                    let deadline = Instant::now() + Duration::from_secs(240);
                    let (stat, raw_status) = loop {
                        let (text, state, start, status) = receiver_stat(pid)?;
                        assert_eq!(start, original_start);
                        if state == 'Z' {
                            break (text, status);
                        }
                        assert!(
                            Instant::now() < deadline,
                            "receiver did not finish before missing-receipt confirmation"
                        );
                        std::thread::sleep(Duration::from_millis(2));
                    };
                    assert!(libc::WIFEXITED(raw_status));
                    assert_eq!(
                        libc::WEXITSTATUS(raw_status),
                        if ack_discard { 0 } else { 2 }
                    );
                    save(
                        if ack_discard {
                            "ack-discard-receiver-stat.json"
                        } else {
                            "ack-loss-receiver-stat.json"
                        },
                        &json!({"raw":stat,"receiverPid":pid,"ownerPid":std::process::id(),"startTime":original_start,"waitStatus":raw_status,"exitCode":libc::WEXITSTATUS(raw_status),"receiverStoppedBeforeComplete":true,"canExecute":false}),
                    )?;
                    receiver_exit_code = Some(libc::WEXITSTATUS(raw_status));
                }
                let confirmation_start = Instant::now();
                let error = match pending.complete() {
                    Err(DeliveryError::Unconfirmed(error)) => error,
                    other => {
                        panic!("missing original completion receipt was not Unconfirmed: {other:?}")
                    }
                };
                unconfirmed_wait_millis = Some(
                    u64::try_from(confirmation_start.elapsed().as_millis())
                        .map_err(io::Error::other)?,
                );
                let mut status = 0;
                assert_eq!(
                    unsafe { libc::waitpid(pid as i32, &mut status, libc::WNOHANG) },
                    -1
                );
                assert_eq!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(libc::ECHILD)
                );
                unconfirmed = Some(error.to_string());
                channel_proof = Some(channel);
                drop(held_channel);
                None
            } else {
                let status = pending.stop_receiver()?;
                assert_eq!(
                    status.signal(),
                    Some(libc::SIGKILL),
                    "receiver already completed; fault not injected"
                );
                status.signal()
            };
            assert!(!Path::new(&format!("/proc/{pid}")).exists());
            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                if let Ok(proof) = elysiumd::package_workload::Quiescent::observe(&admitted) {
                    proof.verify(&admitted)?;
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "original admitted workload did not become quiescent"
                );
                std::thread::sleep(Duration::from_millis(2));
            }
            save(
                "interruption-observed.json",
                &json!({"status":"OBSERVED","planId":id,"admitted":&admitted,"payloadProcessesObserved":payload_count,"receiverSignal":signal,"receiverReaped":true,"ackRead":false,"originalKernelQuiescent":true,"canExecute":false}),
            )?;
            // Empty/frozen tasks do not prove that an exiting observer has
            // released its inherited mount namespace and loop references.
            // Wait read-only; never forcibly detach a surviving namespace.
            let loop_wait = await_detached()?;
            // Reopen only through original owned-workload recovery; no fresh
            // Session is reconstructed from the QA-observed record or receipt.
            let mut service = RecoveryService::open(&config)?;
            assert_eq!(service.inspect()?, vec![(id.clone(), State::Applying)]);
            assert_eq!(
                service.reconcile_workloads()?,
                vec![(id.clone(), State::RecoveryRequired)]
            );
            let recovered = service.reconstruct(&id[3..])?;
            assert_eq!(
                recovered.restored.manifest_sha256,
                admitted.backup.as_ref().unwrap().manifest_sha256
            );
            drop(service);
            let after = Store::open(&root("accepted").join("journal").join(id))?
                .latest()
                .clone();
            assert_eq!(after.state, State::RecoveryRequired);
            let mut service = Service::open(&config)?;
            assert!(
                service
                    .prepare_reviewed(
                        elysiumd::package_preflight::Intent {
                            action: elysiumd::package_preflight::Action::Install,
                            package: "libxtables12".into()
                        },
                        id
                    )
                    .is_err()
            );
            drop(service);
            detached()?;
            fs::write(
                cg.join(format!(
                    "run-{}/cgroup.subtree_control",
                    admitted.workload.as_ref().unwrap().run_id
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
            let proof = json!({"status":"PASS","scope":if ack_discard {"authenticatedDiscardedAckOnly"} else if ack_early {"authenticatedImmediateAckLossOnly"} else if ack_loss {"authenticatedAckChannelLossOnly"} else {"authenticatedReceiverInterruptionOnly"},"planId":id,"productSha256":digest,"admitted":admitted,"record":after,"payloadProcessesObserved":payload_count,"receiverSignal":signal,"receiverReaped":true,"ackRead":false,"ackReadAttempted":ack_loss,"ackReceived":false,"unconfirmed":unconfirmed,"channel":channel_proof,"receiverExitCode":receiver_exit_code,"receiverStoppedBeforeComplete":if ack_loss && !ack_early {Some(true)} else {None},"waitedForReceiverBeforeComplete":ack_loss && !ack_early,"liveReceiverObservedBeforeComplete":ack_early,"unconfirmedWaitMillis":unconfirmed_wait_millis,"qaAckConsumed":ack_discard,"qaAckForwarded":false,"pendingReceiptValidated":false,"discardedPacket":discarded_packet,"originalKernelQuiescent":true,"sameKernelRecovery":true,"recovered":recovered,"replayRejected":true,"nativeUnmodified":true,"loopsDetached":true,"loopsDetachedBeforeRecovery":true,"loopIdentityCheck":"kernelDeviceAndInode","loopReleaseWaitMillis":loop_wait,"nativeRootCapacityBefore":root_capacity,"liveRestore":false,"transactionFinalized":false,"canExecute":false,"bootId":fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim()});
            save(
                if ack_discard {
                    "ack-discard.json"
                } else if ack_early {
                    "ack-early.json"
                } else if ack_loss {
                    "ack-lost.json"
                } else {
                    "interrupted.json"
                },
                &proof,
            )?;
            println!("{proof}");
            return Ok(());
        }
        let receipt = launch
            .deliver(auth.prepare_package_dispatch(authorized).unwrap())
            .unwrap_or_else(|e| panic!("{e:?}; nativeRootCapacity={root_capacity}"));
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
        let value = serde_json::to_value(&receipt)?;
        assert_eq!(value["scope"], "isolatedReviewedCandidateStopped");
        assert_eq!(value["execution"]["installedChanges"], 1);
        let service = Service::open(&config)?;
        assert_eq!(service.inspect()?, vec![(id.clone(), State::Applying)]);
        drop(service);
        let record = Store::open(&root("accepted").join("journal").join(id))?
            .latest()
            .clone();
        assert_eq!(
            serde_json::to_value(&record.workload)?,
            value["execution"]["workload"]
        );
        elysiumd::package_workload::Quiescent::observe(&record)?.verify(&record)?;
        detached()?;
        assert!(
            fs::read_dir(root("accepted").join("rr"))?.next().is_none()
                && fs::read_dir(root("accepted").join("cr"))?.next().is_none()
        );
        let journal = fs::read_dir(root("accepted").join("journal").join(id))?
            .map(|e| {
                let p = e?.path();
                Ok((
                    p.file_name().unwrap().to_string_lossy().into_owned(),
                    format!("{:x}", Sha256::digest(fs::read(p)?)),
                ))
            })
            .collect::<io::Result<std::collections::BTreeMap<_, _>>>()?;
        let replay = Launch::prepare_isolated(&source, &digest, &config, cache, &root("accepted"))?;
        assert!(matches!(
            replay.deliver(auth.prepare_package_dispatch(authorized).unwrap()),
            Err(DeliveryError::Unconfirmed(_))
        ));
        let after = fs::read_dir(root("accepted").join("journal").join(id))?
            .map(|e| {
                let p = e?.path();
                Ok((
                    p.file_name().unwrap().to_string_lossy().into_owned(),
                    format!("{:x}", Sha256::digest(fs::read(p)?)),
                ))
            })
            .collect::<io::Result<std::collections::BTreeMap<_, _>>>()?;
        assert_eq!(journal, after);
        fs::write(
            cg.join(format!(
                "run-{}/cgroup.subtree_control",
                record.workload.as_ref().unwrap().run_id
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
        let config = create("revoked")?;
        let launch = Launch::prepare_isolated(&source, &digest, &config, cache, &root("revoked"))?;
        let grant = auth.prepare_package_dispatch(authorized).unwrap();
        assert_eq!(
            auth.handle(AuthRequest {
                path: "/api/v1/auth/logout",
                ..authorized
            })
            .status,
            200
        );
        assert!(
            matches!(launch.deliver(grant),Err(DeliveryError::Authorization(ref e))if e.status==401)
        );
        assert!(Service::open(&config)?.inspect()?.is_empty());
        assert_eq!(before, native()?);
        let proof = json!({"status":"PASS","scope":"authenticatedIsolatedCandidateOnly","planId":id,"productSha256":digest,"receipt":receipt,"record":record,"journalSha256":journal,"actualSignedInstall":true,"sourceReplacedAfterCapture":true,"receiverReaped":true,"sameOriginalSession":true,"nativeRootCapacityBefore":root_capacity,"changedCacheRefusedBeforeAllocation":true,"revokedBeforeSend":true,"replayRejected":true,"nativeUnmodified":true,"loopsDetached":true,"liveInstall":false,"transactionFinalized":false,"canExecute":false,"bootId":fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim()});
        save("seed.json", &proof)?;
        println!("{proof}");
        Ok(())
    }
}
