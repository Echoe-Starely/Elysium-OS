//! Private one-shot reviewed-intent delivery to an immutable product process.
//! Explicit trusted modes for receipt, preparation or original isolated work.
//! The active mode is bound to a trusted worker and the original product image.
use crate::{
    auth::PackageDispatch,
    package_candidate_runtime::Runtime,
    package_candidate_service::Service,
    package_dispatch_execution::{self as execution, Report, Selection},
    package_dispatch_task::Terminal,
    package_preflight::Intent,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::process::CommandExt,
    },
    path::Path,
    process::{Child, Stdio},
    time::{Duration, Instant},
};
pub const ENTRY: &str = "--package-dispatch-receiver";
pub const PREPARE_ENTRY: &str = "--package-reviewed-dispatch-receiver";
pub const EXECUTE_ENTRY: &str = "--package-isolated-dispatch-receiver";
pub const ACTIVE_ENTRY: &str = "--package-active-dispatch-worker";
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Receipt,
    Prepare,
    Isolated,
    Active,
}
impl Mode {
    pub(crate) fn entry(self) -> &'static str {
        match self {
            Self::Receipt => ENTRY,
            Self::Prepare => PREPARE_ENTRY,
            Self::Isolated => EXECUTE_ENTRY,
            Self::Active => ACTIVE_ENTRY,
        }
    }
    fn scope(self) -> &'static str {
        match self {
            Self::Receipt => "receivedReviewedIntentOnly",
            Self::Prepare => "preparedReviewedIntentOnly",
            Self::Isolated => "isolatedReviewedCandidateStopped",
            Self::Active => "verifiedReviewedPackageActivation",
        }
    }
}
const LIMIT: usize = 2048;
const WAIT: Duration = Duration::from_secs(5);
// Separate receipt wait for the existing solver and durable preparation. This
// is not a hard deadline for capture, preparation, filesystem sync or reaping.
const PREPARE_WAIT: Duration = Duration::from_secs(45);
fn invalid(s: &str) -> io::Error {
    io::Error::other(s)
}
fn active_intent(intent: &Intent) -> bool {
    intent.action == crate::package_preflight::Action::Upgrade && intent.package == "rpcd"
}
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn raw(fd: i32) -> io::Result<File> {
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}
fn pair() -> io::Result<[File; 2]> {
    let mut fds = [-1; 2];
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
            fds.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let files = [raw(fds[0])?, raw(fds[1])?];
    for f in &files {
        let enabled: libc::c_int = 1;
        if unsafe {
            libc::setsockopt(
                f.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PASSCRED,
                (&enabled as *const libc::c_int).cast(),
                std::mem::size_of_val(&enabled) as _,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(files)
}
fn socket(f: &File) -> io::Result<libc::ucred> {
    for (option, expected) in [
        (libc::SO_TYPE, libc::SOCK_SEQPACKET),
        (libc::SO_DOMAIN, libc::AF_UNIX),
    ] {
        let mut value: libc::c_int = 0;
        let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                f.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&mut value as *mut libc::c_int).cast(),
                &mut len,
            )
        } != 0
            || len as usize != std::mem::size_of_val(&value)
            || value != expected
        {
            return Err(invalid("private Unix packet channel required"));
        }
    }
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of_val(&cred) as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            f.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    } != 0
        || len as usize != std::mem::size_of_val(&cred)
    {
        return Err(invalid("channel peer identity missing"));
    }
    Ok(cred)
}
fn send(f: &File, bytes: &[u8]) -> io::Result<()> {
    if bytes.is_empty() || bytes.len() > LIMIT {
        return Err(invalid("dispatch packet size refused"));
    }
    let n = unsafe {
        libc::send(
            f.as_raw_fd(),
            bytes.as_ptr().cast(),
            bytes.len(),
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n as usize != bytes.len() {
        return Err(invalid("partial dispatch packet"));
    }
    Ok(())
}
fn receive(f: &File, pid: u32, deadline: Instant) -> io::Result<Vec<u8>> {
    loop {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "dispatch receive deadline",
            ));
        }
        let mut bytes = [0u8; LIMIT];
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
                f.as_raw_fd(),
                &mut msg,
                libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if e.kind() != io::ErrorKind::WouldBlock {
                return Err(e);
            }
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(i32::MAX as u128) as i32;
            let mut wait = libc::pollfd {
                fd: f.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let polled = unsafe { libc::poll(&mut wait, 1, remaining) };
            if polled < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return Err(io::Error::last_os_error());
            }
            continue;
        }
        let mut credentials = None;
        let mut refused = false;
        unsafe {
            let mut header = libc::CMSG_FIRSTHDR(&msg);
            while !header.is_null() {
                let h = &*header;
                if h.cmsg_level == libc::SOL_SOCKET && h.cmsg_type == libc::SCM_RIGHTS {
                    // Reject and close every installed descriptor, even when
                    // data or ancillary truncation will reject this packet.
                    let count = (h.cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize)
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
        if n == 0
            || refused
            || msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
            || credentials.is_none_or(|c| c.pid <= 0 || c.pid as u32 != pid || c.uid != 0)
        {
            return Err(invalid("dispatch packet identity or framing refused"));
        }
        return Ok(bytes[..n as usize].to_vec());
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Request {
    schema_version: u8,
    nonce: String,
    intent: Intent,
    expected_plan_id: String,
}
fn decode(bytes: &[u8]) -> io::Result<Request> {
    if bytes.is_empty() || bytes.len() > LIMIT {
        return Err(invalid("dispatch packet size refused"));
    }
    let v: Request = serde_json::from_slice(bytes)?;
    if v.schema_version != 1
        || !crate::package_transaction::fingerprint(&v.nonce)
        || !crate::package_plan_review::valid_id(&v.expected_plan_id)
    {
        return Err(invalid("dispatch schema or identity refused"));
    }
    crate::package_preflight::parse_intent(&serde_json::to_vec(&v.intent)?).map_err(invalid)?;
    Ok(v)
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Ready {
    schema_version: u8,
    kind: String,
    product_sha256: String,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Reply {
    schema_version: u8,
    scope: String,
    request_sha256: String,
    request_nonce: String,
    plan_id: String,
    intent: Intent,
    product_sha256: String,
    receiver_pid: u32,
    can_execute: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    execution: Option<crate::package_dispatch_execution::Report>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    activation: Option<Terminal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refusal: Option<String>,
}
#[derive(Debug, Serialize)]
#[serde(transparent)]
pub struct Receipt(Reply);

impl Receipt {
    pub(crate) fn terminal(&self) -> Option<&Terminal> {
        self.0.activation.as_ref()
    }
}

/// Explicit service selections. Worker and product ELF both require their own
/// independently provisioned digest; neither comes from the reviewed request.
pub struct ActiveWorker<'a> {
    pub worker: &'a File,
    pub worker_sha256: &'a str,
    pub product: &'a File,
    pub product_sha256: &'a str,
    pub configuration: &'a Path,
    pub cache: &'a Path,
    pub staging_parent: &'a Path,
}

struct ActiveLaunch {
    product: Runtime,
    root: std::path::PathBuf,
    identity: String,
}

/// The unused receiver is started before authorization, without any intent.
/// Its captured product source/digest must be selected by the trusted service.
/// Dropping any unfinished attempt closes the channel and kills/reaps its child.
pub struct Launch {
    runtime: Runtime,
    child: Option<Child>,
    channel: File,
    nonce: String,
    product_sha256: String,
    scope: &'static str,
    wait: Duration,
    active: Option<ActiveLaunch>,
    _selection: Option<crate::package_candidate_service::DispatchSelection>,
    _execution: Option<crate::package_dispatch_execution::Selection>,
}
impl Drop for Launch {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
impl Launch {
    pub fn prepare(source: &File, expected: &str) -> io::Result<Self> {
        Self::prepare_inner(source, expected, None, None, None)
    }
    /// Trusted service selection only. The browser cannot select this path.
    /// Existing persistent configuration is inspected and closed before spawn;
    /// the receiver reopens and checks the exact selection after authorization.
    pub fn prepare_reviewed(source: &File, expected: &str, root: &Path) -> io::Result<Self> {
        Self::prepare_selected(source, expected, root, None)
    }
    /// Trusted internal candidate execution only. Cache and staging parent are
    /// private service selections, never request fields. No active-root apply.
    pub fn prepare_isolated(
        source: &File,
        expected: &str,
        root: &Path,
        cache: &Path,
        staging_parent: &Path,
    ) -> io::Result<Self> {
        let selected =
            crate::package_dispatch_execution::Selection::capture(cache, staging_parent)?;
        Self::prepare_selected(source, expected, root, Some(selected))
    }

    pub fn prepare_active(config: ActiveWorker<'_>) -> io::Result<Self> {
        let selected = Service::open(config.configuration)?.pin_dispatch()?;
        let identity = selected.fingerprint.clone();
        let execution = Selection::capture(config.cache, config.staging_parent)?;
        let active = ActiveLaunch {
            product: Runtime::capture(
                config.product,
                config.product_sha256,
                config.product_sha256,
            )?,
            root: config.configuration.into(),
            identity: identity.clone(),
        };
        Self::prepare_inner(
            config.worker,
            config.worker_sha256,
            Some((config.configuration, &identity, selected)),
            Some(execution),
            Some(active),
        )
    }

    pub(crate) fn is_active(&self) -> bool {
        self.active.is_some()
    }
    fn prepare_selected(
        source: &File,
        expected: &str,
        root: &Path,
        execution: Option<crate::package_dispatch_execution::Selection>,
    ) -> io::Result<Self> {
        let selected = crate::package_candidate_service::Service::open(root)?.pin_dispatch()?;
        let identity = selected.fingerprint.clone();
        Self::prepare_inner(
            source,
            expected,
            Some((root, &identity, selected)),
            execution,
            None,
        )
    }
    fn prepare_inner(
        source: &File,
        expected: &str,
        selection: Option<(
            &Path,
            &str,
            crate::package_candidate_service::DispatchSelection,
        )>,
        execution: Option<crate::package_dispatch_execution::Selection>,
        active: Option<ActiveLaunch>,
    ) -> io::Result<Self> {
        if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 {
            return Err(invalid("root dispatcher required"));
        }
        // The Runtime binding is code identity here, not a transaction Plan.
        let runtime = Runtime::capture(source, expected, expected)?;
        let [channel, receiver] = pair()?;
        let mut nonce = [0u8; 32];
        crate::auth::SecureRandom::fill(&crate::auth::SystemSecureRandom, &mut nonce)?;
        let mode = if active.is_some() {
            Mode::Active
        } else if execution.is_some() {
            Mode::Isolated
        } else if selection.is_some() {
            Mode::Prepare
        } else {
            Mode::Receipt
        };
        let mut command = runtime.dispatch_command(mode)?;
        command
            .arg(receiver.as_raw_fd().to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some((root, identity, _)) = &selection {
            command.arg(root).arg(identity);
        }
        if let Some(execution) = &execution {
            command.args(execution.arguments());
        }
        if let Some(active) = &active {
            let product = active.product.file().try_clone()?;
            command
                .arg(product.as_raw_fd().to_string())
                .arg(active.product.sha256());
            unsafe {
                command.pre_exec(move || {
                    if libc::fcntl(product.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(receiver.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn()?;
        drop(command);
        let result = Self {
            runtime,
            child: Some(child),
            channel,
            nonce: nonce.iter().map(|v| format!("{v:02x}")).collect(),
            product_sha256: expected.into(),
            scope: mode.scope(),
            wait: match mode {
                Mode::Receipt => WAIT,
                Mode::Prepare => PREPARE_WAIT,
                Mode::Isolated | Mode::Active => Duration::from_secs(240),
            },
            active,
            _selection: selection.map(|(_, _, pin)| pin),
            _execution: execution,
        };
        let ready: Ready = serde_json::from_slice(&receive(
            &result.channel,
            result.id(),
            Instant::now() + WAIT,
        )?)?;
        if ready.schema_version != 1 || ready.kind != "ready" || ready.product_sha256 != expected {
            return Err(invalid("dispatch receiver not ready"));
        }
        Ok(result)
    }
    pub fn id(&self) -> u32 {
        self.child.as_ref().expect("owned receiver").id()
    }
    /// Under the live auth mutex, only serialize/hash and make one nonblocking
    /// send. Waiting, receipt checking and child reaping all happen afterwards.
    pub fn deliver(self, grant: PackageDispatch<'_>) -> Result<Receipt, DeliveryError> {
        self.initiate(grant)?.complete()
    }
    /// Once this returns, delivery has begun. Dropping or failing to confirm a
    /// Pending does not prove absence of a durable Prepared record. Never retry
    /// from a missing ACK; inspect/reconcile the original journal explicitly.
    pub fn initiate(self, grant: PackageDispatch<'_>) -> Result<Pending, DeliveryError> {
        self.runtime
            .validate(&self.product_sha256)
            .map_err(DeliveryError::Transport)?;
        let expected = grant
            .dispatch(|intent, id| -> io::Result<(String, Vec<u8>)> {
                let bytes = serde_json::to_vec(&Request {
                    schema_version: 1,
                    nonce: self.nonce.clone(),
                    intent: Intent {
                        action: intent.action,
                        package: intent.package.clone(),
                    },
                    expected_plan_id: id.into(),
                })?;
                if self.active.is_some() && !active_intent(intent) {
                    return Err(invalid(
                        "active dispatch requires the reviewed rpcd upgrade",
                    ));
                }
                let digest = hash(&bytes);
                send(&self.channel, &bytes)?;
                Ok((digest, bytes))
            })
            .map_err(DeliveryError::Authorization)?
            .map_err(DeliveryError::Transport)?;
        let deadline = Instant::now() + self.wait;
        Ok(Pending {
            launch: self,
            expected,
            deadline,
        })
    }
}
#[must_use = "an initiated dispatch must be confirmed or explicitly abandoned and reconciled"]
pub struct Pending {
    launch: Launch,
    expected: (String, Vec<u8>),
    deadline: Instant,
}
impl Pending {
    pub fn id(&self) -> u32 {
        self.launch.id()
    }
    /// Stop and reap only this owned receiver, with its actual exit status.
    /// Does not cancel a transaction or prove workload/guardian/mount cleanup.
    /// Durable admission may already exist: reconcile the original service.
    pub fn stop_receiver(mut self) -> io::Result<std::process::ExitStatus> {
        let child = self.launch.child.as_mut().expect("owned receiver");
        child.kill()?;
        let status = child.wait()?;
        self.launch.child.take();
        Ok(status)
    }
    pub fn complete(mut self) -> Result<Receipt, DeliveryError> {
        let receipt: Reply = serde_json::from_slice(
            &receive(&self.launch.channel, self.id(), self.deadline)
                .map_err(DeliveryError::Unconfirmed)?,
        )
        .map_err(|e| DeliveryError::Unconfirmed(e.into()))?;
        let request = decode(&self.expected.1).map_err(DeliveryError::Unconfirmed)?;
        if receipt.schema_version != 1
            || receipt.scope != self.launch.scope
            || receipt.request_sha256 != self.expected.0
            || receipt.request_nonce != self.launch.nonce
            || receipt.product_sha256 != self.launch.product_sha256
            || receipt.plan_id != request.expected_plan_id
            || receipt.receiver_pid != self.id()
            || receipt.can_execute
            || serde_json::to_value(&receipt.intent)
                .map_err(|e| DeliveryError::Unconfirmed(e.into()))?
                != serde_json::to_value(&request.intent)
                    .map_err(|e| DeliveryError::Unconfirmed(e.into()))?
        {
            return Err(DeliveryError::Unconfirmed(invalid(
                "dispatch receipt differs",
            )));
        }
        if let Some(refusal) = &receipt.refusal {
            return Err(DeliveryError::Unconfirmed(invalid(&format!(
                "receiver refused: {refusal}"
            ))));
        }
        match (&receipt.execution, &receipt.activation, &self.launch.active) {
            (Some(report), Some(_), Some(active)) => report
                .validate(
                    &request.expected_plan_id,
                    active.product.sha256(),
                    request.intent.action,
                )
                .map_err(DeliveryError::Unconfirmed)?,
            (Some(report), None, None) if self.launch.scope == Mode::Isolated.scope() => report
                .validate(
                    &request.expected_plan_id,
                    &self.launch.product_sha256,
                    request.intent.action,
                )
                .map_err(DeliveryError::Unconfirmed)?,
            (None, None, None) if self.launch.scope != Mode::Isolated.scope() => (),
            _ => {
                return Err(DeliveryError::Unconfirmed(invalid(
                    "execution receipt scope differs",
                )));
            }
        }
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = self
                .launch
                .child
                .as_mut()
                .unwrap()
                .try_wait()
                .map_err(DeliveryError::Unconfirmed)?
            {
                self.launch.child.take();
                if !status.success() {
                    return Err(DeliveryError::Unconfirmed(invalid(
                        "dispatch receiver failed after receipt",
                    )));
                }
                break;
            }
            if Instant::now() >= deadline {
                return Err(DeliveryError::Unconfirmed(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "dispatch receiver exit deadline",
                )));
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        if let Some(active) = &self.launch.active {
            let checked = || {
                let service = Service::open_for_dispatch(&active.root, &active.identity)?;
                let record = service.verified_dispatch_record(&request.expected_plan_id)?;
                if !receipt
                    .activation
                    .as_ref()
                    .is_some_and(|value| value.matches(&record))
                    || !receipt
                        .execution
                        .as_ref()
                        .is_some_and(|report| report.matches_direct_terminal(&record))
                    || record.plan.action != request.intent.action
                    || record.plan.package != request.intent.package
                {
                    return Err(invalid(
                        "active worker receipt differs from durable transaction",
                    ));
                }
                Ok(())
            };
            checked().map_err(DeliveryError::Unconfirmed)?;
        }
        Ok(Receipt(receipt))
    }
}
#[derive(Debug)]
pub enum DeliveryError {
    Authorization(crate::auth::AuthHttpResponse),
    Transport(io::Error),
    /// The authorized send succeeded. Durable state may exist even without ACK.
    Unconfirmed(io::Error),
}

pub fn receive_inherited(arguments: &[String]) -> io::Result<()> {
    receive_selected(arguments, Mode::Receipt, None)
}
pub fn receive_prepared_inherited(arguments: &[String]) -> io::Result<()> {
    receive_selected(arguments, Mode::Prepare, None)
}
pub fn receive_isolated_inherited(arguments: &[String]) -> io::Result<()> {
    receive_selected(arguments, Mode::Isolated, None)
}

/// This value can only be created after receiving an authenticated delivery,
/// reviewing the plan under its original lock and verifying the signed release.
pub struct ActiveTask<'a> {
    service: &'a mut Service,
    release: crate::package_activation::RpcdRelease,
    report: Report,
}

pub struct ActiveReceipt(Report, Terminal);

impl ActiveTask<'_> {
    pub(crate) fn retain_migrated_rpcd_socket(&mut self) -> io::Result<()> {
        self.release.omit_already_applied_socket_migration()
    }
    pub fn complete(
        self,
        activation: &crate::package_activation::Activation,
        adapter: &mut impl crate::package_activation::Service,
    ) -> io::Result<ActiveReceipt> {
        let record = self
            .service
            .activate_rpcd(&self.release, activation, adapter)?;
        if !self.report.matches_direct_terminal(&record) {
            return Err(invalid("active task did not finish the admitted record"));
        }
        Ok(ActiveReceipt(self.report, Terminal::from_record(record)?))
    }
}

type ActiveAdapter = fn(ActiveTask<'_>) -> io::Result<ActiveReceipt>;

/// The dedicated trusted executable selects its adapter in compiled code.
/// Direct invocation without the original sealed image and peer is refused.
pub fn receive_active_inherited(arguments: &[String], adapter: ActiveAdapter) -> io::Result<()> {
    receive_selected(arguments, Mode::Active, Some(adapter))
}

fn receive_selected(
    arguments: &[String],
    mode: Mode,
    adapter: Option<ActiveAdapter>,
) -> io::Result<()> {
    if unsafe { libc::getuid() } != 0
        || unsafe { libc::geteuid() } != 0
        || arguments.len()
            != match mode {
                Mode::Receipt => 2,
                Mode::Prepare => 4,
                Mode::Isolated => 8,
                Mode::Active => 10,
            }
        || !crate::package_transaction::fingerprint(&arguments[0])
        || std::fs::read_dir("/proc/self/task")?.count() != 1
    {
        return Err(invalid("single-thread internal dispatch protocol required"));
    }
    let (channel, product) = if mode == Mode::Active {
        let [channel, product] = crate::package_inherited_handles::duplicate::<2>(&[
            arguments[1].clone(),
            arguments[8].clone(),
        ])?;
        (channel, Some(product))
    } else {
        let [channel] = crate::package_inherited_handles::duplicate::<1>(&arguments[1..2])?;
        (channel, None)
    };
    let parent = socket(&channel)?;
    if parent.pid <= 1 || parent.uid != 0 || unsafe { libc::getppid() } != parent.pid {
        return Err(invalid("original dispatch parent required"));
    }
    let runtime = Runtime::receive(File::open("/proc/self/exe")?, &arguments[0], &arguments[0])?;
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } != 0
        || unsafe { libc::getppid() } != parent.pid
    {
        return Err(invalid("dispatch parent changed"));
    }
    let (runtime, execution_code) = if let Some(product) = product {
        (
            Runtime::receive(product, &arguments[9], &arguments[9])?,
            arguments[9].as_str(),
        )
    } else {
        (runtime, arguments[0].as_str())
    };
    send(
        &channel,
        &serde_json::to_vec(&Ready {
            schema_version: 1,
            kind: "ready".into(),
            product_sha256: arguments[0].clone(),
        })?,
    )?;
    let bytes = receive(&channel, parent.pid as u32, Instant::now() + WAIT)?;
    let request = decode(&bytes)?;
    if mode == Mode::Active && !active_intent(&request.intent) {
        return Err(invalid(
            "active dispatch requires the reviewed rpcd upgrade",
        ));
    }
    if unsafe { libc::getppid() } != parent.pid {
        return Err(invalid("dispatch parent changed"));
    }
    // Keep the original Service and live Session (including the native APK
    // lock) through ACK publication. Any send failure or process death leaves
    // original Prepared history for reconciliation, never automatic replay.
    let mut service = if mode != Mode::Receipt {
        Some(
            crate::package_candidate_service::Service::open_for_dispatch(
                Path::new(&arguments[2]),
                &arguments[3],
            )?,
        )
    } else {
        None
    };
    let mut session = if let Some(service) = &mut service {
        let mut session = service.prepare_reviewed(
            Intent {
                action: request.intent.action,
                package: request.intent.package.clone(),
            },
            &request.expected_plan_id,
        )?;
        session.validate()?;
        Some(session)
    } else {
        None
    };
    if unsafe { libc::getppid() } != parent.pid {
        return Err(invalid("dispatch parent changed after preparation"));
    }
    if let Some(session) = &mut session {
        session.validate()?;
    }
    let mut refusal = None;
    let (execution, activation) = if matches!(mode, Mode::Isolated | Mode::Active) {
        let selection = Selection::receive(&arguments[4..8])?;
        let prepared = session
            .take()
            .ok_or_else(|| invalid("original execution session missing"))?;
        let result = if let Some(adapter) = adapter {
            execution::execute_rpcd(
                prepared,
                runtime,
                selection,
                &request.nonce,
                &request.expected_plan_id,
                execution_code,
            )
            .and_then(|(report, release)| {
                let ActiveReceipt(report, terminal) = adapter(ActiveTask {
                    service: service
                        .as_mut()
                        .ok_or_else(|| invalid("original activation service missing"))?,
                    release,
                    report,
                })?;
                Ok((Some(report), Some(terminal)))
            })
        } else {
            execution::execute(
                prepared,
                runtime,
                selection,
                &request.nonce,
                &request.expected_plan_id,
                execution_code,
            )
            .map(|report| (Some(report), None))
        };
        match result {
            Ok(result) => result,
            Err(error) => {
                refusal = Some(error.to_string().chars().take(256).collect());
                (None, None)
            }
        }
    } else {
        (None, None)
    };
    send(
        &channel,
        &serde_json::to_vec(&Reply {
            schema_version: 1,
            scope: mode.scope().into(),
            request_sha256: hash(&bytes),
            request_nonce: request.nonce,
            plan_id: request.expected_plan_id,
            intent: request.intent,
            product_sha256: arguments[0].clone(),
            receiver_pid: std::process::id(),
            can_execute: false,
            execution,
            activation,
            refusal,
        })?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request() -> Vec<u8> {
        serde_json::to_vec(&Request {
            schema_version: 1,
            nonce: "a".repeat(64),
            intent: Intent {
                action: crate::package_preflight::Action::Install,
                package: "libxtables12".into(),
            },
            expected_plan_id: format!("tx-{}", "b".repeat(64)),
        })
        .unwrap()
    }
    #[test]
    fn private_packets_require_actual_sender_and_preserve_exact_bytes() {
        let [a, b] = pair().unwrap();
        assert_eq!(socket(&a).unwrap().pid as u32, std::process::id());
        let bytes = request();
        send(&a, &bytes).unwrap();
        assert_eq!(
            receive(&b, std::process::id(), Instant::now() + WAIT).unwrap(),
            bytes
        );
        send(&a, &bytes).unwrap();
        assert!(receive(&b, std::process::id() + 1, Instant::now() + WAIT).is_err());
    }
    #[test]
    fn strict_request_rejects_unknown_fields_invalid_ids_and_intents() {
        let valid = request();
        assert_eq!(decode(&valid).unwrap().intent.package, "libxtables12");
        for mutation in 0..5 {
            let mut v: serde_json::Value = serde_json::from_slice(&valid).unwrap();
            match mutation {
                0 => v["schemaVersion"] = 2.into(),
                1 => v["nonce"] = "bad".into(),
                2 => v["expectedPlanId"] = "tx-bad".into(),
                3 => v["intent"]["package"] = "../etc".into(),
                _ => v["command"] = "/bin/sh".into(),
            }
            assert!(decode(&serde_json::to_vec(&v).unwrap()).is_err());
        }
        assert!(decode(&[]).is_err());
        assert!(decode(&vec![b' '; LIMIT + 1]).is_err());
    }
    #[test]
    fn oversized_packets_eof_and_deadlines_refuse() {
        let [a, b] = pair().unwrap();
        let bytes = vec![b'x'; LIMIT + 1];
        assert!(send(&a, &bytes).is_err());
        assert_eq!(
            unsafe {
                libc::send(
                    a.as_raw_fd(),
                    bytes.as_ptr().cast(),
                    bytes.len(),
                    libc::MSG_NOSIGNAL,
                )
            },
            bytes.len() as isize
        );
        assert!(receive(&b, std::process::id(), Instant::now() + WAIT).is_err());
        assert_eq!(
            receive(&b, std::process::id(), Instant::now())
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        drop(a);
        assert!(receive(&b, std::process::id(), Instant::now() + WAIT).is_err());
    }
    #[test]
    fn nonblocking_send_refuses_full_queue_without_waiting() {
        let [a, _b] = pair().unwrap();
        let bytes = vec![b'x'; LIMIT];
        let mut refused = false;
        for _ in 0..1024 {
            match send(&a, &bytes) {
                Ok(()) => (),
                Err(e) => {
                    assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
                    refused = true;
                    break;
                }
            }
        }
        assert!(refused);
    }
    #[test]
    fn received_rights_are_rejected_and_closed_without_closing_original() {
        fn count() -> usize {
            std::fs::read_dir("/proc/self/fd").unwrap().count()
        }
        let [a, b] = pair().unwrap();
        let original = File::open("/dev/null").unwrap();
        let baseline = count();
        let mut byte = *b"x";
        let mut control = [0usize; 8];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        unsafe {
            msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<i32>() as _) as _;
            let h = libc::CMSG_FIRSTHDR(&msg);
            (*h).cmsg_level = libc::SOL_SOCKET;
            (*h).cmsg_type = libc::SCM_RIGHTS;
            (*h).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<i32>() as _) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(h).cast::<i32>(), original.as_raw_fd());
            assert_eq!(libc::sendmsg(a.as_raw_fd(), &msg, libc::MSG_NOSIGNAL), 1);
        }
        assert!(receive(&b, std::process::id(), Instant::now() + WAIT).is_err());
        assert_eq!(count(), baseline);
        assert!(original.metadata().is_ok());
    }
    #[test]
    fn ordinary_files_and_streams_cannot_replace_packet_channel() {
        let ordinary = File::open("/dev/null").unwrap();
        assert!(socket(&ordinary).is_err());
        let (stream, _) = std::os::unix::net::UnixStream::pair().unwrap();
        let stream =
            raw(unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) }).unwrap();
        assert!(socket(&stream).is_err());
    }
}
