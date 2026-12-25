//! Router-owned update jobs. Only the explicit, capability-checked selection is
//! durable. Never persist client credentials, download URLs or executable data.
use super::super::new_file;
use super::{
    Action, CANCELLED, Installed, Progress, Result, STATE, Transfer, app_install, firmware,
    json_file, perform, snapshot, source,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs::{self, File},
    io,
    path::Path,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

const UNAVAILABLE: &str = "queue_unavailable";
const INVALID: &str = "invalid_selection";
const INVALID_CANCEL: &str = "invalid_cancel";
const TRANSFERS: usize = 3;
const JOURNAL: &str = "app-jobs.json";
const MAX_APPS: usize = super::SOURCES.len();

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub(super) enum Phase {
    Queued,
    Checking,
    Downloading,
    Verifying,
    Waiting,
    Installing,
    Cancelling,
    Cancelled,
    Done,
    Failed,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    action: Operation,
    apps: Vec<Choice>,
}

#[derive(Deserialize, Clone, Copy, Eq, PartialEq, Serialize, Debug)]
#[serde(rename_all = "lowercase")]
enum Operation {
    Check,
    Install,
}

#[derive(Deserialize, Serialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
struct Choice {
    app: String,
    id: Option<String>,
}

#[derive(Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CancelTarget {
    app: String,
    job_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CancelBatch {
    jobs: Vec<CancelTarget>,
}

impl Choice {
    fn valid(&self, action: Operation) -> bool {
        source(&self.app).is_ok()
            && match (&self.id, action) {
                (None, Operation::Check) => true,
                (Some(id), Operation::Install) => {
                    id.len() == 64
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                }
                _ => false,
            }
    }
}

fn parse(body: &[u8]) -> Result<Batch> {
    if body.len() > 256 + MAX_APPS * 160 || !body.trim_ascii_start().starts_with(b"{") {
        return Err(INVALID);
    }
    let batch: Batch = serde_json::from_slice(body).map_err(|_| INVALID)?;
    if batch.apps.is_empty() || batch.apps.len() > MAX_APPS {
        return Err(INVALID);
    }
    for (i, item) in batch.apps.iter().enumerate() {
        if !item.valid(batch.action) || batch.apps[..i].iter().any(|a| a.app == item.app) {
            return Err(INVALID);
        }
    }
    Ok(batch)
}

fn parse_cancel(body: &[u8]) -> Result<Vec<CancelTarget>> {
    if body.len() > 256 + MAX_APPS * 160 || !body.trim_ascii_start().starts_with(b"{") {
        return Err(INVALID_CANCEL);
    }
    let batch: CancelBatch = serde_json::from_slice(body).map_err(|_| INVALID_CANCEL)?;
    if batch.jobs.is_empty() || batch.jobs.len() > MAX_APPS {
        return Err(INVALID_CANCEL);
    }
    for (i, item) in batch.jobs.iter().enumerate() {
        if source(&item.app).is_err()
            || item.job_id.is_empty()
            || item.job_id.len() > 128
            || !item
                .job_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || batch.jobs[..i].iter().any(|old| old.app == item.app)
        {
            return Err(INVALID_CANCEL);
        }
    }
    Ok(batch.jobs)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    job_id: String,
    choice: Choice,
    phase: Phase,
    #[serde(skip)]
    transfer: Option<Transfer>,
    // Sealed immediately before touching the installed files. Never rerun a
    // transaction whose activation was interrupted at an unknown boundary.
    target: Option<(u64, String)>,
    result: Option<Value>,
    error: Option<String>,
}

impl Job {
    fn action(&self) -> Operation {
        if self.choice.id.is_some() {
            Operation::Install
        } else {
            Operation::Check
        }
    }
    fn active(&self) -> bool {
        !matches!(self.phase, Phase::Done | Phase::Failed | Phase::Cancelled)
    }
    fn finish(&mut self, outcome: Result<Value>) {
        match outcome {
            Ok(value) => {
                self.result = Some(value);
                self.phase = Phase::Done;
            }
            Err(code) => {
                self.error = Some(code.to_owned());
                self.phase = Phase::Failed;
            }
        }
    }
    fn cancel(&mut self) {
        self.transfer = None;
        self.target = None;
        self.result = None;
        self.error = None;
        self.phase = Phase::Cancelled;
    }
    fn public(&self) -> Value {
        let mut value = json!({"jobId":self.job_id,"app":self.choice.app,"action":self.action(),
            "phase":self.phase,"result": self.result,"error":self.error});
        if let (Phase::Downloading | Phase::Cancelling, Some(transfer)) =
            (self.phase, &self.transfer)
        {
            value["downloadedBytes"] = json!(transfer.received.load(Ordering::Relaxed));
            value["totalBytes"] = json!(transfer.total);
        }
        value
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    schema: u8,
    os: u64,
    jobs: Vec<Job>,
}

impl Journal {
    fn empty(os: u64) -> Self {
        Self {
            schema: 1,
            os,
            jobs: vec![],
        }
    }
    fn public(&self) -> Value {
        json!({"schemaVersion":1, "jobs":self.jobs.iter().map(Job::public).collect::<Vec<_>>()})
    }
    // Stage the entire request before accepting any of its entries.
    fn plan(&self, batch: Batch) -> Result<(Self, Vec<String>)> {
        let mut next = self.clone();
        let mut accepted = Vec::new();
        for choice in batch.apps {
            if let Some(job) = self
                .jobs
                .iter()
                .find(|j| j.choice.app == choice.app && j.active())
            {
                if job.choice != choice {
                    return Err("app_busy");
                }
                continue;
            }
            next.jobs.retain(|j| j.choice.app != choice.app);
            let job_id = format!("{}-{}", choice.app, stamp()?);
            accepted.push(job_id.clone());
            next.jobs.push(Job {
                choice,
                job_id,
                phase: Phase::Queued,
                transfer: None,
                target: None,
                error: None,
                result: None,
            });
        }
        Ok((next, accepted))
    }

    fn cancel_plan(&self, targets: &[CancelTarget]) -> Result<(Self, Vec<String>)> {
        let mut next = self.clone();
        let mut changed = Vec::new();
        for target in targets {
            let current = self
                .jobs
                .iter()
                .find(|job| job.choice.app == target.app && job.job_id == target.job_id)
                .ok_or("job_missing")?;
            if current.action() != Operation::Install {
                return Err("cancel_too_late");
            }
            match current.phase {
                Phase::Installing => return Err("cancel_too_late"),
                Phase::Done | Phase::Failed | Phase::Cancelled | Phase::Cancelling => {}
                Phase::Queued => {
                    next.jobs
                        .iter_mut()
                        .find(|job| job.job_id == current.job_id)
                        .ok_or(UNAVAILABLE)?
                        .cancel();
                    changed.push(current.job_id.clone());
                }
                Phase::Checking | Phase::Downloading | Phase::Verifying | Phase::Waiting => {
                    next.jobs
                        .iter_mut()
                        .find(|job| job.job_id == current.job_id)
                        .ok_or(UNAVAILABLE)?
                        .phase = Phase::Cancelling;
                    changed.push(current.job_id.clone());
                }
            }
        }
        Ok((next, changed))
    }

    fn load(os: u64) -> Result<Self> {
        let path = Path::new(STATE).join(JOURNAL);
        let mut data: Self = match json_file(&path) {
            Ok(book) => book,
            Err(e)
                if e.kind() == io::ErrorKind::NotFound
                    && fs::symlink_metadata(&path)
                        .is_err_and(|e| e.kind() == io::ErrorKind::NotFound) =>
            {
                return Ok(Self::empty(os));
            }
            Err(_) => return Err(UNAVAILABLE),
        };
        if data.schema != 1 || data.jobs.len() > MAX_APPS {
            return Err(UNAVAILABLE);
        }
        if data.os != os {
            return Ok(Self::empty(os));
        }
        for (i, job) in data.jobs.iter().enumerate() {
            if !job.choice.valid(job.action())
                || job.job_id.is_empty()
                || data.jobs[..i]
                    .iter()
                    .any(|j| j.job_id == job.job_id || j.choice.app == job.choice.app)
                || (job.phase == Phase::Done) != job.result.is_some()
                || (job.phase == Phase::Failed) != job.error.is_some()
                || (matches!(job.phase, Phase::Cancelling | Phase::Cancelled)
                    && (job.result.is_some() || job.error.is_some()))
                || (job.active() && (job.phase == Phase::Installing) != job.target.is_some())
            {
                return Err(UNAVAILABLE);
            }
        }
        let mut changed = false;
        for job in data.jobs.iter_mut().filter(|j| j.active()) {
            if job.phase == Phase::Installing {
                job.finish(reconcile(
                    job,
                    os,
                    app_install::completion(&job.choice.app, os),
                ));
                changed = true;
            } else if job.phase == Phase::Cancelling {
                job.cancel();
                changed = true;
            } else {
                // Temporary bytes are never trusted after a restart.
                job.phase = Phase::Queued;
            }
        }
        if changed {
            data.save()?;
        }
        Ok(data)
    }

    fn save(&self) -> Result<()> {
        let parent = Path::new(STATE);
        let final_path = parent.join(JOURNAL);
        let temp = parent.join(format!(".app-jobs-{}-{}", std::process::id(), stamp()?));
        let bytes = serde_json::to_vec(self).map_err(|_| UNAVAILABLE)?;
        new_file(&temp, &bytes, 0o600).map_err(|_| UNAVAILABLE)?;
        if fs::rename(&temp, &final_path).is_err() {
            let _ = fs::remove_file(&temp);
            return Err(UNAVAILABLE);
        }
        File::open(parent)
            .and_then(|file| file.sync_all())
            .map_err(|_| UNAVAILABLE)
    }
}

fn stamp() -> Result<u128> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| UNAVAILABLE)?
        .as_nanos())
}

fn reconcile(job: &Job, os: u64, local: Result<Installed>) -> Result<Value> {
    let installed = local?;
    match (&installed, &job.target) {
        (Some((_, _, true)), _) => Err("pending_restart"),
        (Some((counter, version, false)), Some((wanted, name)))
            if counter == wanted && version == name =>
        {
            snapshot(&job.choice.app, os, &installed)
        }
        _ => Err("install_interrupted"),
    }
}

struct Queue {
    journal: Mutex<Journal>,
    cancels: Mutex<HashMap<String, Arc<AtomicBool>>>,
    ready: mpsc::Sender<(String, bool)>,
}

static QUEUE: LazyLock<Result<Queue>> = LazyLock::new(Queue::open);
fn queue() -> Result<&'static Queue> {
    QUEUE.as_ref().map_err(|error| *error)
}

impl Queue {
    fn open() -> Result<Self> {
        let journal = Journal::load(firmware()?)?;
        // At most one outstanding entry per allowlisted app. Queue messages
        // contain only keys; no HTTP request, authenticated session or payload.
        let (ready, receiver) = mpsc::channel::<(String, bool)>();
        let shared = Arc::new(Mutex::new(receiver));
        for _ in 0..TRANSFERS {
            let inbox = Arc::clone(&shared);
            thread::Builder::new()
                .name("app-update".into())
                .spawn(move || {
                    loop {
                        let next = inbox.lock().unwrap_or_else(|e| e.into_inner()).recv();
                        let Ok((key, recovering)) = next else { break };
                        let Ok(queue) = queue() else { break };
                        if queue.process(&key, recovering).is_err() {
                            eprintln!("Could not record application update outcome");
                        }
                    }
                })
                .map_err(|_| UNAVAILABLE)?;
        }
        for job in journal.jobs.iter().filter(|j| j.active()) {
            ready
                .send((job.job_id.clone(), true))
                .map_err(|_| UNAVAILABLE)?;
        }
        Ok(Self {
            journal: Mutex::new(journal),
            cancels: Mutex::new(HashMap::new()),
            ready,
        })
    }

    fn token(&self, key: &str) -> Result<Arc<AtomicBool>> {
        Ok(Arc::clone(
            self.cancels
                .lock()
                .map_err(|_| UNAVAILABLE)?
                .entry(key.to_owned())
                .or_insert_with(|| Arc::new(AtomicBool::new(false))),
        ))
    }

    fn forget(&self, key: &str) {
        if let Ok(mut tokens) = self.cancels.lock() {
            tokens.remove(key);
        }
    }

    fn accept(&self, request: Batch) -> Result<Value> {
        let mut book = self.journal.lock().map_err(|_| UNAVAILABLE)?;
        if book.os != firmware()? {
            return Err("release_changed");
        }
        let (next, accepted) = book.plan(request)?;
        if !accepted.is_empty() {
            next.save()?;
            *book = next;
            for key in accepted {
                self.ready.send((key, false)).map_err(|_| UNAVAILABLE)?;
            }
        }
        Ok(book.public())
    }

    fn process(&self, key: &str, recovering: bool) -> Result<()> {
        let cancel = self.token(key)?;
        let (os, choice) = {
            let mut book = self.journal.lock().map_err(|_| UNAVAILABLE)?;
            let job = book
                .jobs
                .iter_mut()
                .find(|j| j.job_id == key)
                .ok_or(UNAVAILABLE)?;
            if !job.active() {
                drop(book);
                self.forget(key);
                return Ok(());
            }
            if job.phase == Phase::Cancelling {
                job.cancel();
                book.save()?;
                drop(book);
                self.forget(key);
                return Ok(());
            }
            if job.phase != Phase::Queued {
                return Err(UNAVAILABLE);
            }
            job.phase = Phase::Checking;
            let choice = job.choice.clone();
            (book.os, choice)
        };
        let outcome = std::panic::catch_unwind(|| {
            // On a cold boot the gateway can start before WAN / DNS. Retry
            // only descriptor transport errors, never a package or a write.
            let mut outcome = self.run(key, os, &choice, &cancel);
            if recovering {
                for seconds in [2, 5, 10, 20] {
                    if !matches!(
                        outcome,
                        Err("source_dns" | "source_connect" | "source_timeout")
                    ) || cancel.load(Ordering::Acquire)
                    {
                        break;
                    }
                    let until = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
                    while std::time::Instant::now() < until {
                        if cancel.load(Ordering::Acquire) {
                            break;
                        }
                        thread::sleep(std::time::Duration::from_millis(25));
                    }
                    if cancel.load(Ordering::Acquire) {
                        outcome = Err(CANCELLED);
                        break;
                    }
                    outcome = self.run(key, os, &choice, &cancel);
                }
            }
            outcome
        })
        .unwrap_or(Err(UNAVAILABLE));
        let mut book = self.journal.lock().map_err(|_| UNAVAILABLE)?;
        let job = book
            .jobs
            .iter_mut()
            .find(|j| j.job_id == key)
            .ok_or(UNAVAILABLE)?;
        if outcome == Err(CANCELLED) || job.phase == Phase::Cancelling {
            job.cancel();
        } else {
            job.finish(outcome);
        }
        let saved = book.save();
        drop(book);
        self.forget(key);
        saved
    }

    fn run(&self, key: &str, os: u64, choice: &Choice, cancel: &AtomicBool) -> Result<Value> {
        if firmware()? != os {
            return Err("release_changed");
        }
        let action = choice.id.as_deref().map_or(Action::Check, Action::Install);
        // Reconfirm the accepted, single-use selection at the write boundary.
        // The user may have closed the browser or signed out hours ago.
        let authorized = || {
            self.journal.lock().is_ok_and(|book| {
                book.os == os
                    && book.jobs.iter().any(|job| {
                        job.job_id == key
                            && job.choice == *choice
                            && job.phase == Phase::Waiting
                            && choice.id.is_some()
                    })
            })
        };
        perform(&choice.app, action, cancel, authorized, |event| {
            let mut book = self.journal.lock().map_err(|_| UNAVAILABLE)?;
            let job = book
                .jobs
                .iter_mut()
                .find(|j| j.job_id == key)
                .ok_or(UNAVAILABLE)?;
            if job.phase == Phase::Cancelling || cancel.load(Ordering::Acquire) {
                return Err(CANCELLED);
            }
            match event {
                Progress::Downloading(transfer) => {
                    job.transfer = Some(transfer);
                    job.phase = Phase::Downloading;
                }
                Progress::Verifying => job.phase = Phase::Verifying,
                Progress::Waiting => job.phase = Phase::Waiting,
                Progress::Installing(release) => {
                    if job.choice.id.as_deref() != Some(super::selection(release)?.as_str())
                        || firmware()? != os
                    {
                        return Err("release_changed");
                    }
                    job.target = Some((release.counter, release.version.clone()));
                    job.phase = Phase::Installing;
                    book.save()?;
                }
            }
            Ok(())
        })
    }

    fn cancel(&self, targets: &[CancelTarget]) -> Result<Value> {
        let mut book = self.journal.lock().map_err(|_| UNAVAILABLE)?;
        if book.os != firmware()? {
            return Err("release_changed");
        }
        let (next, changed) = book.cancel_plan(targets)?;
        if changed.is_empty() {
            return Ok(book.public());
        }
        let tokens = changed
            .iter()
            .map(|key| self.token(key))
            .collect::<Result<Vec<_>>>()?;
        next.save()?;
        *book = next;
        let public = book.public();
        drop(book);
        for token in tokens {
            token.store(true, Ordering::Release);
        }
        Ok(public)
    }
}

// Called by the authenticated OpenWrt server before it accepts clients.
pub(crate) fn resume() {
    if queue().is_err() {
        eprintln!("Application update queue unavailable");
    }
}

pub(crate) fn submit(body: &[u8]) -> Result<Value> {
    let request = parse(body)?;
    queue()?.accept(request)
}

pub(crate) fn cancel(body: &[u8]) -> Result<Value> {
    let targets = parse_cancel(body)?;
    queue()?.cancel(&targets)
}

pub(crate) fn jobs() -> Result<Value> {
    Ok(queue()?.journal.lock().map_err(|_| UNAVAILABLE)?.public())
}

#[cfg(test)]
#[path = "app_update_queue_tests.rs"]
mod tests;
