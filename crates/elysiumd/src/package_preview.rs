//! A single in-memory package for the local Docker preview.
use crate::auth::{SecureRandom, SystemSecureRandom};
use crate::package_inventory::PackageInventory;
use crate::package_preflight::{Action, Intent};
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    sync::Mutex,
    time::{Duration, Instant},
};

const PACKAGE: &str = "luci-app-example";
const FIRST: &str = "1.0-r0";
const LATEST: &str = "2.0-r0";
const QUEUED_FOR: Duration = Duration::from_millis(450);
const FINISH_AFTER: Duration = Duration::from_millis(1_800);
const HISTORY_LIMIT: usize = 8;

pub(crate) struct PackagePreview {
    instance: u64,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    revision: u32,
    installed_version: Option<&'static str>,
    pending: Option<Pending>,
    tasks: VecDeque<Task>,
}

struct Pending {
    started: Instant,
    simulate_failure: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Plan {
    schema_version: u8,
    source: &'static str,
    intent: Intent,
    plan_id: String,
    from_version: Option<&'static str>,
    to_version: Option<&'static str>,
    blocker: Option<&'static str>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Submission {
    intent: Intent,
    plan_id: String,
    simulate_failure: bool,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Task {
    id: String,
    action: Action,
    state: TaskState,
    from_version: Option<&'static str>,
    to_version: Option<&'static str>,
    error: Option<&'static str>,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
enum TaskState {
    Queued,
    Running,
    Succeeded,
    Failed,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Snapshot {
    schema_version: u8,
    source: &'static str,
    package: &'static str,
    installed_version: Option<&'static str>,
    tasks: Vec<Task>,
}

pub(crate) struct PreviewError(pub u16, pub &'static str);

impl PackagePreview {
    pub(crate) fn new() -> std::io::Result<Self> {
        let mut bytes = [0; 8];
        SystemSecureRandom.fill(&mut bytes)?;
        Ok(Self {
            instance: u64::from_le_bytes(bytes),
            state: Mutex::new(State::default()),
        })
    }

    fn observe(&self) -> Result<std::sync::MutexGuard<'_, State>, PreviewError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| PreviewError(503, "preview_unavailable"))?;
        state.advance(Instant::now());
        Ok(state)
    }

    pub(crate) fn snapshot(&self) -> Result<Snapshot, PreviewError> {
        let state = self.observe()?;
        Ok(Snapshot {
            schema_version: 1,
            source: "mock",
            package: PACKAGE,
            installed_version: state.installed_version,
            tasks: state.tasks.iter().cloned().collect(),
        })
    }

    pub(crate) fn preflight(&self, intent: Intent) -> Result<Plan, PreviewError> {
        self.observe()?.plan(intent, self.instance)
    }

    pub(crate) fn submit(&self, submission: Submission) -> Result<Task, PreviewError> {
        let mut state = self.observe()?;
        let plan = state.plan(submission.intent, self.instance)?;
        if plan.plan_id != submission.plan_id {
            return Err(PreviewError(409, "preview_plan_changed"));
        }
        if let Some(blocker) = plan.blocker {
            return Err(PreviewError(409, blocker));
        }
        state.revision = state
            .revision
            .checked_add(2)
            .ok_or(PreviewError(503, "preview_unavailable"))?;
        let task = Task {
            id: format!("preview-{:016x}-{}", self.instance, state.revision),
            action: plan.intent.action,
            state: TaskState::Queued,
            from_version: plan.from_version,
            to_version: plan.to_version,
            error: None,
        };
        state.pending = Some(Pending {
            started: Instant::now(),
            simulate_failure: submission.simulate_failure,
        });
        state.tasks.push_front(task.clone());
        state.tasks.truncate(HISTORY_LIMIT);
        Ok(task)
    }

    pub(crate) fn apply_to_inventory(
        &self,
        inventory: &mut PackageInventory,
    ) -> Result<(), PreviewError> {
        let version = self.observe()?.installed_version;
        inventory.packages.retain_mut(|entry| {
            if entry.name != PACKAGE {
                return true;
            }
            if let Some(version) = version {
                entry.version = version.to_owned();
            }
            version.is_some()
        });
        Ok(())
    }
}

impl State {
    fn plan(&self, intent: Intent, instance: u64) -> Result<Plan, PreviewError> {
        if intent.package != PACKAGE {
            return Err(PreviewError(400, "preview_package_unknown"));
        }
        let (to_version, blocker) = match (intent.action, self.installed_version) {
            (Action::Install, None) => (Some(FIRST), None),
            (Action::Install, Some(_)) => (None, Some("already_installed")),
            (Action::Upgrade, Some(FIRST)) => (Some(LATEST), None),
            (Action::Upgrade, Some(_)) => (None, Some("already_latest")),
            (Action::Remove, Some(_)) => (None, None),
            (_, None) => (None, Some("not_installed")),
        };
        let blocker = if self.pending.is_some() {
            Some("task_in_progress")
        } else {
            blocker
        };
        let revision = self.revision - u32::from(self.pending.is_some());
        let action = match intent.action {
            Action::Install => "install",
            Action::Upgrade => "upgrade",
            Action::Remove => "remove",
        };
        Ok(Plan {
            schema_version: 1,
            source: "mock",
            intent,
            plan_id: format!("preview-{instance:016x}-{revision}-{action}"),
            from_version: self.installed_version,
            to_version,
            blocker,
        })
    }

    fn advance(&mut self, now: Instant) {
        let Some(pending) = &self.pending else {
            return;
        };
        let elapsed = now.duration_since(pending.started);
        let task = self
            .tasks
            .front_mut()
            .expect("a pending task has a history entry");
        if elapsed >= FINISH_AFTER {
            task.state = if pending.simulate_failure {
                task.error = Some("simulated_failure");
                TaskState::Failed
            } else {
                self.installed_version = task.to_version;
                TaskState::Succeeded
            };
            self.pending = None;
        } else if elapsed >= QUEUED_FOR {
            task.state = TaskState::Running;
        }
    }
}
