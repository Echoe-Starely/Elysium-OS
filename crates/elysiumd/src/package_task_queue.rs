//! Bounded observation of authorized workers. The transaction journal remains
//! the source of completed and recovered history across service restarts.
use crate::{
    auth::PackageDispatch,
    package_dispatch_task::Terminal,
    package_dispatch_transport::{DeliveryError, Launch, Pending},
    package_transaction::State,
};
use serde::Serialize;
use std::{
    collections::VecDeque,
    io,
    sync::{Arc, Mutex, mpsc},
    thread,
};

const HISTORY_LIMIT: usize = 16;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum TaskStatus {
    Running,
    Succeeded,
    RolledBack,
    Unconfirmed,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package_recovery::{DisabledRecovery, RecoveryProvider, TaskStatusProvider};
    fn snapshot(letter: char, state: TaskStatus) -> TaskSnapshot {
        TaskSnapshot {
            task_id: format!("tx-{}", letter.to_string().repeat(64)),
            state,
            transaction: None,
        }
    }

    #[test]
    fn task_list_keeps_running_work_visible_when_durable_history_is_unavailable() {
        let queue = Arc::new(Queue::default());
        queue.tasks.lock().unwrap().extend([
            snapshot('a', TaskStatus::Running),
            snapshot('b', TaskStatus::Succeeded),
            snapshot('c', TaskStatus::RolledBack),
            snapshot('d', TaskStatus::Unconfirmed),
        ]);
        let provider = TaskStatusProvider::new(queue.clone(), Arc::new(DisabledRecovery));
        let encoded = serde_json::to_value(provider.task_list().unwrap()).unwrap();
        assert_eq!(encoded["queue"]["tasks"].as_array().unwrap().len(), 4);
        assert_eq!(encoded["queue"]["tasks"][0]["state"], "running");
        assert!(encoded["journal"]["tasks"].is_null());
        assert!(
            encoded["queue"]["tasks"]
                .as_array()
                .unwrap()
                .iter()
                .all(|task| task["source"] == "queue" && task["canExecute"] == false)
        );
        let mut copy = queue.recent().unwrap();
        copy[0].state = TaskStatus::Succeeded;
        assert_eq!(
            queue.status(&copy[0].task_id).unwrap().unwrap().state,
            TaskStatus::Running
        );
    }

    #[test]
    fn task_list_rejects_corrupt_overfull_and_poisoned_queue_observations() {
        let queue = Arc::new(Queue::default());
        let provider = TaskStatusProvider::new(queue.clone(), Arc::new(DisabledRecovery));
        assert_eq!(
            serde_json::to_value(provider.task_list().unwrap()).unwrap()["queue"]["tasks"],
            serde_json::json!([])
        );
        queue.tasks.lock().unwrap().extend([
            snapshot('a', TaskStatus::Succeeded),
            snapshot('a', TaskStatus::Succeeded),
        ]);
        assert!(provider.task_list().is_err());
        queue.tasks.lock().unwrap().clear();
        queue
            .tasks
            .lock()
            .unwrap()
            .push_back(snapshot('z', TaskStatus::Succeeded));
        assert!(provider.task_list().is_err());
        let mut entries = queue.tasks.lock().unwrap();
        entries.clear();
        for n in 0..17 {
            entries.push_back(TaskSnapshot {
                task_id: format!("tx-{n:064x}"),
                state: TaskStatus::Succeeded,
                transaction: None,
            });
        }
        drop(entries);
        assert!(provider.task_list().is_err());
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = queue.tasks.lock().unwrap();
            panic!("poison test queue");
        }));
        assert!(provider.task_list().is_err());
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskSnapshot {
    pub task_id: String,
    pub state: TaskStatus,
    pub transaction: Option<Terminal>,
}

#[derive(Debug)]
pub enum SubmitError {
    Busy,
    AlreadyKnown,
    Dispatch(DeliveryError),
}

/// One operation at a time. Additional submissions are refused before sending
/// an intent, so no session grant waits in memory for a future operation.
#[derive(Default)]
pub struct Queue {
    tasks: Arc<Mutex<VecDeque<TaskSnapshot>>>,
}

fn transport(error: io::Error) -> SubmitError {
    SubmitError::Dispatch(DeliveryError::Transport(error))
}

fn unavailable() -> io::Error {
    io::Error::other("task queue unavailable")
}

impl Queue {
    /// A bounded process-local window; never acquires a transaction lock.
    pub fn recent(&self) -> io::Result<Vec<TaskSnapshot>> {
        Ok(self
            .tasks
            .lock()
            .map_err(|_| unavailable())?
            .iter()
            .cloned()
            .collect())
    }
    pub(crate) fn check_submission(&self, id: &str) -> Result<(), SubmitError> {
        let tasks = self.tasks.lock().map_err(|_| transport(unavailable()))?;
        if tasks.iter().any(|task| task.task_id == id) {
            return Err(SubmitError::AlreadyKnown);
        }
        if tasks.iter().any(|task| task.state == TaskStatus::Running) {
            return Err(SubmitError::Busy);
        }
        Ok(())
    }

    pub fn submit(
        &self,
        launch: Launch,
        grant: PackageDispatch<'_>,
    ) -> Result<TaskSnapshot, SubmitError> {
        if !launch.is_active() {
            return Err(transport(io::Error::other("active task worker required")));
        }
        let task_id = grant.plan_id().to_owned();
        let mut tasks = self.tasks.lock().map_err(|_| transport(unavailable()))?;
        if tasks.iter().any(|task| task.task_id == task_id) {
            return Err(SubmitError::AlreadyKnown);
        }
        if tasks
            .front()
            .is_some_and(|task| task.state == TaskStatus::Running)
        {
            return Err(SubmitError::Busy);
        }

        // Start the waiter before consuming the grant so failure to allocate a
        // thread cannot leave a request sent without a status owner.
        let (sender, receiver) = mpsc::channel::<Pending>();
        let shared = Arc::clone(&self.tasks);
        let id = task_id.clone();
        thread::Builder::new()
            .name("package-task-wait".into())
            .spawn(move || {
                let Ok(pending) = receiver.recv() else {
                    return;
                };
                let terminal = match pending.complete() {
                    Ok(receipt) => receipt.terminal().cloned(),
                    Err(error) => {
                        eprintln!("elysiumd package task {id} unconfirmed: {error:?}");
                        None
                    }
                };
                let state = match terminal.as_ref().map(|t| t.state) {
                    Some(State::Succeeded) => TaskStatus::Succeeded,
                    Some(State::RolledBack) => TaskStatus::RolledBack,
                    _ => TaskStatus::Unconfirmed,
                };
                if let Ok(mut tasks) = shared.lock()
                    && let Some(task) = tasks.front_mut().filter(|task| task.task_id == id)
                {
                    task.state = state;
                    task.transaction = terminal;
                }
            })
            .map_err(transport)?;

        let pending = launch.initiate(grant).map_err(SubmitError::Dispatch)?;
        let mut snapshot = TaskSnapshot {
            task_id,
            state: TaskStatus::Running,
            transaction: None,
        };
        if sender.send(pending).is_err() {
            snapshot.state = TaskStatus::Unconfirmed;
        }
        tasks.push_front(snapshot.clone());
        tasks.truncate(HISTORY_LIMIT);
        Ok(snapshot)
    }

    /// Memory-only snapshot. This read neither waits for the worker nor opens
    /// its locked journal. Unconfirmed results require durable reconciliation.
    pub fn status(&self, task_id: &str) -> io::Result<Option<TaskSnapshot>> {
        Ok(self
            .tasks
            .lock()
            .map_err(|_| unavailable())?
            .iter()
            .find(|task| task.task_id == task_id)
            .cloned())
    }
}
