//! Explicitly enabled submission of the reviewed native rpcd upgrade.
use crate::auth::{AuthHttpResponse, PackageDispatch};
use serde::Serialize;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Accepted {
    pub schema_version: u8,
    pub task_id: String,
    pub state: &'static str,
    pub status_url: String,
}

pub trait SubmissionGateway: Send + Sync {
    fn submit(&self, grant: PackageDispatch<'_>) -> Result<Accepted, AuthHttpResponse>;
}

pub(crate) fn refuse(status: u16, error: &'static str) -> AuthHttpResponse {
    AuthHttpResponse {
        status,
        body: serde_json::json!({"error":error}),
        headers: vec![],
    }
}

pub(crate) fn supported(grant: &PackageDispatch<'_>) -> bool {
    grant.intent().action == crate::package_preflight::Action::Upgrade
        && grant.intent().package == "rpcd"
}

#[cfg(target_os = "linux")]
pub mod native {
    use super::*;
    use crate::{
        package_candidate_service::Service,
        package_dispatch_transport::{ActiveWorker, DeliveryError, Launch},
        package_plan_review::ReviewRequest,
        package_recovery::RecoveryProvider,
        package_task_queue::{Queue, SubmitError},
    };
    use sha2::{Digest, Sha256};
    use std::{
        fs::File,
        io::{self, Read},
        path::{Path, PathBuf},
        sync::{Arc, Mutex, TryLockError, mpsc},
        time::Duration,
    };

    pub struct NativeSubmission {
        configuration: PathBuf,
        selection: String,
        worker: WorkerFactory,
        queue: Arc<Queue>,
        recovery: Arc<dyn RecoveryProvider>,
        admission: Mutex<()>,
    }

    impl NativeSubmission {
        pub fn open(
            configuration: PathBuf,
            cache: PathBuf,
            staging: PathBuf,
            queue: Arc<Queue>,
            recovery: Arc<dyn RecoveryProvider>,
        ) -> io::Result<Self> {
            crate::package_managed_rpcd::verify_running()?;
            let service = Service::open(&configuration)?;
            service.require_journal(Path::new("/etc/elysium/package-transactions"))?;
            let selection = service.dispatch_fingerprint()?;
            drop(service);
            crate::package_dispatch_execution::Selection::capture(&cache, &staging)?;
            let program = File::open("/proc/self/exe")?;
            let mut bytes = Vec::new();
            (&program)
                .take(32 * 1024 * 1024 + 1)
                .read_to_end(&mut bytes)?;
            if bytes.is_empty() || bytes.len() > 32 * 1024 * 1024 {
                return Err(io::Error::other("invalid native submission program"));
            }
            let sha256 = format!("{:x}", Sha256::digest(bytes));
            let worker =
                WorkerFactory::open(program, sha256, configuration.clone(), cache, staging)?;
            Ok(Self {
                configuration,
                selection,
                worker,
                queue,
                recovery,
                admission: Mutex::new(()),
            })
        }
    }

    // Linux parent-death protection follows the creating thread. Launch from
    // this persistent owner, so completing an HTTP request cannot kill its task.
    struct WorkerFactory {
        requests: mpsc::SyncSender<mpsc::SyncSender<io::Result<Launch>>>,
    }

    impl WorkerFactory {
        fn open(
            program: File,
            sha256: String,
            configuration: PathBuf,
            cache: PathBuf,
            staging: PathBuf,
        ) -> io::Result<Self> {
            let (requests, receive) = mpsc::sync_channel::<mpsc::SyncSender<io::Result<Launch>>>(1);
            std::thread::Builder::new()
                .name("package-task-owner".into())
                .spawn(move || {
                    while let Ok(reply) = receive.recv() {
                        let launch = Launch::prepare_active(ActiveWorker {
                            worker: &program,
                            worker_sha256: &sha256,
                            product: &program,
                            product_sha256: &sha256,
                            configuration: &configuration,
                            cache: &cache,
                            staging_parent: &staging,
                        });
                        let _ = reply.send(launch);
                    }
                })?;
            Ok(Self { requests })
        }

        fn prepare(&self) -> io::Result<Launch> {
            let (reply, receive) = mpsc::sync_channel(1);
            self.requests.try_send(reply).map_err(io::Error::other)?;
            receive
                .recv_timeout(Duration::from_secs(15))
                .map_err(io::Error::other)?
        }
    }

    fn unavailable(error: impl std::fmt::Display) -> AuthHttpResponse {
        eprintln!("elysiumd native package submission refused: {error}");
        refuse(503, "package_submission_unavailable")
    }

    fn queue_error(error: SubmitError) -> AuthHttpResponse {
        match error {
            SubmitError::Busy => refuse(409, "package_task_busy"),
            SubmitError::AlreadyKnown => refuse(409, "package_task_already_known"),
            SubmitError::Dispatch(DeliveryError::Authorization(response)) => response,
            other => unavailable(format!("{other:?}")),
        }
    }

    impl SubmissionGateway for NativeSubmission {
        fn submit(&self, grant: PackageDispatch<'_>) -> Result<Accepted, AuthHttpResponse> {
            if !supported(&grant) {
                return Err(refuse(400, "unsupported_package_submission"));
            }
            let _admission = self.admission.try_lock().map_err(|error| match error {
                TryLockError::WouldBlock => refuse(409, "package_task_busy"),
                TryLockError::Poisoned(_) => refuse(503, "package_submission_unavailable"),
            })?;
            let id = grant.plan_id().to_owned();
            self.queue.check_submission(&id).map_err(queue_error)?;
            let history = self.recovery.operation_history().map_err(unavailable)?;
            if history
                .operations
                .iter()
                .any(|operation| operation.id == id)
            {
                return Err(refuse(409, "package_task_already_known"));
            }
            crate::package_managed_rpcd::verify_running().map_err(unavailable)?;
            drop(
                Service::open_for_dispatch(&self.configuration, &self.selection)
                    .map_err(unavailable)?,
            );
            let (status, review) = crate::package_plan_review::local_review(ReviewRequest {
                intent: crate::package_preflight::Intent {
                    action: grant.intent().action,
                    package: grant.intent().package.clone(),
                },
                expected_plan_id: Some(id.clone()),
            });
            if status != 200 {
                return Err(AuthHttpResponse {
                    status,
                    body: review,
                    headers: vec![],
                });
            }
            let launch = self.worker.prepare().map_err(unavailable)?;
            self.queue.submit(launch, grant).map_err(queue_error)?;
            Ok(Accepted {
                schema_version: 1,
                status_url: format!("/api/v1/ecosystem/tasks/{id}"),
                task_id: id,
                state: "running",
            })
        }
    }
}
