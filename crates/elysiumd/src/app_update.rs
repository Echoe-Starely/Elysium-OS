//! Native updates have a narrow trust boundary: an installed key, two repositories
//! and two payload types. No URL, command, or filesystem path comes from the client.
use super::{InstalledPolicy, STATE, access_policy, app_install, app_release, json_file};
use app_release::Release;
use serde_json::{Value, json};
use std::{
    path::Path,
    sync::{
        Arc, LazyLock, Mutex, RwLock, TryLockError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

type Result<T> = std::result::Result<T, &'static str>;

#[path = "app_update_queue.rs"]
mod queue;
pub(super) use app_release::CANCELLED;
pub(crate) use queue::{cancel, jobs, resume, submit};

// The worker updates its own counter, without waiting for another job's
// journal fsync. A new transfer (including after reboot) starts from zero.
#[derive(Clone)]
struct Transfer {
    received: Arc<AtomicU64>,
    total: u64,
}

enum Progress<'a> {
    Downloading(Transfer),
    Verifying,
    Waiting,
    Installing(&'a Release),
}

// Tickets preserve ready order even as more app types are added. The guard
// hands off its turn on every exit, including a denied write or rollback.
#[derive(Default)]
struct InstallLine {
    tickets: Mutex<(u64, u64)>,
    wake: std::sync::Condvar,
}

struct Turn<'a>(&'a InstallLine);

impl InstallLine {
    fn enter(&self) -> Result<Turn<'_>> {
        let mut tickets = self.tickets.lock().map_err(|_| "queue_unavailable")?;
        let next = tickets.0;
        tickets.0 = next.wrapping_add(1);
        let _active = self
            .wake
            .wait_while(tickets, |t| t.1 != next)
            .map_err(|_| "queue_unavailable")?;
        Ok(Turn(self))
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut tickets = self.0.tickets.lock().unwrap_or_else(|err| err.into_inner());
        tickets.1 = tickets.1.wrapping_add(1);
        self.0.wake.notify_all();
    }
}

#[derive(Default)]
struct AppLocks {
    check: Mutex<()>,
    install: Mutex<()>,
    transfer: RwLock<()>,
    activation: RwLock<Option<Value>>,
}

// Publish the last confirmed receipt before staging any files. Only changing
// this snapshot takes the write lock, never the stop/start or rollback itself.
struct Activating<'a>(&'a RwLock<Option<Value>>);

impl<'a> Activating<'a> {
    fn begin(slot: &'a RwLock<Option<Value>>, current: &Value) -> Result<Self> {
        *slot.write().map_err(|_| "app_state_unavailable")? = Some(current.clone());
        Ok(Self(slot))
    }
}

impl Drop for Activating<'_> {
    fn drop(&mut self) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

#[derive(Default)]
struct Updates {
    world: AppLocks,
    chat: AppLocks,
    installer: InstallLine,
}

static UPDATES: LazyLock<Updates> = LazyLock::new(Updates::default);

fn contention<T>(err: TryLockError<T>, busy: &'static str) -> &'static str {
    match err {
        TryLockError::WouldBlock => busy,
        TryLockError::Poisoned(_) => "app_state_unavailable",
    }
}

impl Updates {
    // Reserve before reading the installed revision. Checks of different apps
    // may overlap, but an install cannot race a check of the same app.
    fn run(
        &self,
        app: &str,
        action: Action<'_>,
        work: impl FnOnce(&RwLock<Option<Value>>) -> Result<Value>,
    ) -> Result<Value> {
        let locks = match app {
            "world" => &self.world,
            "chat" => &self.chat,
            _ => return Err("invalid_app"),
        };
        match action {
            Action::Read => {
                // Local reads may overlap each other and network transfers,
                // but must never see a provisional installation receipt.
                let current = locks
                    .activation
                    .read()
                    .map_err(|_| "app_state_unavailable")?;
                match &*current {
                    Some(previous) => Ok(previous.clone()),
                    None => work(&locks.activation),
                }
            }
            Action::Check => {
                let _shared = locks
                    .transfer
                    .try_read()
                    .map_err(|e| contention(e, "app_busy"))?;
                let _unique = locks
                    .check
                    .try_lock()
                    .map_err(|e| contention(e, "check_in_progress"))?;
                work(&locks.activation)
            }
            Action::Install(_) => {
                // Distinguish a duplicate installation from an overlapping
                // version check, including requests from older clients.
                let _install = locks
                    .install
                    .try_lock()
                    .map_err(|e| contention(e, "app_busy"))?;
                let _exclusive = locks
                    .transfer
                    .try_write()
                    .map_err(|e| contention(e, "check_in_progress"))?;
                work(&locks.activation)
            }
        }
    }
}

const SOURCES: &[(&str, &str)] = &[
    ("world", "Echoe-Starely/Elysium-World"),
    ("chat", "Echoe-Starely/Elysium-Chat"),
];

fn source(app: &str) -> Result<&'static str> {
    SOURCES
        .iter()
        .find(|(key, _)| *key == app)
        .map(|(_, repo)| *repo)
        .ok_or("invalid_app")
}

fn firmware() -> Result<u64> {
    let policy: InstalledPolicy =
        json_file(&Path::new(STATE).join("policy.json")).map_err(|_| "app_state_unavailable")?;
    if policy.schema_version != 1 || policy.release_counter == 0 {
        return Err("app_state_unavailable");
    }
    Ok(policy.release_counter)
}

#[derive(Clone, Copy)]
pub(crate) enum Action<'a> {
    Read,
    Check,
    Install(&'a str),
}

fn selection(release: &Release) -> Result<String> {
    let canonical = serde_json::to_vec(release).map_err(|_| "invalid_release")?;
    Ok(crate::system_update_bundle::hex_sha256(&canonical))
}

type Installed = Option<(u64, String, bool)>;

// The signed firmware supplies the code and these per-app version floors.
// Bump only the entry whose bundled application actually changes.
fn builtin(app: &str) -> Result<(u64, &'static str)> {
    match app {
        "world" => Ok((1, "1.0.0")),
        "chat" => Ok((1, "1.0.0")),
        _ => Err("invalid_app"),
    }
}

fn snapshot(app: &str, os: u64, installed: &Installed) -> Result<Value> {
    let version = installed
        .as_ref()
        .map(|x| x.1.as_str())
        .unwrap_or(builtin(app)?.1);
    app_release::version(version).map_err(|_| "app_state_unavailable")?;
    Ok(json!({
        "schemaVersion": 1, "app":app, "repository":source(app)?, "os":os,
        "builtin":installed.is_none(), "version": version,
        "pendingRestart":installed.as_ref().is_some_and(|x| x.2),
        "state":"installed", "offer":null
    }))
}

pub(super) fn selectable(
    installed: &Installed,
    release: &Release,
    expected: Option<&str>,
) -> Result<bool> {
    let (floor, baseline) = builtin(&release.app)?;
    let offered = app_release::version(&release.version)?;
    let mut newer = release.counter > floor && offered > app_release::version(baseline)?;
    if let Some((counter, version, pending)) = installed {
        if *pending {
            return Err("pending_restart");
        }
        let current = app_release::version(version).map_err(|_| "app_state_unavailable")?;
        newer &= release.counter > *counter && offered > current;
    }
    if let Some(id) = expected {
        if !newer || selection(release)? != id {
            return Err("release_changed");
        }
    }
    Ok(newer)
}

pub(crate) fn execute(
    app: &str,
    action: Action<'_>,
    authorize: impl FnOnce() -> bool,
) -> Result<Value> {
    let cancel = AtomicBool::new(false);
    perform(app, action, &cancel, authorize, |_| Ok(()))
}

// Both legacy requests and durable jobs use the same checks. Only a pinned,
// authenticated installation may proceed past the offer stage.
fn perform(
    app: &str,
    action: Action<'_>,
    cancel: &AtomicBool,
    authorize: impl FnOnce() -> bool,
    mut progress: impl FnMut(Progress<'_>) -> Result<()>,
) -> Result<Value> {
    UPDATES.run(app, action, |activation| {
        let repo = source(app)?;
        let os = firmware()?;
        let installed = app_install::installed(app, os)?;
        let mut status = snapshot(app, os, &installed)?;
        let expected = match action {
            Action::Read => return Ok(status),
            Action::Check => None,
            Action::Install(id) => Some(id),
        };
        if installed.as_ref().is_some_and(|i| i.2) {
            return Err("pending_restart");
        }
        if cancel.load(Ordering::Acquire) {
            return Err(CANCELLED);
        }
        let (release, asset_id) = match app_release::check(app, repo, os, cancel) {
            Err("no_release") if expected.is_none() => {
                status["state"] = json!("unpublished");
                return Ok(status);
            }
            offered => offered?,
        };
        if cancel.load(Ordering::Acquire) {
            return Err(CANCELLED);
        }
        if !selectable(&installed, &release, expected)? {
            status["state"] = json!("current");
        } else if expected.is_none() {
            status["state"] = json!("available");
            status["offer"] =
                json!({"version":release.version,"bytes":release.bytes,"id":selection(&release)?});
        } else {
            let received = Arc::new(AtomicU64::new(0));
            progress(Progress::Downloading(Transfer {
                received: Arc::clone(&received),
                total: release.bytes,
            }))?;
            let bytes = app_release::download(&release, asset_id, cancel, |count| {
                received.store(count, Ordering::Relaxed);
            })?;
            if cancel.load(Ordering::Acquire) {
                return Err(CANCELLED);
            }
            progress(Progress::Verifying)?;
            let (verified,kit) = if release.api==2 {
                (None,Some(app_release::checked_payload(&release, bytes)?))
            } else {
                (Some(app_install::verify(&release, bytes)?),None)
            };
            if cancel.load(Ordering::Acquire) {
                return Err(CANCELLED);
            }
            progress(Progress::Waiting)?;
            // Keep the network and all payload validation outside the installation
            // line. Only publication, service checks and rollback need this turn.
            let _turn = UPDATES.installer.enter()?;
            if cancel.load(Ordering::Acquire) {
                return Err(CANCELLED);
            }
            if !authorize() {
                return Err(if cancel.load(Ordering::Acquire) {
                    CANCELLED
                } else {
                    "session_expired"
                });
            }
            let guard = access_policy::app_install_guard().map_err(|_| "system_mutation_busy")?;
            if firmware()? != os || app_install::installed(app, os)? != installed {
                return Err("release_changed");
            }
            guard.validate().map_err(|_| "system_mutation_busy")?;
            let _activating = Activating::begin(activation, &status)?;
            progress(Progress::Installing(&release))?;
            if let Some(bytes)=kit {
                super::app_platform::install_online(&release,bytes,os)?;
            }else{
                app_install::install(verified.ok_or("invalid_payload")?, os)?;
            }
            status = snapshot(app, os, &app_install::installed(app, os)?)?;
        }
        Ok(status)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_overlap_across_apps_and_do_not_block_status_reads() {
        let updates = Updates::default();
        let install = Action::Install("selection");
        let run = |app, action| updates.run(app, action, |_| Ok(Value::Null)).map(drop);
        let result = updates.run("world", Action::Check, |_| {
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    assert_eq!(run("chat", Action::Check), Ok(()));
                    assert_eq!(run("world", Action::Read), Ok(()));
                    assert_eq!(run("world", Action::Check), Err("check_in_progress"));
                    assert_eq!(run("world", install), Err("check_in_progress"));
                    assert_eq!(run("chat", install), Ok(()));
                });
            });
            Err("source_unavailable")
        });
        assert_eq!(result, Err("source_unavailable"));
        assert_eq!(run("world", Action::Check), Ok(()));
        assert_eq!(run("world", install), Ok(()));
    }

    #[test]
    fn independent_transfers_overlap_and_reads_see_only_confirmed_versions() {
        let updates = Updates::default();
        let install = Action::Install("selection");
        let run = |app, action| updates.run(app, action, |_| Ok(Value::Null)).map(drop);
        updates
            .run("chat", install, |activation| {
                assert_eq!(run("world", install), Ok(()));
                assert_eq!(run("chat", install), Err("app_busy"));
                assert_eq!(run("chat", Action::Check), Err("app_busy"));
                updates.run("chat", Action::Read, |_| {
                    assert_eq!(run("chat", Action::Read), Ok(()));
                    assert_eq!(run("world", Action::Read), Ok(()));
                    assert!(activation.try_write().is_err());
                    Ok(Value::Null)
                })?;
                let prior = snapshot("chat", 1279, &None)?;
                let _activating = Activating::begin(activation, &prior)?;
                std::thread::scope(|scope| {
                    scope.spawn(|| {
                        assert_eq!(
                            updates.run("chat", Action::Read, |_| panic!("provisional receipt")),
                            Ok(prior.clone())
                        );
                    });
                });
                assert_eq!(run("world", Action::Read), Ok(()));
                assert_eq!(run("world", Action::Check), Ok(()));
                Ok(Value::Null)
            })
            .unwrap();
        let current = snapshot("chat", 1279, &Some((2, "1.0.1".into(), false))).unwrap();
        assert_eq!(
            updates.run("chat", Action::Read, |_| Ok(current.clone())),
            Ok(current.clone())
        );
        assert_eq!(
            updates.run("chat", install, |slot| {
                let _activating = Activating::begin(slot, &current)?;
                Err("rollback_failed")
            }),
            Err("rollback_failed")
        );
        assert_eq!(
            updates.run("chat", Action::Read, |_| Err("app_state_unavailable")),
            Err("app_state_unavailable")
        );
        assert_eq!(run("world", install), Ok(()));
    }

    fn offer() -> Release {
        Release {
            app: "world".into(),
            repository: "echoe-starely/elysium-world".into(),
            min_os: 1276,
            api: 1,
            counter: 3,
            version: "1.1.0".into(),
            bytes: 1024,
            sha256: "a".repeat(64),
        }
    }
    #[test]
    fn bundled_versions_and_repackaged_or_older_releases_are_current() {
        for app in ["world", "chat"] {
            let mut release = offer();
            release.app = app.into();
            let state = snapshot(app, 1300, &None).unwrap();
            assert_eq!(state["version"], "1.0.0");
            assert_eq!(state["builtin"], true);
            assert_eq!(state["pendingRestart"], false);
            for (counter, version) in [(1, "1.0.0"), (9, "1.0.0"), (9, "0.9.9"), (1, "1.1.0")] {
                release.counter = counter;
                release.version = version.into();
                assert!(!selectable(&None, &release, None).unwrap());
                assert_eq!(
                    selectable(&None, &release, Some(&selection(&release).unwrap())),
                    Err("release_changed")
                );
            }
            let installed = Some((3, "1.9.9".into(), false));
            assert_eq!(snapshot(app, 1300, &installed).unwrap()["builtin"], false);
            for (counter, version, offered) in [
                (4, "1.9.9", false),
                (4, "1.9.8", false),
                (3, "2.0.0", false),
                (4, "1.10.0", true),
                (4, "2.0.0", true),
            ] {
                release.counter = counter;
                release.version = version.into();
                assert_eq!(selectable(&installed, &release, None), Ok(offered));
            }
        }
    }

    #[test]
    fn only_installed_apps_and_newer_selected_releases() {
        let release = offer();
        let id = selection(&release).unwrap();
        assert!(source("../world").is_err());
        assert!(selectable(&None, &release, Some(&id)).unwrap());
        let current = Some((3, "1.1.0".to_string(), false));
        assert!(!selectable(&current, &release, None).unwrap());
        assert_eq!(
            selectable(&current, &release, Some(&id)),
            Err("release_changed")
        );
        assert_eq!(
            selectable(&Some((2, "1.0.0".into(), true)), &release, Some(&id)),
            Err("pending_restart")
        );
        for other in [
            Release {
                app: "chat".into(),
                ..offer()
            },
            Release {
                min_os: 1277,
                ..offer()
            },
            Release {
                version: "1.2.0".into(),
                ..offer()
            },
            Release {
                sha256: "b".repeat(64),
                ..offer()
            },
            Release {
                counter: 4,
                ..offer()
            },
            Release {
                repository: "other/repo".into(),
                ..offer()
            },
        ] {
            assert_eq!(selectable(&None, &other, Some(&id)), Err("release_changed"))
        }
    }
}
