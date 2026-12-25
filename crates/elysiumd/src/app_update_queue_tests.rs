use super::super::InstallLine;
use super::*;

const BOTH: &[u8] = br#"{"action":"check","apps":[{"app":"world"},{"app":"chat"}]}"#;

fn selection(app: &str) -> Choice {
    Choice {
        app: app.to_string(),
        id: Some("a".repeat(64)),
    }
}

fn install(apps: &[&str]) -> Batch {
    Batch {
        action: Operation::Install,
        apps: apps.iter().map(|a| selection(a)).collect(),
    }
}

#[test]
fn accept_only_explicit_known_selections() {
    assert_eq!(parse(BOTH).unwrap().apps.len(), 2);
    let mut request = json!({"action":"install","apps":[selection("chat"),selection("world")]});
    assert_eq!(parse(request.to_string().as_bytes()).unwrap().apps.len(), 2);
    request["apps"][1]["id"] = json!("A".repeat(64));
    assert!(parse(request.to_string().as_bytes()).is_err());
    for body in [
        r#"{"action":"install","apps":[{"app":"chat"}]}"#,
        r#"{"action":"check","apps":[{"app":"chat","id":"1"}]}"#,
        r#"{"action":"check","apps":[{"app":"chat"},{"app":"chat"}]}"#,
        r#"{"action":"check","apps":[{"app":"world","url":"http://example.org"}]}"#,
        r#"{"action":"check","apps":[{"app":"world"}],"install":true}"#,
        r#"{"action":"install","apps":[]}"#,
        r#"{"action":"check","apps":[{"app":"other"}]}"#,
        r#"{"action":"update","apps":[{"app":"world"}]}"#,
    ] {
        assert!(matches!(parse(body.as_bytes()), Err(INVALID)));
    }
    assert!(parse(&vec![0; 2049]).is_err());
}

#[test]
fn acceptance_is_atomic_idempotent_and_scoped_by_app() {
    let (first, started) = Journal::empty(1277).plan(install(&["chat"])).unwrap();
    assert_eq!(started.len(), 1);
    assert!(matches!(first.plan(parse(BOTH).unwrap()), Err("app_busy")));
    assert_eq!(first.jobs.len(), 1);
    let (mut both, started) = first.plan(install(&["world", "chat"])).unwrap();
    assert_eq!(started.len(), 1);
    assert_eq!(both.jobs.len(), 2);
    assert_eq!(both.jobs[0].job_id, first.jobs[0].job_id);
    assert!(both.plan(install(&["world", "chat"])).unwrap().1.is_empty());
    let mut changed = install(&["world"]);
    changed.apps[0].id = Some("b".repeat(64));
    assert!(matches!(both.plan(changed), Err("app_busy")));
    both.jobs[0].finish(Err("invalid_payload"));
    assert!(both.jobs[1].active());
    assert_eq!(both.public()["jobs"][0]["error"], "invalid_payload");
    assert!(both.public()["jobs"][0].get("choice").is_none());
    let (replaced, resubmitted) = both.plan(install(&["chat"])).unwrap();
    assert_eq!(resubmitted.len(), 1);
    assert_eq!(replaced.jobs.len(), 2);
}

#[test]
fn streaming_progress_survives_other_submissions_but_never_reaches_the_journal() {
    let (mut data, _) = Journal::empty(1279).plan(install(&["chat"])).unwrap();
    let received = Arc::new(std::sync::atomic::AtomicU64::new(0));
    data.jobs[0].phase = Phase::Downloading;
    data.jobs[0].transfer = Some(Transfer {
        received: Arc::clone(&received),
        total: 593920,
    });
    let first = &data.public()["jobs"][0];
    assert_eq!(first["downloadedBytes"], 0);
    assert_eq!(first["totalBytes"], 593920);
    let (mut both, _) = data.plan(install(&["world"])).unwrap();
    let before = serde_json::to_vec(&both).unwrap();
    received.store(163840, Ordering::Relaxed);
    let jobs = &both.public()["jobs"];
    assert_eq!(jobs[0]["downloadedBytes"], 163840);
    assert!(jobs[1].get("downloadedBytes").is_none());
    assert_eq!(serde_json::to_vec(&both).unwrap(), before);
    let reloaded: Journal = serde_json::from_slice(&before).unwrap();
    assert!(reloaded.jobs[0].transfer.is_none());
    both.jobs[0].finish(Err("download_failed"));
    assert!(both.jobs[0].public().get("downloadedBytes").is_none());
    let (new, _) = both.plan(install(&["chat"])).unwrap();
    assert!(new.jobs[1].transfer.is_none());
}

#[test]
fn interrupted_activation_never_replays_installation() {
    let (mut data, _) = Journal::empty(1277).plan(install(&["world"])).unwrap();
    let job = &mut data.jobs[0];
    job.phase = Phase::Installing;
    job.target = Some((2, "1.0.1".into()));
    let persisted = serde_json::to_vec(&data).unwrap();
    let restored: Journal = serde_json::from_slice(&persisted).unwrap();
    let job = &restored.jobs[0];
    assert_eq!(reconcile(job, 1277, Ok(None)), Err("install_interrupted"));
    let local = |counter, pending| Ok(Some((counter, "1.0.1".into(), pending)));
    assert_eq!(reconcile(job, 1277, local(2, true)), Err("pending_restart"));
    assert_eq!(
        reconcile(job, 1277, local(3, false)),
        Err("install_interrupted")
    );
    let result = reconcile(job, 1277, local(2, false)).unwrap();
    assert_eq!(result["state"], "installed");
    assert_eq!(result["version"], "1.0.1");
}

#[test]
fn successful_or_failed_turn_releases_next_verified_job_in_order() {
    let line = InstallLine::default();
    let first = line.enter().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::scope(|scope| {
        for n in 1..4 {
            let line = &line;
            let tx = tx.clone();
            scope.spawn(move || {
                let _turn = line.enter().unwrap();
                tx.send(n).unwrap();
            });
            let start = std::time::Instant::now();
            while line.tickets.lock().unwrap().0 <= n {
                assert!(start.elapsed() < std::time::Duration::from_secs(3));
                thread::yield_now();
            }
        }
        assert!(rx.try_recv().is_err());
        drop(first);
    });
    assert_eq!(rx.try_iter().collect::<Vec<_>>(), vec![1, 2, 3]);
}

#[test]
fn cancel_requests_are_narrow_atomic_and_idempotent() {
    assert_eq!(
        parse_cancel(br#"{"jobs":[{"app":"world","jobId":"world-1798023183956781321"}]}"#).unwrap(),
        vec![CancelTarget {
            app: "world".into(),
            job_id: "world-1798023183956781321".into(),
        }]
    );
    for body in [
        r#"{"jobs":[]}"#,
        r#"{"jobs":[{}]}"#,
        r#"{"jobs":[{"app":"other","jobId":"other-1"}]}"#,
        r#"{"jobs":[{"app":"world","jobId":"../world"}]}"#,
        r#"{"jobs":[{"app":"world","jobId":""}]}"#,
        r#"{"jobs":[{"app":"world","jobId":"world-1"},{"app":"world","jobId":"world-2"}]}"#,
        r#"{"jobs":[{"app":"world","jobId":"world-1","url":"https://example.org"}]}"#,
        r#"{"jobs":[{"app":"world","jobId":"world-1"}],"force":true}"#,
    ] {
        assert_eq!(parse_cancel(body.as_bytes()), Err(INVALID_CANCEL), "{body}");
    }
    assert_eq!(parse_cancel(&vec![b' '; 2049]), Err(INVALID_CANCEL));
}

#[test]
fn queued_tasks_cancel_immediately_and_active_installs_enter_cancelling() {
    let (mut data, _) = Journal::empty(1281)
        .plan(install(&["world", "chat"]))
        .unwrap();
    let world = data.jobs[0].job_id.clone();
    let chat = data.jobs[1].job_id.clone();
    data.jobs[0].phase = Phase::Downloading;
    data.jobs[0].transfer = Some(Transfer {
        received: Arc::new(std::sync::atomic::AtomicU64::new(64)),
        total: 128,
    });
    let targets = vec![
        CancelTarget {
            app: "world".into(),
            job_id: world.clone(),
        },
        CancelTarget {
            app: "chat".into(),
            job_id: chat.clone(),
        },
    ];
    let (next, changed) = data.cancel_plan(&targets).unwrap();
    assert_eq!(changed, vec![world.clone(), chat.clone()]);
    assert_eq!(next.jobs[0].phase, Phase::Cancelling);
    assert_eq!(next.jobs[0].public()["downloadedBytes"], 64);
    assert_eq!(next.jobs[1].phase, Phase::Cancelled);
    assert!(!next.jobs[1].active());
    assert_eq!(next.cancel_plan(&targets).unwrap().1, Vec::<String>::new());
    assert_eq!(data.jobs[0].phase, Phase::Downloading);
    assert_eq!(data.jobs[1].phase, Phase::Queued);
}

#[test]
fn cancellation_is_refused_once_activation_starts_or_for_other_targets() {
    let (mut data, _) = Journal::empty(1281).plan(install(&["world"])).unwrap();
    let job = data.jobs[0].job_id.clone();
    let target = [CancelTarget {
        app: "world".into(),
        job_id: job.clone(),
    }];
    assert!(matches!(
        data.cancel_plan(&[CancelTarget {
            app: "world".into(),
            job_id: "world-stale".into(),
        }]),
        Err("job_missing")
    ));
    data.jobs[0].phase = Phase::Installing;
    data.jobs[0].target = Some((2, "1.0.1".into()));
    assert!(matches!(data.cancel_plan(&target), Err("cancel_too_late")));
    assert_eq!(data.jobs[0].phase, Phase::Installing);
    let (mut checked, _) = Journal::empty(1281).plan(parse(BOTH).unwrap()).unwrap();
    let check_id = checked.jobs[0].job_id.clone();
    checked.jobs[0].phase = Phase::Checking;
    assert!(matches!(
        checked.cancel_plan(&[CancelTarget {
            app: "world".into(),
            job_id: check_id,
        }]),
        Err("cancel_too_late")
    ));
}
