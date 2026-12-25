use super::*;
use crate::auth::{
    DisabledAuthenticationService, LocalAuthenticationService, PasswordCredential, SystemAuthClock,
};
use std::time::Instant;

static TEST: Mutex<()> = Mutex::new(());
const PLAN: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn native_plan() -> io::Result<serde_json::Value> {
    Ok(
        json!({"schemaVersion":1,"planId":PLAN,"status":"EXPANSION_AVAILABLE",
        "diskGuid":"01234567-89ab-cdef-0123-456789abcdef","dataPartuuid":"01234567-89ab-cdef-0123-456789abcdee",
        "currentPartitionBytes":805306368_u64,"targetPartitionBytes":95000002560_u64,
        "filesystemBytes":805306368_u64,"kernelPartitionBytes":805306368_u64,"rebootRequired":false,
        "staleBackupGptDetected":true,"dataStartSector":63047680_u64,"partitionMoveRequired":false,"powerLossAtomic":false,
        "recoveryBackup":"/private/path/must-not-escape","password":"never-serialize-native-extra-fields"}),
    )
}

fn reset() {
    *LATEST.lock().unwrap() = SnapshotState {
        plan: None,
        task: None,
    };
}
fn session(write: bool) -> (Arc<dyn AuthenticationService>, Request) {
    let mut credential =
        PasswordCredential::create_admin(b"capacity-fixture", &SystemSecureRandom).unwrap();
    credential.capabilities = vec!["system.read".into()];
    if write {
        credential.capabilities.push("system.update.write".into());
    }
    let auth: Arc<dyn AuthenticationService> = Arc::new(LocalAuthenticationService::new(
        credential,
        SystemAuthClock,
        SystemSecureRandom,
        false,
    ));
    let login = auth.handle(AuthRequest {
        method: "POST",
        path: "/api/v1/auth/login",
        content_type: Some("application/json"),
        host: Some("router.test"),
        origin: Some("http://router.test"),
        cookie: None,
        csrf_token: None,
        body: br#"{"username":"Elysium","password":"capacity-fixture"}"#,
    });
    assert_eq!(login.status, 200);
    (
        auth,
        Request {
            method: "POST".into(),
            path: PATH.into(),
            content_type: Some("application/json".into()),
            host: Some("router.test".into()),
            origin: Some("http://router.test".into()),
            cookie: Some(login.headers[0].1.split(';').next().unwrap().into()),
            csrf_token: Some(login.body["csrfToken"].as_str().unwrap().into()),
            range: None,
            if_range: None,
            body: format!("{{\"action\":\"expandApplications\",\"planId\":\"{PLAN}\"}}")
                .into_bytes(),
        },
    )
}

fn detail(response: &Response) -> serde_json::Value {
    serde_json::from_slice(&response.body).unwrap()
}

#[test]
fn an_old_offline_repartition_without_a_live_plan_is_refused() {
    let (auth, mut request) = session(true);
    request.path = super::super::storage_repartition_http::PATH.into();
    request.body = br#"{"schemaVersion":1,"diskId":"259:0","systemBytes":32212254720,"applicationsBytes":4294967296}"#.to_vec();
    let response =
        super::super::storage_repartition_http::route(&request, RuntimeSource::Openwrt, &auth);
    assert_eq!(response.status, 400);
    assert_eq!(detail(&response)["error"], "invalid_maintenance_plan");
}
fn finished() -> Task {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(task) = LATEST.lock().unwrap().task.clone()
            && !task.active()
        {
            return task;
        }
        assert!(
            Instant::now() < until,
            "injected capacity task did not finish"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn capacity_reuses_session_capability_origin_csrf_and_requires_live_runtime() {
    let _guard = TEST.lock().unwrap();
    reset();
    let (auth, request) = session(true);
    let call = |request: &Request, source| {
        route_with(
            request,
            source,
            &auth,
            || panic!("rejected request must not inspect disk"),
            |_| panic!("must not execute"),
        )
        .0
    };
    let mut invalid = request.clone();
    invalid.cookie = None;
    assert_eq!(call(&invalid, RuntimeSource::Openwrt).status, 401);
    invalid = request.clone();
    invalid.csrf_token = None;
    assert_eq!(call(&invalid, RuntimeSource::Openwrt).status, 403);
    invalid = request.clone();
    invalid.origin = Some("http://other.test".into());
    assert_eq!(call(&invalid, RuntimeSource::Openwrt).status, 403);
    assert_eq!(call(&request, RuntimeSource::Mock).status, 503);
    invalid = request.clone();
    invalid.method = "DELETE".into();
    assert_eq!(call(&invalid, RuntimeSource::Openwrt).status, 405);
    let disabled: Arc<dyn AuthenticationService> = Arc::new(DisabledAuthenticationService);
    assert_eq!(
        route_with(
            &request,
            RuntimeSource::Openwrt,
            &disabled,
            native_plan,
            |_| panic!("disabled")
        )
        .0
        .status,
        503
    );
    let (reader, request) = session(false);
    let denied = route_with(
        &request,
        RuntimeSource::Openwrt,
        &reader,
        || panic!("reader cannot plan write"),
        |_| panic!("reader cannot write"),
    )
    .0;
    assert_eq!(denied.status, 403);
    assert_eq!(detail(&denied)["requiredCapability"], "system.update.write");
}

#[test]
fn capacity_intent_rejects_extra_duplicate_unknown_large_and_wrong_media_fields() {
    let _guard = TEST.lock().unwrap();
    reset();
    let (auth, request) = session(true);
    let call = |request: &Request| {
        route_with(
            request,
            RuntimeSource::Openwrt,
            &auth,
            || panic!("invalid request must not inspect disk"),
            |_| panic!("must not execute"),
        )
        .0
    };
    for body in [
        format!("{{\"action\":\"resizeSystem\",\"planId\":\"{PLAN}\"}}"),
        format!(
            "{{\"action\":\"expandApplications\",\"planId\":\"{PLAN}\",\"disk\":\"/dev/nvme0n1\"}}"
        ),
        format!(
            "{{\"action\":\"expandApplications\",\"action\":\"expandApplications\",\"planId\":\"{PLAN}\"}}"
        ),
        format!(
            "{{\"action\":\"expandApplications\",\"planId\":\"{PLAN}\",\"planId\":\"{PLAN}\"}}"
        ),
        "{\"action\":\"expandApplications\",\"planId\":\"../disk\"}".into(),
        format!(
            r#"{{"action":"expandApplications","planId":"{PLAN}","targetPartitionBytes":null}}"#
        ),
        format!(r#"{{"action":"expandApplications","planId":"{PLAN}","targetPartitionBytes":1}}"#),
        "{\"action\":\"expandApplications\"}".into(),
    ] {
        let invalid = Request {
            body: body.into_bytes(),
            ..request.clone()
        };
        assert_eq!(call(&invalid).status, 400);
    }
    let mut invalid = request.clone();
    invalid.content_type = Some("text/plain".into());
    assert_eq!(call(&invalid).status, 415);
    invalid = request.clone();
    invalid.body = vec![b' '; MAX_INTENT_BYTES + 1];
    assert_eq!(call(&invalid).status, 413);
    invalid = request.clone();
    invalid.method = "GET".into();
    assert_eq!(call(&invalid).status, 400);
}

#[test]
fn selected_capacity_is_checked_against_the_live_plan_and_bound_to_the_task() {
    let _guard = TEST.lock().unwrap();
    reset();
    let (auth, mut request) = session(true);
    let body = |bytes: u64| {
        serde_json::to_vec(
            &json!({"action":"expandApplications","planId":PLAN,"targetPartitionBytes":bytes}),
        )
        .unwrap()
    };
    for invalid in [512 << 20, 128 << 30] {
        request.body = body(invalid);
        let (response, _) =
            route_with(&request, RuntimeSource::Openwrt, &auth, native_plan, |_| {
                panic!("invalid extent must not run")
            });
        assert_eq!(response.status, 400);
    }
    let target = 4_u64 << 30;
    request.body = body(target);
    let (response, start) = route_with(
        &request,
        RuntimeSource::Openwrt,
        &auth,
        native_plan,
        move |intent| {
            assert_eq!(intent.target_partition_bytes, Some(target));
            Ok(json!({"status":"READY","rebootRequired":false}))
        },
    );
    assert_eq!(response.status, 202);
    assert_eq!(detail(&response)["task"]["targetPartitionBytes"], target);
    start.unwrap().send(()).unwrap();
    assert_eq!(finished().state, State::Succeeded);
}

#[test]
fn capacity_reader_gets_physical_plan_and_honest_unavailable_maintenance_operations() {
    let _guard = TEST.lock().unwrap();
    reset();
    let (auth, mut request) = session(false);
    request.method = "GET".into();
    request.body.clear();
    let response = route_with(&request, RuntimeSource::Openwrt, &auth, native_plan, |_| {
        panic!("read only")
    })
    .0;
    assert_eq!(response.status, 200);
    let value = detail(&response);
    assert_eq!(value["plan"]["planId"], PLAN);
    assert_eq!(value["busy"], false);
    assert_eq!(
        value["capabilities"]["expandApplications"]["available"],
        true
    );
    for operation in ["resizeSystem", "shrinkApplications", "movePartitions"] {
        assert_eq!(value["capabilities"][operation]["available"], false);
        assert_eq!(
            value["capabilities"][operation]["requiresMaintenance"],
            true
        );
    }
    let text = String::from_utf8(response.body).unwrap();
    assert!(
        !text.contains("private/path")
            && !text.contains("password")
            && !text.contains("csrf")
            && !text.contains("elysium_session")
    );
}

#[test]
fn stale_plan_and_native_busy_refuse_before_acceptance() {
    let _guard = TEST.lock().unwrap();
    reset();
    let (auth, request) = session(true);
    let response = route_with(
        &request,
        RuntimeSource::Openwrt,
        &auth,
        || {
            let mut plan = native_plan()?;
            plan["planId"] = json!("2".repeat(64));
            Ok(plan)
        },
        |_| panic!("stale plan cannot execute"),
    )
    .0;
    assert_eq!(response.status, 409);
    assert_eq!(detail(&response)["error"], "capacity_plan_changed");
    let response = route_with(
        &request,
        RuntimeSource::Openwrt,
        &auth,
        || Err(io::ErrorKind::WouldBlock.into()),
        |_| panic!("busy"),
    )
    .0;
    assert_eq!(response.status, 409);
    let response = route_with(
        &request,
        RuntimeSource::Openwrt,
        &auth,
        || Err(io::Error::other("secret local path")),
        |_| panic!("unavailable"),
    )
    .0;
    assert_eq!(response.status, 503);
    assert!(
        !String::from_utf8(response.body)
            .unwrap()
            .contains("secret local")
    );
    assert!(LATEST.lock().unwrap().task.is_none());
}

#[test]
fn capacity_worker_waits_for_delivered_response_and_blocks_duplicate_or_get_disk_inspection() {
    let _guard = TEST.lock().unwrap();
    reset();
    let (auth, request) = session(true);
    let (entered, arrived) = mpsc::channel();
    let (finish, wait) = mpsc::channel();
    let (response, start) = route_with(
        &request,
        RuntimeSource::Openwrt,
        &auth,
        native_plan,
        move |intent| {
            assert_eq!(intent.plan_id, PLAN);
            entered.send(()).unwrap();
            wait.recv().unwrap();
            Ok(json!({"status":"READY","rebootRequired":false,"recoveryBackup":"/private/backup"}))
        },
    );
    assert_eq!(response.status, 202);
    assert_eq!(detail(&response)["task"]["state"], "accepted");
    assert!(matches!(
        arrived.recv_timeout(Duration::from_millis(20)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    assert_eq!(
        route_with(
            &request,
            RuntimeSource::Openwrt,
            &auth,
            || panic!("duplicate inspect"),
            |_| panic!("duplicate execute")
        )
        .0
        .status,
        409
    );
    release(&request, auth.as_ref(), start.unwrap());
    arrived.recv_timeout(Duration::from_secs(2)).unwrap();
    let mut get = request.clone();
    get.method = "GET".into();
    get.body.clear();
    let response = route_with(
        &get,
        RuntimeSource::Openwrt,
        &auth,
        || panic!("running GET must use cached plan"),
        |_| panic!("GET execute"),
    )
    .0;
    let value = detail(&response);
    assert_eq!(value["busy"], true);
    assert_eq!(value["task"]["state"], "running");
    assert_eq!(value["plan"]["planId"], PLAN);
    assert_eq!(
        value["capabilities"]["expandApplications"]["available"],
        false
    );
    finish.send(()).unwrap();
    assert_eq!(finished().state, State::Succeeded);
}

#[test]
fn abandoned_response_and_revoked_authorization_never_start_native_execution() {
    let _guard = TEST.lock().unwrap();
    reset();
    let (auth, request) = session(true);
    let (_, start) = route_with(&request, RuntimeSource::Openwrt, &auth, native_plan, |_| {
        panic!("not delivered")
    });
    drop(start);
    assert_eq!(finished().error, Some("submission_not_delivered"));
    reset();
    let (_, start) = route_with(&request, RuntimeSource::Openwrt, &auth, native_plan, |_| {
        panic!("revoked worker")
    });
    let logout = Request {
        path: "/api/v1/auth/logout".into(),
        body: vec![],
        ..request.clone()
    };
    assert_eq!(auth.handle(auth_request(&logout)).status, 200);
    // A grant valid at response delivery can be revoked before the worker is scheduled.
    start.unwrap().send(()).unwrap();
    assert_eq!(finished().error, Some("authorization_expired"));
    reset();
    let (auth, request) = session(true);
    let (_, start) = route_with(&request, RuntimeSource::Openwrt, &auth, native_plan, |_| {
        panic!("release must reauthorize")
    });
    let logout = Request {
        path: "/api/v1/auth/logout".into(),
        body: vec![],
        ..request.clone()
    };
    assert_eq!(auth.handle(auth_request(&logout)).status, 200);
    release(&request, auth.as_ref(), start.unwrap());
    assert_eq!(finished().error, Some("submission_not_delivered"));
}

#[test]
fn partial_native_results_never_report_success_or_expose_recovery_paths() {
    let _guard = TEST.lock().unwrap();
    let (auth, request) = session(true);
    for (status, reboot, state, error) in [
        ("READY", false, State::Succeeded, None),
        (
            "READY",
            true,
            State::Failed,
            Some("capacity_action_refused"),
        ),
        (
            "PARTITION_READY_REBOOT_REQUIRED",
            true,
            State::RebootRequired,
            None,
        ),
        (
            "PARTITION_READY_FILESYSTEM_GROWTH_PENDING",
            false,
            State::Failed,
            Some("filesystem_growth_pending"),
        ),
        (
            "FILESYSTEM_GROWTH_PENDING",
            false,
            State::Failed,
            Some("filesystem_growth_pending"),
        ),
        (
            "UNKNOWN",
            false,
            State::Failed,
            Some("capacity_action_refused"),
        ),
    ] {
        reset();
        let (_, start) = route_with(
            &request,
            RuntimeSource::Openwrt,
            &auth,
            native_plan,
            move |_| {
                Ok(json!({
            "status":status,"rebootRequired":reboot,"recoveryBackup":"/private/backup","token":"private"}))
            },
        );
        release(&request, auth.as_ref(), start.unwrap());
        let task = finished();
        assert_eq!(task.state, state);
        assert_eq!(task.error, error);
        let encoded = serde_json::to_string(&task).unwrap();
        assert!(!encoded.contains("private") && !encoded.contains("token"));
    }
    reset();
    let (_, start) = route_with(&request, RuntimeSource::Openwrt, &auth, native_plan, |_| {
        Err(io::ErrorKind::WouldBlock.into())
    });
    release(&request, auth.as_ref(), start.unwrap());
    assert_eq!(finished().error, Some("capacity_plan_changed_or_busy"));
    reset();
    let (_, start) = route_with(&request, RuntimeSource::Openwrt, &auth, native_plan, |_| {
        Err(io::Error::other("secret path"))
    });
    release(&request, auth.as_ref(), start.unwrap());
    assert_eq!(finished().error, Some("capacity_action_refused"));
}
