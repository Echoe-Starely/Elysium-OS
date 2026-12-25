use super::*;
use crate::auth::{LocalAuthenticationService, PasswordCredential, SystemAuthClock};

static TEST: Mutex<()> = Mutex::new(());

fn session(write: bool) -> (Arc<dyn AuthenticationService>, Request) {
    let mut credential =
        PasswordCredential::create_admin(b"power-fixture", &SystemSecureRandom).unwrap();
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
        body: br#"{"username":"Elysium","password":"power-fixture"}"#,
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
            body: br#"{"action":"restart"}"#.to_vec(),
        },
    )
}

fn finished() -> Task {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(task) = LATEST.lock().unwrap().clone()
            && matches!(task.state, State::Dispatched | State::Failed)
        {
            return task;
        }
        assert!(Instant::now() < until, "Injected power task did not finish");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn power_actions_require_existing_admin_capability_session_origin_csrf_and_live_source() {
    let _guard = TEST.lock().unwrap();
    let (auth, request) = session(true);
    let call = |request: &Request, source| {
        route_with(request, source, &auth, |_| {
            panic!("Must not prepare a native action")
        })
        .0
    };
    let mut invalid = request.clone();
    invalid.cookie = None;
    assert_eq!(call(&invalid, RuntimeSource::Openwrt).status, 401);
    invalid = request.clone();
    invalid.csrf_token = None;
    assert_eq!(call(&invalid, RuntimeSource::Openwrt).status, 403);
    invalid = request.clone();
    invalid.origin = Some("http://elsewhere.test".into());
    assert_eq!(call(&invalid, RuntimeSource::Openwrt).status, 403);
    assert_eq!(call(&request, RuntimeSource::Mock).status, 503);
    for body in [
        br#"{"action":"shell"}"#.as_slice(),
        br#"{"action":"restart","command":"poweroff"}"#,
        br#"{"action":"restart","action":"shutdown"}"#,
    ] {
        invalid = request.clone();
        invalid.body = body.to_vec();
        assert_eq!(call(&invalid, RuntimeSource::Openwrt).status, 400);
    }
    let (reader, request) = session(false);
    let denied = route_with(&request, RuntimeSource::Openwrt, &reader, |_| {
        panic!("Reader cannot prepare power")
    })
    .0;
    assert_eq!(denied.status, 403);
    let detail: serde_json::Value = serde_json::from_slice(&denied.body).unwrap();
    assert_eq!(detail["requiredCapability"], "system.update.write");
}

#[test]
fn power_dispatch_requires_response_delivery_and_reports_dispatch_without_claiming_completion() {
    let _guard = TEST.lock().unwrap();
    *LATEST.lock().unwrap() = None;
    let (auth, mut request) = session(true);
    let (sent, received) = mpsc::channel();
    let (response, start) = route_with(&request, RuntimeSource::Openwrt, &auth, |_| {
        Ok(Box::new(move || {
            sent.send(()).unwrap();
            Ok(())
        }))
    });
    assert_eq!(response.status, 202);
    assert!(matches!(
        received.recv_timeout(Duration::from_millis(20)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    drop(start);
    assert!(matches!(
        received.recv_timeout(Duration::from_secs(2)),
        Err(mpsc::RecvTimeoutError::Disconnected)
    ));
    assert_eq!(finished().error, Some("submission_not_delivered"));
    for action in ["restart", "shutdown"] {
        *LATEST.lock().unwrap() = None;
        request.body = format!("{{\"action\":\"{action}\"}}").into_bytes();
        let (sent, received) = mpsc::channel();
        let (response, start) =
            route_with(&request, RuntimeSource::Openwrt, &auth, move |chosen| {
                Ok(Box::new(move || {
                    sent.send(chosen).unwrap();
                    Ok(())
                }))
            });
        assert_eq!(response.status, 202);
        let accepted: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(accepted["task"]["state"], "accepted");
        assert_eq!(accepted["task"]["action"], action);
        release(&request, auth.as_ref(), start.unwrap());
        assert!(matches!(
            received.recv_timeout(Duration::from_millis(50)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        let dispatched = received.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(
            (action, dispatched),
            ("restart", Action::Restart) | ("shutdown", Action::Shutdown)
        ));
        assert!(finished().state == State::Dispatched);
        assert_eq!(
            route_with(&request, RuntimeSource::Openwrt, &auth, |_| panic!(
                "Duplicate cannot prepare"
            ))
            .0
            .status,
            409
        );
    }
}

#[test]
fn power_rechecks_revoked_authorization_after_delivery_and_surfaces_native_failures() {
    let _guard = TEST.lock().unwrap();
    *LATEST.lock().unwrap() = None;
    let (auth, request) = session(true);
    let (_, start) = route_with(&request, RuntimeSource::Openwrt, &auth, |_| {
        Ok(Box::new(|| panic!("Revoked session must never dispatch")))
    });
    release(&request, auth.as_ref(), start.unwrap());
    let logout = Request {
        path: "/api/v1/auth/logout".into(),
        body: vec![],
        ..request.clone()
    };
    assert_eq!(auth.handle(auth_request(&logout)).status, 200);
    assert_eq!(finished().error, Some("authorization_expired"));
    *LATEST.lock().unwrap() = None;
    let (auth, request) = session(true);
    let (_, start) = route_with(&request, RuntimeSource::Openwrt, &auth, |_| {
        Ok(Box::new(|| {
            Err(io::Error::other("injected dispatch failure"))
        }))
    });
    release(&request, auth.as_ref(), start.unwrap());
    assert_eq!(finished().error, Some("system_power_action_refused"));
    *LATEST.lock().unwrap() = None;
    assert_eq!(
        route_with(&request, RuntimeSource::Openwrt, &auth, |_| Err(
            io::Error::from(io::ErrorKind::WouldBlock)
        ))
        .0
        .status,
        409
    );
    assert_eq!(
        route_with(&request, RuntimeSource::Openwrt, &auth, |_| Err(
            io::Error::other("injected prepare failure")
        ))
        .0
        .status,
        503
    );
}
