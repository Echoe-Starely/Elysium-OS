use super::*;
use crate::auth::{
    LocalAuthenticationService, PasswordCredential, SystemAuthClock, SystemSecureRandom,
};

#[test]
fn rejects_unknown_duplicate_or_unsafe_fields() {
    for body in [
        r#"{}"#,
        r#"{"language":null}"#,
        r#"{"language":"zh-CN","timeZone":null}"#,
        r#"{"timeZone":"CST-8"}"#,
        r#"{"timeZone":"Asia/Shanghai; reboot"}"#,
        r#"{"language":"en-US","language":"zh-CN"}"#,
        r#"{"language":"zh-CN","command":"set"}"#,
        r#"{"language":"en"}"#,
        r#"{"timeZone":"../../etc/TZ"}"#,
        r#"["zh-CN","UTC"]"#,
    ] {
        assert_eq!(Change::parse(body.as_bytes()), None, "{body}");
    }
}

#[test]
fn writes_require_login_capability_same_origin_and_csrf_and_no_mock_writes() {
    for can_write in [true, false] {
        let mut credential =
            PasswordCredential::create_admin(b"locale-test-login", &SystemSecureRandom).unwrap();
        if !can_write {
            credential
                .capabilities
                .retain(|c| c != "system.update.write");
        }
        let auth =
            LocalAuthenticationService::new(credential, SystemAuthClock, SystemSecureRandom, false);
        let login = AuthRequest {
            method: "POST",
            path: "/api/v1/auth/login",
            content_type: Some("application/json"),
            host: Some("router.test"),
            origin: Some("http://router.test"),
            cookie: None,
            csrf_token: None,
            body: br#"{"username":"Elysium","password":"locale-test-login"}"#,
        };
        let logged_in = auth.handle(login);
        assert_eq!(logged_in.status, 200);
        let request = AuthRequest {
            path: PATH,
            cookie: Some(logged_in.headers[0].1.split(';').next().unwrap()),
            csrf_token: Some(logged_in.body["csrfToken"].as_str().unwrap()),
            body: br#"{"timeZone":"Asia/Kolkata","language":"en-US"}"#,
            ..login
        };
        let status = |r| route(r, RuntimeSource::Mock, &auth).status;
        assert_eq!(
            status(AuthRequest {
                cookie: None,
                ..request
            }),
            401
        );
        assert_eq!(
            status(AuthRequest {
                method: "GET",
                body: b"",
                ..request
            }),
            503
        );
        assert_eq!(
            status(AuthRequest {
                method: "GET",
                ..request
            }),
            400
        );
        assert_eq!(
            status(AuthRequest {
                method: "DELETE",
                ..request
            }),
            405
        );
        assert_eq!(
            status(AuthRequest {
                csrf_token: None,
                ..request
            }),
            403
        );
        assert_eq!(
            status(AuthRequest {
                origin: Some("http://other.test"),
                ..request
            }),
            403
        );
        assert_eq!(status(request), if can_write { 503 } else { 403 });
        if can_write {
            assert_eq!(
                status(AuthRequest {
                    content_type: Some("text/plain"),
                    ..request
                }),
                415
            );
            assert_eq!(
                status(AuthRequest {
                    body: br#"{"timeZone":"unknown"}"#,
                    ..request
                }),
                400
            );
        }
    }
}
