//! Explicit disposable guest: authenticated receipt only, never package mutation.
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(2);
}
#[cfg(target_os = "linux")]
fn main() {
    linux::run().unwrap();
}
#[cfg(target_os = "linux")]
mod linux {
    use elysiumd::{
        auth::{
            AuthRequest, AuthenticationService, LocalAuthenticationService, PasswordCredential,
            SystemAuthClock, SystemSecureRandom,
        },
        package_dispatch_transport::{DeliveryError, Launch},
    };
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::{fs, io, os::unix::fs::OpenOptionsExt};
    fn request<'a>(path: &'a str, body: &'a [u8]) -> AuthRequest<'a> {
        AuthRequest {
            method: "POST",
            path,
            body,
            content_type: Some("application/json"),
            host: Some("router.local"),
            origin: Some("http://router.local"),
            cookie: None,
            csrf_token: None,
        }
    }
    pub fn run() -> io::Result<()> {
        assert_eq!(
            std::env::var("ELYSIUM_ISOLATION_GUEST").as_deref(),
            Ok("disposable-qemu")
        );
        let args: Vec<_> = std::env::args().collect();
        if args.len() == 2 && args[1] == "parent-exit" {
            let path = "/tmp/package-review/elysiumd";
            let sha = format!("{:x}", Sha256::digest(fs::read(path)?));
            let launch = Launch::prepare(&fs::File::open(path)?, &sha)?;
            fs::write(
                "/root/package-authorization/dispatch-orphan.json",
                serde_json::to_vec(&json!({"receiverPid":launch.id()}))?,
            )?;
            // Deliberate QA parent death, skipping Rust destructors. The
            // receiver has received no authorized intent or package input.
            std::process::exit(0);
        }
        assert_eq!(args.len(), 2);
        assert!(elysiumd::package_plan_review::valid_id(&args[1]));
        let credential = PasswordCredential::load("/root/package-authorization/admin.json")
            .map_err(io::Error::other)?;
        let auth =
            LocalAuthenticationService::new(credential, SystemAuthClock, SystemSecureRandom, false);
        let login = auth.handle(request(
            "/api/v1/auth/login",
            br#"{"username":"admin","password":"isolated-test-password-01"}"#,
        ));
        assert_eq!(login.status, 200);
        let cookie = login.headers[0].1.split(';').next().unwrap().to_owned();
        let csrf = login.body["csrfToken"].as_str().unwrap().to_owned();
        let body = serde_json::to_vec(
            &json!({"intent":{"action":"install","package":"libxtables12"},"expectedPlanId":args[1]}),
        )?;
        let authorized = AuthRequest {
            cookie: Some(&cookie),
            csrf_token: Some(&csrf),
            ..request("/api/v1/ecosystem/plan-review", &body)
        };
        let source = fs::File::open("/tmp/package-review/elysiumd")?;
        let digest = format!(
            "{:x}",
            Sha256::digest(fs::read("/tmp/package-review/elysiumd")?)
        );
        let mut copied = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open("/root/package-authorization/dispatch-runtime-copy")?;
        io::copy(&mut source.try_clone()?, &mut copied)?;
        copied.sync_all()?;
        let private_source = fs::File::open("/root/package-authorization/dispatch-runtime-copy")?;
        let launch = Launch::prepare(&private_source, &digest)?;
        fs::write(
            "/root/package-authorization/dispatch-runtime-copy",
            b"replaced after immutable capture",
        )?;
        let pid = launch.id();
        let grant = auth.prepare_package_dispatch(authorized).unwrap();
        let receipt = launch.deliver(grant).unwrap();
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
        let value = serde_json::to_value(&receipt)?;
        assert_eq!(value["planId"], args[1]);
        assert_eq!(value["intent"]["package"], "libxtables12");
        assert_eq!(value["canExecute"], false);
        let launch = Launch::prepare(&source, &digest)?;
        let cancelled_pid = launch.id();
        let grant = auth.prepare_package_dispatch(authorized).unwrap();
        let logout = auth.handle(AuthRequest {
            path: "/api/v1/auth/logout",
            ..authorized
        });
        assert_eq!(logout.status, 200);
        assert!(
            matches!(launch.deliver(grant),Err(DeliveryError::Authorization(ref e)) if e.status==401)
        );
        assert!(!std::path::Path::new(&format!("/proc/{cancelled_pid}")).exists());
        let launch = Launch::prepare(&source, &digest)?;
        let abandoned_pid = launch.id();
        drop(launch);
        assert!(!std::path::Path::new(&format!("/proc/{abandoned_pid}")).exists());
        assert!(
            std::process::Command::new(std::env::current_exe()?)
                .arg("parent-exit")
                .env_clear()
                .env("ELYSIUM_ISOLATION_GUEST", "disposable-qemu")
                .status()?
                .success()
        );
        let orphan: serde_json::Value = serde_json::from_slice(&fs::read(
            "/root/package-authorization/dispatch-orphan.json",
        )?)?;
        let orphan_pid = orphan["receiverPid"].as_u64().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let parent_exit_state = loop {
            match fs::read_to_string(format!("/proc/{orphan_pid}/status")) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => break "absent",
                Ok(s)
                    if s.lines()
                        .any(|l| l.starts_with("State:") && l.contains('Z')) =>
                {
                    break "zombie";
                }
                Err(e) => return Err(e),
                _ => (),
            }
            assert!(
                std::time::Instant::now() < deadline,
                "orphan receiver still running"
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        };
        println!(
            "{}",
            json!({"status":"PASS","scope":"authenticatedProductReceiptOnly","planId":args[1],"productSha256":digest,"receipt":receipt,"sourceReplacedAfterCapture":true,"receiverReaped":true,"revokedBeforeSend":true,"revokedReceiverReaped":true,"abandonedReceiverReaped":true,"parentExitReceiverStopped":true,"parentExitState":parent_exit_state,"packageMutation":false,"canExecute":false})
        );
        Ok(())
    }
}
