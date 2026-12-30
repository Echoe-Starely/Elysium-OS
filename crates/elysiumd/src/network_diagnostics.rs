//! Explicit user-initiated diagnostics. Never run on snapshot polling or at boot.
use super::*;
use crate::package_submission::refuse;
#[cfg(any(target_os = "linux", test))]
use serde::Serialize;

pub(super) const PATH: &str = "/api/v1/network/diagnostics";

pub(super) fn route(
    request: AuthRequest<'_>,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
    has_query: bool,
) -> Response {
    if !authentication.enabled() {
        return auth_response(refuse(503, "authentication_required"));
    }
    if request.method != "POST" {
        return auth_response(refuse(405, "method_not_allowed"));
    }
    // Non-GET requests require a same-origin session and a CSRF token.
    if let Err(e) = authentication.authorize(request, Capability::NetworkRead) {
        return auth_response(e);
    }
    if has_query || !request.body.is_empty() {
        return auth_response(refuse(400, "unexpected_parameters"));
    }
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return auth_response(refuse(503, "live_source_required"));
    }
    #[cfg(target_os = "linux")]
    {
        live::run()
    }
    #[cfg(not(target_os = "linux"))]
    {
        auth_response(refuse(503, "live_source_required"))
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Serialize, Debug, PartialEq, Eq, Copy, Clone)]
#[serde(rename_all = "camelCase")]
enum Outcome {
    Ok,
    Timeout,
    Failed,
    Unavailable,
    TlsError,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Serialize, Debug, PartialEq, Eq, Copy, Clone)]
#[serde(rename_all = "camelCase")]
struct WebCheck {
    internet: Outcome,
    latency_ms: Option<u32>,
    endpoint: Option<&'static str>,
}

#[cfg(any(target_os = "linux", test))]
impl WebCheck {
    fn error(internet: Outcome) -> Self {
        Self {
            internet,
            latency_ms: None,
            endpoint: None,
        }
    }
    fn parse(code: Option<i32>, output: &[u8], endpoint: &'static str) -> Self {
        use Outcome::*;
        match code {
            Some(0) => {
                // Any real HTTP response after verified TLS proves reachability
                // to this endpoint. A DNS service need not support HTTP HEAD.
                let mut fields = std::str::from_utf8(output).unwrap_or("").split_whitespace();
                let status = fields.next().and_then(|v| v.parse::<u16>().ok());
                let seconds = fields.next().and_then(|v| v.parse::<f64>().ok());
                if let (Some(200..=599), Some(s)) = (status, seconds)
                    && (0.0..=3.0).contains(&s)
                    && fields.next().is_none()
                {
                    return Self {
                        internet: Ok,
                        latency_ms: Some((s * 1000.0).ceil() as u32),
                        endpoint: Some(endpoint),
                    };
                }
                Self::error(Unavailable)
            }
            Some(28) => Self::error(Timeout),
            Some(35 | 51 | 60) => Self::error(TlsError),
            Some(7 | 52 | 55 | 56) => Self::error(Failed),
            _ => Self::error(Unavailable),
        }
    }
    fn fallback(self, other: impl FnOnce() -> Self) -> Self {
        if self.internet == Outcome::Ok {
            return self;
        }
        let second = other();
        if second.internet == Outcome::Ok {
            return second;
        }
        for state in [Outcome::TlsError, Outcome::Timeout, Outcome::Failed] {
            if [self.internet, second.internet].contains(&state) {
                return Self::error(state);
            }
        }
        Self::error(Outcome::Unavailable)
    }
}

#[cfg(target_os = "linux")]
mod live {
    use super::*;
    use crate::package_command::{Failure, capture};
    use std::{
        net::ToSocketAddrs,
        process::Command,
        sync::{Mutex, mpsc},
        time::{Instant, SystemTime, UNIX_EPOCH},
    };

    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    static LOOKUP: Mutex<()> = Mutex::new(());

    fn check_https(host: &'static str, ip: &str) -> WebCheck {
        // Keep DNS and reachability independent. No user targets, cookies,
        // redirects, ambient proxy settings, response bodies or stored logs.
        let mut curl = Command::new("/usr/bin/curl");
        curl.env_clear().args([
            "--disable",
            "--silent",
            "--head",
            "--output",
            "/dev/null",
            "--proto",
            "=https",
            "--noproxy",
            "*",
            "--cacert",
            "/etc/ssl/certs/ca-certificates.crt",
            "--connect-timeout",
            "2",
            "--max-time",
            "2.5",
            "--write-out",
            "%{http_code} %{time_connect}",
            "--resolve",
            &format!("{host}:443:{ip}"),
            &format!("https://{host}/dns-query"),
        ]);
        match capture(&mut curl, 512, Duration::from_secs(3), false) {
            Ok(out) => WebCheck::parse(out.status.code(), &out.stdout, host),
            Err(e) if matches!(e.failure, Failure::Timeout) => WebCheck::error(Outcome::Timeout),
            Err(_) => WebCheck::error(Outcome::Unavailable),
        }
    }

    fn lookup() -> mpsc::Receiver<Outcome> {
        let (tx, rx) = mpsc::channel();
        // libc resolver deadlines vary. Keep at most one outstanding lookup
        // even when the client has already received a timeout.
        let _ = std::thread::Builder::new()
            .name("diagnostic-dns".into())
            .spawn(move || {
                let Ok(_guard) = LOOKUP.try_lock() else {
                    let _ = tx.send(Outcome::Timeout);
                    return;
                };
                let started = Instant::now();
                let result = match ("example.com", 443).to_socket_addrs() {
                    Ok(mut answers) => {
                        if answers.any(|a| !a.ip().is_unspecified() && !a.ip().is_loopback()) {
                            Outcome::Ok
                        } else {
                            Outcome::Failed
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => Outcome::Timeout,
                    _ => Outcome::Failed,
                };
                let _ = tx.send(if started.elapsed() > Duration::from_secs(3) {
                    Outcome::Timeout
                } else {
                    result
                });
            });
        rx
    }

    pub(super) fn run() -> Response {
        let Ok(mut last) = LAST.try_lock() else {
            return auth_response(refuse(429, "diagnostics_busy"));
        };
        if last.is_some_and(|t| t.elapsed() < Duration::from_secs(5)) {
            return auth_response(refuse(429, "diagnostics_busy"));
        }
        let start = Instant::now();
        *last = Some(start);
        let dns = lookup();
        let web = check_https("dns.alidns.com", "223.5.5.5")
            .fallback(|| check_https("cloudflare-dns.com", "1.1.1.1"));
        let dns = dns
            .recv_timeout(Duration::from_secs(3).saturating_sub(start.elapsed()))
            .unwrap_or_else(|err| match err {
                mpsc::RecvTimeoutError::Timeout => Outcome::Timeout,
                mpsc::RecvTimeoutError::Disconnected => Outcome::Unavailable,
            });
        json_response(
            200,
            "OK",
            json!({
                "schemaVersion":1, "source":"openwrt",
                "observedAtEpochSeconds": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
                "internet":web.internet, "endpoint":web.endpoint, "latencyMs":web.latency_ms, "dns":dns
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{
        LocalAuthenticationService, PasswordCredential, SystemAuthClock, SystemSecureRandom,
    };
    #[test]
    fn verified_response_is_required_and_only_tcp_time_is_reported() {
        let read = |code, output: &[u8]| WebCheck::parse(Some(code), output, "example.test");
        let ok = read(0, b"405 0.0222");
        assert_eq!(ok.latency_ms, Some(23));
        assert_eq!(ok.internet, Outcome::Ok);
        assert_eq!(
            ok.fallback(|| panic!("successful target must short circuit")),
            ok
        );
        for s in [
            b"000 0.1".as_slice(),
            b"204 NaN",
            b"204 -1",
            b"200 12",
            b"200 0.00 extra",
        ] {
            assert_eq!(read(0, s).internet, Outcome::Unavailable);
        }
        for (code, state) in [
            (7, Outcome::Failed),
            (28, Outcome::Timeout),
            (60, Outcome::TlsError),
            (77, Outcome::Unavailable),
        ] {
            let first = read(code, b"200 0.123");
            assert_eq!(first, WebCheck::error(state));
            assert_eq!(first.fallback(|| ok), ok);
        }
        assert_eq!(
            read(28, b"").fallback(|| read(7, b"")).internet,
            Outcome::Timeout
        );
    }

    #[test]
    fn only_a_verified_network_reader_can_request_fixed_live_checks() {
        for scope in ["network.read", "system.read"] {
            let mut credential =
                PasswordCredential::create_admin(b"probe-fixture", &SystemSecureRandom).unwrap();
            credential.capabilities = vec![scope.into()];
            let auth = LocalAuthenticationService::new(
                credential,
                SystemAuthClock,
                SystemSecureRandom,
                false,
            );
            let login = AuthRequest {
                method: "POST",
                path: "/api/v1/auth/login",
                content_type: Some("application/json"),
                host: Some("router.test"),
                origin: Some("http://router.test"),
                cookie: None,
                csrf_token: None,
                body: br#"{"username":"Elysium","password":"probe-fixture"}"#,
            };
            let session = auth.handle(login);
            let req = AuthRequest {
                path: PATH,
                cookie: session.headers[0].1.split(';').next(),
                csrf_token: session.body["csrfToken"].as_str(),
                body: &[],
                content_type: None,
                ..login
            };
            let call = |r, q| route(r, RuntimeSource::Mock, &auth, q).status;
            assert_eq!(
                call(
                    AuthRequest {
                        cookie: None,
                        ..req
                    },
                    false
                ),
                401
            );
            assert_eq!(
                call(
                    AuthRequest {
                        method: "GET",
                        ..req
                    },
                    false
                ),
                405
            );
            assert_eq!(
                call(
                    AuthRequest {
                        csrf_token: None,
                        ..req
                    },
                    false
                ),
                403
            );
            assert_eq!(
                call(
                    AuthRequest {
                        origin: Some("http://other.test"),
                        ..req
                    },
                    false
                ),
                403
            );
            if scope == "network.read" {
                assert_eq!(call(req, true), 400);
                assert_eq!(call(AuthRequest { body: b"{}", ..req }, false), 400);
                assert_eq!(call(req, false), 503);
            } else {
                assert_eq!(call(req, false), 403);
            }
        }
    }
}
