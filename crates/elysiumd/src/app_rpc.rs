//! Versioned worker protocol. Session material never leaves the OS process.
//! Each privileged operation (including asynchronous retries) is checked
//! against the exact request and capability in the live session authority.
use super::*;
use crate::system_update_install::app_platform as platform;
use std::{
    os::{
        fd::FromRawFd,
        unix::net::{UnixListener, UnixStream},
    },
    sync::Mutex,
    thread,
};
const MAX: usize = 16 * 1024 * 1024;
fn invalid() -> io::Error {
    io::Error::other("invalid worker response")
}
fn send(s: &mut UnixStream, b: &[u8]) -> io::Result<()> {
    s.write_all(&(b.len() as u32).to_be_bytes())?;
    s.write_all(b)
}
fn take(s: &mut UnixStream, max: usize) -> io::Result<Vec<u8>> {
    let mut len = [0; 4];
    s.read_exact(&mut len)?;
    let n = u32::from_be_bytes(len) as usize;
    if n > max {
        return Err(invalid());
    }
    let mut data = vec![0; n];
    s.read_exact(&mut data)?;
    Ok(data)
}
fn byte(s: &mut UnixStream) -> io::Result<u8> {
    let mut b = [0];
    s.read_exact(&mut b)?;
    Ok(b[0])
}
fn auth_reply(
    s: &mut UnixStream,
    req: &Request,
    auth: &dyn AuthenticationService,
    cap: Capability,
) -> io::Result<()> {
    let mut b = [0; 1];
    let p = req.path.split('?').next().unwrap_or("");
    if byte(s)? == code(cap) && auth.authorize(req.auth_at(p), cap).is_ok() {
        b[0] = 1
    }
    s.write_all(&b)
}
fn code(c: Capability) -> u8 {
    match c {
        Capability::NetworkRead => 1,
        Capability::NetworkWrite => 2,
        Capability::SystemRead => 3,
        Capability::SystemUpdateWrite => 4,
        _ => 255,
    }
}
pub(super) fn proxy(
    id: &str,
    mut req: Request,
    tcp: &mut TcpStream,
    auth: &Arc<dyn AuthenticationService>,
    respond: impl FnOnce(&mut TcpStream, Response) -> io::Result<()>,
) -> io::Result<()> {
    let cap = capability(id, &req.method);
    let result = (|| -> io::Result<_> {
        let mut s = platform::connect(id).map_err(io::Error::other)?;
        s.set_read_timeout(Some(Duration::from_secs(150)))?;
        s.write_all(b"API1\n")?;
        send(
            &mut s,
            &serde_json::to_vec(&(&req.method, &req.path, &req.content_type))?,
        )?;
        send(&mut s, &req.body)?;
        req.body = vec![];
        loop {
            match byte(&mut s)? {
                b'A' => auth_reply(&mut s, &req, auth.as_ref(), cap)?,
                b'R' => break,
                _ => return Err(invalid()),
            }
        }
        let (status, headers, background): (u16, Vec<(String, String)>, bool) =
            serde_json::from_slice(&take(&mut s, 16384)?)?;
        if !(200..=599).contains(&status)
            || headers.iter().any(|(n, v)| {
                !matches!(
                    n.to_ascii_lowercase().as_str(),
                    "content-type"
                        | "cache-control"
                        | "content-disposition"
                        | "retry-after"
                        | "etag"
                ) || v.contains(['\n', '\r'])
            })
        {
            return Err(invalid());
        }
        let body = take(&mut s, MAX)?;
        Ok((
            s,
            Response {
                status,
                reason: reason(status),
                body,
                headers,
            },
            background,
        ))
    })();
    let Ok((mut s, reply, background)) = result else {
        return respond(
            tcp,
            json_response(
                503,
                "Service Unavailable",
                json!({"error":"application_unavailable"}),
            ),
        );
    };
    respond(tcp, reply)?;
    if background {
        let auth = auth.clone();
        thread::Builder::new()
            .name("app-admission".into())
            .spawn(move || {
                if s.write_all(b"Y").is_err() {
                    return;
                }
                while matches!(byte(&mut s), Ok(b'A')) {
                    if auth_reply(&mut s, &req, auth.as_ref(), cap).is_err() {
                        break;
                    }
                }
            })?;
    }
    Ok(())
}
pub(super) fn capability(id: &str, method: &str) -> Capability {
    match (id, method) {
        ("world", "GET") => Capability::NetworkRead,
        ("world", _) => Capability::NetworkWrite,
        (_, "GET") => Capability::SystemRead,
        _ => Capability::SystemUpdateWrite,
    }
}
struct Authority(Mutex<UnixStream>);
fn denied() -> AuthHttpResponse {
    AuthHttpResponse {
        status: 403,
        body: json!({"error":"session_expired"}),
        headers: vec![],
    }
}
impl AuthenticationService for Authority {
    fn enabled(&self) -> bool {
        true
    }
    fn handle(&self, _: AuthRequest<'_>) -> AuthHttpResponse {
        denied()
    }
    fn authorize(&self, _: AuthRequest<'_>, cap: Capability) -> Result<(), AuthHttpResponse> {
        let mut s = self.0.lock().map_err(|_| denied())?;
        s.write_all(&[b'A', code(cap)]).map_err(|_| denied())?;
        if byte(&mut s).ok() == Some(1) {
            Ok(())
        } else {
            Err(denied())
        }
    }
}
fn serve_one<const WORLD: bool>(mut s: UnixStream) -> io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(150)))?;
    s.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut prefix = [0; 5];
    s.read_exact(&mut prefix)?;
    if &prefix == b"PING\n" {
        return s.write_all(b"OK\n");
    }
    if &prefix != b"API1\n" {
        return Err(invalid());
    }
    let (method, path, content_type) = serde_json::from_slice(&take(&mut s, 32768)?)?;
    let req = Request {
        method,
        path,
        content_type,
        body: take(&mut s, MAX)?,
        cookie: None,
        csrf_token: None,
        host: None,
        origin: None,
        range: None,
        if_range: None,
    };
    let api: Arc<dyn AuthenticationService> = Arc::new(Authority(Mutex::new(s.try_clone()?)));
    let src = RuntimeSource::Openwrt;
    let path = req.path.split('?').next().unwrap_or("");
    let len = Some(req.body.len() as u64);
    let (reply, start) = if WORLD {
        let mut input = &req.body[..];
        match path {
            world_http::IMPORT => world_http::upload(&req, len, src, &api, &mut input),
            world_http::VALIDATE => (world_http::validate(&req, len, src, &api, &mut input), None),
            _ if world_http::handles(path) => world_http::route(&req, src, &api),
            _ => return Err(invalid()),
        }
    } else if chat_http::handles(path) {
        (chat_http::route(req.auth_at(path), src, api.as_ref()), None)
    } else {
        return Err(invalid());
    };
    s.write_all(b"R")?;
    send(
        &mut s,
        &serde_json::to_vec(&(reply.status, reply.headers, start.is_some()))?,
    )?;
    send(&mut s, &reply.body)?;
    if let Some(start) = start
        && byte(&mut s)? == b'Y'
    {
        let _ = start.send(());
    }
    Ok(())
}
pub(super) fn serve<const WORLD: bool>() -> io::Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(invalid());
    }
    // The application supervisor passes the private listening socket on fd 0.
    let incoming = unsafe { UnixListener::from_raw_fd(0) };
    incoming.local_addr()?;
    if !WORLD {
        chat_http::start_reply_restore(RuntimeSource::Openwrt)?;
        chat_http::start_bili_schedule(RuntimeSource::Openwrt)?;
        chat_http::start_fish_relay(RuntimeSource::Openwrt)?;
    }
    for s in incoming.incoming() {
        let s = s?;
        thread::Builder::new()
            .name("app-api".into())
            .spawn(move || {
                let _ = serve_one::<WORLD>(s);
            })?;
    }
    Ok(())
}
